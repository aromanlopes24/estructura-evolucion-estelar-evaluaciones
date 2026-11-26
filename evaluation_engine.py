"""Server-side store, deterministic unique assignments and signed receipts.
The roster is an allowlist, not identity authentication. Never publish key or DB.
"""
from __future__ import annotations
import copy, hashlib, hmac, itertools, json, math, os, random, re, secrets, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from evaluation_config import Config, EvaluationError, norm_name, load_config
from activity import Activity, check_roster_size, randomized_order, accepting
from privacy import seal, unseal, blind_index

DECLARATION='Declaro que soy el estudiante identificado y que realizo personalmente esta actividad.'

def utc_now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def canonical(obj): return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
def checksum(obj): return hashlib.sha256(canonical(obj)).hexdigest()
def signature(obj,key): return hmac.new(key,canonical(obj),hashlib.sha256).hexdigest()
def token_hash(token):
    if not isinstance(token,str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',token.strip()): raise EvaluationError('Código de recuperación no válido.')
    return hashlib.sha256(token.strip().encode('ascii')).hexdigest()

def assignment(config,rut,activity):
    if rut not in config.roster: raise EvaluationError('Estudiante no habilitado.')
    check_roster_size(activity,len(config.roster))
    i=list(sorted(config.roster)).index(rut)
    prefix=[activity.id,activity.version,activity.digest]
    order=randomized_order(activity,i,random.Random(signature(['order',*prefix],config.key)))
    bank=[copy.deepcopy(activity.questions[j]) for j in order]
    rng=random.Random(signature(['options',*prefix,rut],config.key))
    for q in bank:
        if q['type']=='choice' and activity.data['shuffle_options']: rng.shuffle(q['options'])
        variants=q.pop('variants',None)
        if variants:
            vorder=list(range(len(variants)))
            random.Random(signature(['variant',*prefix,q['id']],config.key)).shuffle(vorder)
            q.update(variants[vorder[i]])
    return bank

def validate_answer(q,value):
    if not isinstance(value,str): raise EvaluationError('Formato de respuesta no válido.')
    value=value.strip()
    if not value:return ''
    if q['type']=='choice':
        if value not in {o['id'] for o in q['options']}: raise EvaluationError('Seleccione una alternativa disponible.')
    elif q['type']=='numeric':
        if len(value)>80 or not re.fullmatch(r'[+-]?(?:\d+(?:[.,]\d*)?|[.,]\d+)(?:[eE][+-]?\d+)?',value):raise EvaluationError('Ingrese un número, con punto o coma decimal, o deje en blanco.')
        if not math.isfinite(float(value.replace(',','.'))):raise EvaluationError('Ingrese un número finito.')
    elif q['type']=='text':
        if len(value)>3000: raise EvaluationError('La respuesta no puede superar 3000 caracteres.')
    else: raise EvaluationError('Tipo de pregunta no reconocido.')
    return value

class Store:
    """Encrypted row payloads, keyed lookup indexes, WAL transactions. No clear-text student fields in SQLite."""
    def __init__(self,path,config,activity,access_dir=None):
        self.config=config; self.activity=activity; self.access_dir=access_dir; check_roster_size(activity,len(config.roster)); self.path=Path(path).expanduser().resolve()
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        try: fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        except FileExistsError: pass
        else: os.close(fd)
        with self.connection() as c:
            c.execute('PRAGMA journal_mode=WAL')
            c.execute('CREATE TABLE IF NOT EXISTS attempts (attempt_id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, rut_index TEXT UNIQUE NOT NULL, encrypted BLOB NOT NULL)')
            if {r['name'] for r in c.execute('PRAGMA table_info(attempts)')}!={'attempt_id','token_hash','rut_index','encrypted'}:raise EvaluationError('Esquema anterior o incompatible. Use una actividad nueva; no migre automáticamente datos reales.')
            c.execute('CREATE TABLE IF NOT EXISTS settings (name TEXT PRIMARY KEY, value TEXT NOT NULL)')
            fingerprint=signature(['encrypted-v1',activity.digest,self.config.mode,self.config.roster,self.config.professor_email],self.config.key)
            c.execute('INSERT OR IGNORE INTO settings VALUES (?,?)',('configuration',fingerprint))
            if c.execute('SELECT value FROM settings WHERE name=?',('configuration',)).fetchone()[0]!=fingerprint:
                raise EvaluationError('La configuración cambió. No reutilice esta base de datos; consulte al profesor.')
            c.commit()
    @contextmanager
    def connection(self):
        if not self.path.parent.is_dir():raise EvaluationError('Actividad no disponible.')
        c=sqlite3.connect(self.path,timeout=20); c.row_factory=sqlite3.Row
        try:
            c.execute('PRAGMA synchronous=FULL');yield c
        except BaseException:c.rollback();raise
        finally:c.close()
    def _index(self,rut):return blind_index(self.config.key,'rut',rut)
    def _token(self,token):return blind_index(self.config.key,'token',token_hash(token))
    def _context(self,attempt_id,th,ri):return f'row/{self.activity.id}/{self.activity.digest}/{attempt_id}/{th}/{ri}'
    def _decode(self,row):
        row=dict(row);r=json.loads(unseal(self.config.key,row['encrypted'],self._context(row['attempt_id'],row['token_hash'],row['rut_index'])))
        if r['attempt_id']!=row['attempt_id'] or self._index(r['rut'])!=row['rut_index']:raise EvaluationError('Identificador cifrado inconsistente.')
        return r
    def _row(self,c,token):
        r=c.execute('SELECT * FROM attempts WHERE token_hash=?',(self._token(token),)).fetchone()
        if r is None:raise EvaluationError('No se encontró el intento. Revise el código o consulte al profesor.')
        return self._decode(r)
    def all_attempts(self,c):return [self._decode(row) for row in c.execute('SELECT * FROM attempts')]
    def _update(self,c,token,r):
        blob=seal(self.config.key,canonical(r),self._context(r['attempt_id'],self._token(token),self._index(r['rut'])))
        c.execute('UPDATE attempts SET encrypted=? WHERE attempt_id=?',(blob,r['attempt_id']))
    def start(self,name,rut,email,declared):
        name=norm_name(name);rut,email=self.config.match(rut,email)
        if declared is not True:raise EvaluationError('Confirme la declaración de autoría.')
        token=secrets.token_urlsafe(32);now=utc_now();th=self._token(token);ri=self._index(rut)
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE')
            if self.access_dir is not None and not accepting(self.access_dir):raise EvaluationError('La actividad no está abierta para nuevos intentos.')
            if c.execute('SELECT 1 FROM attempts WHERE rut_index=?',(ri,)).fetchone():raise EvaluationError('Ya existe un intento. Utilice su código de recuperación o contacte al profesor.')
            r={'attempt_id':secrets.token_hex(8).upper(),'rut':rut,'name':name,'email':email,'started_at':now,'saved_at':now,'finalized_at':None,'questions':assignment(self.config,rut,self.activity),'answers':{}}
            c.execute('INSERT INTO attempts VALUES (?,?,?,?)',(r['attempt_id'],th,ri,seal(self.config.key,canonical(r),self._context(r['attempt_id'],th,ri))));c.commit()
        return token
    def read(self,token):
        with self.connection() as c:return self._row(c,token)
    def save(self,token,qid,value):
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE');r=self._row(c,token)
            if r['finalized_at']:raise EvaluationError('El intento ya está finalizado y no puede modificarse.')
            q=next((q for q in r['questions'] if q['id']==qid),None)
            if q is None:raise EvaluationError('Pregunta no reconocida.')
            value=validate_answer(q,value);a=r['answers']
            if value:a[qid]=value
            else:a.pop(qid,None)
            r['saved_at']=utc_now();self._update(c,token,r);c.commit();return r
    def finish(self,token):
        with self.connection() as c:
            c.execute('BEGIN IMMEDIATE');r=self._row(c,token)
            if not r['finalized_at']:
                now=utc_now();r['finalized_at']=r['saved_at']=now;self._update(c,token,r)
            c.commit();return r
    def export(self,token,checkpoint=False):
        r=self.read(token)
        if not checkpoint and not r['finalized_at']:raise EvaluationError('Finalice el intento antes de descargar la entrega.')
        if checkpoint and r['finalized_at']:raise EvaluationError('El intento ya está finalizado. Descargue la entrega.')
        items=[]
        for q in r['questions']:
            a=r['answers'].get(q['id']);item=dict(q,answer=a)
            if q['type']=='choice':item['answer_text']=next((o['text'] for o in q['options'] if o['id']==a),None)
            items.append(item)
        p={'schema':'eee.evaluacion.entrega/3','mode':self.activity.mode,'kind':'respaldo' if checkpoint else 'entrega','exam_id':self.activity.id,'version':self.activity.version,'title':self.activity.title,'manifest_sha256':self.activity.digest,'attempt_id':r['attempt_id'],'student':{'name':r['name'],'rut':r['rut'],'email':r['email']},'declaration':DECLARATION,'declared':True,'started_at_utc':r['started_at'],'saved_at_utc':r['saved_at'],'finalized_at_utc':r['finalized_at'],'answered':len(r['answers']),'total':len(items),'items':items}
        envelope={'payload':p,'integrity_sha256':checksum(p),'server_hmac_sha256':signature(p,self.config.key)}
        return f"{self.activity.id}_{'RESPALDO' if checkpoint else 'ENTREGA'}_{r['attempt_id']}.json", (json.dumps(envelope,ensure_ascii=False,indent=2,allow_nan=False)+'\n').encode()

def verify_export(data,config,activity,allow_checkpoint=False):
    try:
        if len(data)>10_000_000:raise EvaluationError('Archivo demasiado grande.')
        obj=json.loads(data);p=obj['payload']
        if not hmac.compare_digest(obj['integrity_sha256'],checksum(p)) or not hmac.compare_digest(obj['server_hmac_sha256'],signature(p,config.key)):raise EvaluationError('Integridad o sello HMAC no coincide.')
        if (p['schema'],p['mode'],p['exam_id'],p['version'],p['title'],p['manifest_sha256'])!=('eee.evaluacion.entrega/3',activity.mode,activity.id,activity.version,activity.title,activity.digest):raise EvaluationError('Versión o modo no reconocido.')
        if p['kind']!='entrega' and not (allow_checkpoint and p['kind']=='respaldo'):raise EvaluationError('No es una entrega final.')
        if not re.fullmatch(r'[A-F0-9]{16}',p['attempt_id']) or p['declared'] is not True or p['declaration']!=DECLARATION:raise EvaluationError('Identificador o declaración inválidos.')
        r,e=config.match(p['student']['rut'],p['student']['email']);norm_name(p['student']['name'])
        expected=assignment(config,r,activity);n=0
        if len(p['items'])!=len(expected):raise EvaluationError('Número de preguntas no válido.')
        for q,item in zip(expected,p['items']):
            a=item['answer']; expected_item=dict(q,answer=a)
            if q['type']=='choice':expected_item['answer_text']=next((o['text'] for o in q['options'] if o['id']==a),None)
            if item!=expected_item:raise EvaluationError('Variante, orden o alternativas no coinciden.')
            if a is not None:
                if not validate_answer(q,a):raise EvaluationError('Respuesta vacía no normalizada.')
                n+=1
        if p['total']!=len(expected) or p['answered']!=n:raise EvaluationError('Conteo de respuestas inconsistente.')
        start=datetime.fromisoformat(p['started_at_utc']);saved=datetime.fromisoformat(p['saved_at_utc'])
        if start.utcoffset() is None or saved.utcoffset() is None or saved<start:raise EvaluationError('Fechas no válidas.')
        if p['kind']=='entrega':
            end=datetime.fromisoformat(p['finalized_at_utc'])
            if end.utcoffset() is None or end!=saved:raise EvaluationError('Fecha de finalización no válida.')
        elif p['finalized_at_utc'] is not None:raise EvaluationError('Respaldo no válido.')
        return p
    except EvaluationError:raise
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError):raise EvaluationError('Archivo de evaluación no válido.') from None
