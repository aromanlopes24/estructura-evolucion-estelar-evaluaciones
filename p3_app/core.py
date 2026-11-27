"""EEE P3 R01: independent mirror; encrypted question bundle, per-profile assignments,
transactional encrypted attempts and signed snapshots. No grade key on server.
"""
from __future__ import annotations
import base64, copy, hashlib, hmac, itertools, json, os, random, re, secrets, sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from privacy import derive, seal, unseal, blind_index
from evaluation_config import EvaluationError

VERSION='P3-R01-mirror-1'  # receipt protocol remains compatible with R01
RELEASE='P3-R04D-operacional-1'
EXAM='EEE-2026-P3-R01'
N=21
TZ=ZoneInfo('America/Santiago')
OPEN=datetime(2026,12,3,9,45,tzinfo=TZ).astimezone(timezone.utc)
CLOSE=datetime(2026,12,3,11,15,tzinfo=TZ).astimezone(timezone.utc)
DECLARATION='Declaro que realizo esta evaluación personalmente, sin la ayuda de terceros, y que las respuestas entregadas son de mi propia autoría.'
ACK_LABEL='He leído y comprendido las instrucciones y los criterios de evaluación de esta prueba.'
INSTRUCTIONS_VERSION='P3-R04D-instrucciones-20261127'
INSTRUCTIONS=(
    'La evaluación es individual. Las respuestas deben ser de autoría propia.',
    'La prueba contiene 25 preguntas de selección única, con orden individualizado. Cada alternativa correcta vale 3,2 puntos; la justificación es facultativa y aporta 0, 0,4 o 0,8 puntos según su validez física, incluso si la alternativa es incorrecta o está en blanco. No hay descuento adicional por respuestas incorrectas.',
    'Puntaje máximo: 100. Escala de 1,0 a 7,0, exigencia del 60 %. Se redondea sólo la nota final a una décima. Con las 25 alternativas correctas y sin justificaciones se obtienen 80 puntos (nota 5,5).',
    'La prueba abre el jueves 3 de diciembre de 2026 a las 09:45 y cierra a las 11:15 (hora de Chile continental, America/Santiago). Si entra tarde, el cierre no se desplaza.',
    'Responda primero las alternativas si lo desea y utilice el tiempo restante para justificar y revisar. Una o dos frases fundamentadas, o una relación matemática interpretada, bastan.',
    'Pulse Guardar después de cada respuesta o edición y compruebe la confirmación. Se conservan las respuestas guardadas en el servidor y un respaldo cifrado automático en este navegador. Use una ventana normal, no privada.',
    'Conserve en privado el código de recuperación. Si se interrumpe la conexión, vuelva con el mismo navegador. Si el servidor pierde el intento, el profesor puede autorizar la restauración del respaldo local; no borre los datos del navegador.',
    'A las 11:15 se bloquean los nuevos intentos y los cambios de respuestas. Reserve tiempo para guardar, revisar y finalizar. Después del cierre sólo se puede finalizar y descargar lo ya guardado.',
    'Descargue un único JSON de entrega definitiva y envíelo desde su correo institucional a aroman@userena.cl, conforme a las instrucciones de Moodle. No modifique el archivo ni envíe códigos personales o de recuperación. La descarga no envía correo automáticamente.'
)
AAD=b'EEE-P3-R01:contenido:v1'
MAGIC=b'EEEP3ENC1\x00'
BUNDLE_FIELDS={'schema','exam_id','source_sha256','content','figures'}
CONTENT_FIELDS={'course','exam','date','time_local','timezone','duration_minutes','estimated_resolution_minutes','version','status','instructions','items'}
Q_FIELDS={'id','number','title','prompt','options','justification_prompt','figure','figure_caption','points'}
SID_RE=r'EEE-[0-9A-F]{16}'
HEX_RE=r'[a-f0-9]{64}'


def now(): return datetime.now(timezone.utc)
def stamp(t): return t.astimezone(timezone.utc).isoformat(timespec='seconds')
def canonical(v): return json.dumps(v,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
def sha(v): return hashlib.sha256(v).hexdigest()
def signature(key,v): return hmac.new(key,canonical(v),hashlib.sha256).hexdigest()
def key_bytes(value):
    if not isinstance(value,str) or not re.fullmatch(HEX_RE,value): raise EvaluationError('Clave de configuración no válida.')
    return bytes.fromhex(value)

def instructions_digest():
    return sha(canonical([INSTRUCTIONS_VERSION,ACK_LABEL,DECLARATION,list(INSTRUCTIONS)]))

def content_available(mode, t):
    # Before official opening, neither student nor teacher UI loads the bank.
    return mode=='ensayo' or (mode=='oficial' and t>=OPEN)

def acknowledgement_slot(master,mode,sid):
    return signature(derive(master,'p3/instructions-slot'),[EXAM,mode,sid,instructions_digest()])

def acknowledge(master,mode,sid,t,read,declared):
    if read is not True or declared is not True or mode not in ('ensayo','docente','oficial'):
        raise EvaluationError('Confirme la lectura de las instrucciones y la declaración de autoría.')
    if mode=='oficial' and t<OPEN:raise EvaluationError('La confirmación estará disponible al abrirse la evaluación.')
    if mode=='oficial' and t>=CLOSE:raise EvaluationError('El plazo de inicio ha terminado.')
    p={'schema':'eee.p3.instructions/1','exam_id':EXAM,'mode':mode,'profile_id':sid,'version':INSTRUCTIONS_VERSION,'instructions_sha256':instructions_digest(),'accepted_at_utc':stamp(t),'read_understood':True,'declared':True}
    return {'payload':p,'hmac_sha256':signature(derive(derive(master,'p3/'+mode),'instructions'),p)}

def verify_ack_key(key,mode,sid,record,t):
    try:
        p=record['payload']
        if set(record)!={'payload','hmac_sha256'} or set(p)!={'schema','exam_id','mode','profile_id','version','instructions_sha256','accepted_at_utc','read_understood','declared'}:raise ValueError()
        if (p['schema'],p['exam_id'],p['mode'],p['profile_id'],p['version'],p['instructions_sha256'])!=('eee.p3.instructions/1',EXAM,mode,sid,INSTRUCTIONS_VERSION,instructions_digest()):raise ValueError()
        if p['read_understood'] is not True or p['declared'] is not True:raise ValueError()
        if not hmac.compare_digest(record['hmac_sha256'],signature(derive(key,'instructions'),p)):raise ValueError()
        accepted=datetime.fromisoformat(p['accepted_at_utc'])
        if accepted.utcoffset() is None or accepted>t or (mode=='oficial' and not OPEN<=accepted<CLOSE):raise ValueError()
        return True
    except (ValueError,TypeError,KeyError,AttributeError):return False

def verify_ack(master,mode,sid,record,t):
    return verify_ack_key(derive(master,'p3/'+mode),mode,sid,record,t)

def strict_json(raw):
    def unique(pairs):
        d=dict(pairs)
        if len(d)!=len(pairs):raise EvaluationError('JSON con claves duplicadas.')
        return d
    return json.loads(raw,object_pairs_hook=unique,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('Número no válido')))

def accounts_from(raw,activity=None):
    try:
        if not isinstance(raw,str) or len(raw)>12000:raise ValueError()
        obj=strict_json(raw)
        if set(obj)!={'schema','activity_id','accounts'} or obj['schema']!='eee.access.sha256.v1':raise ValueError()
        if activity is not None and obj['activity_id']!=activity:raise ValueError()
        rows=obj['accounts']
        if not isinstance(rows,list) or len(rows)!=N:raise ValueError()
        out={}
        for r in rows:
            if set(r)!={'id','sha256'}:raise ValueError()
            sid,dig=r['id'],r['sha256']
            if not re.fullmatch(SID_RE,sid) or not re.fullmatch(HEX_RE,dig) or sid in out or dig in out.values():raise ValueError()
            out[sid]=dig
        return dict(sorted(out.items()))
    except (TypeError,ValueError,KeyError,AttributeError):raise EvaluationError('Registro de códigos no válido.') from None

def token_digest(candidate):
    if not isinstance(candidate,str) or not 24<=len(candidate)<=128:return None
    return sha(candidate.encode('utf-8'))

def identify(candidate,accounts,teacher_digest):
    d=token_digest(candidate.strip() if isinstance(candidate,str) else candidate)
    if not d:return None
    if teacher_digest and hmac.compare_digest(d,teacher_digest):return ('teacher','DOCENTE',d)
    if not re.fullmatch(r'[A-Za-z0-9_-]{32}',candidate.strip()):return None
    for sid,digest in accounts.items():
        if hmac.compare_digest(d,digest):return ('student',sid,d)
    return None

def session_role(value,accounts,teacher_digest):
    if not isinstance(value,(tuple,list)) or len(value)!=3 or not all(isinstance(x,str) for x in value):return None
    role,sid,d=value
    expected=teacher_digest if role=='teacher' and sid=='DOCENTE' else accounts.get(sid) if role=='student' else None
    return (role,sid) if expected and hmac.compare_digest(expected.encode(),d.encode()) else None

class Bank:
    def __init__(self,obj):
        if not isinstance(obj,dict) or set(obj)!=BUNDLE_FIELDS or obj['schema']!='eee.p3.bundle/1' or obj['exam_id']!=EXAM or not re.fullmatch(HEX_RE,obj['source_sha256']):raise EvaluationError('Paquete de preguntas no válido.')
        content=obj['content']
        if not isinstance(content,dict) or set(content)!=CONTENT_FIELDS or content['version']!='r01' or content['date']!='2026-12-03' or content['timezone']!='America/Santiago' or content['duration_minutes']!=90:raise EvaluationError('Versión de examen no válida.')
        if not isinstance(content['items'],list) or len(content['items'])!=25:raise EvaluationError('Se requieren 25 preguntas.')
        self.items={};names=set()
        for q in content['items']:
            if not isinstance(q,dict) or set(q)!=Q_FIELDS or not re.fullmatch(r'B0[1-8]-P0[1-7]',q['id']) or q['id'] in self.items or q['points']!=10:raise EvaluationError('Pregunta no válida.')
            if not all(isinstance(q[k],str) and q[k].strip() for k in ('title','prompt','justification_prompt')):raise EvaluationError('Pregunta incompleta.')
            if not isinstance(q['options'],list) or len(q['options'])!=4 or any(not isinstance(o,dict) or set(o)!={'id','text'} or not isinstance(o['text'],str) or not o['text'].strip() for o in q['options']) or {o['id'] for o in q['options']}!={'o1','o2','o3','o4'}:raise EvaluationError('Alternativas no válidas.')
            if q['figure'] is not None:
                if not re.fullmatch(r'[A-Za-z0-9_]+\.png',q['figure']):raise EvaluationError('Nombre de figura no válido.')
                names.add(q['figure'])
            self.items[q['id']]=copy.deepcopy(q)
        if {q['number'] for q in self.items.values()}!=set(range(1,26)) or len(names)!=8 or set(obj['figures'])!=names:raise EvaluationError('Figuras o numeración no válidas.')
        self.figures={}
        for name,data in obj['figures'].items():
            b=base64.b64decode(data,validate=True)
            if not b.startswith(b'\x89PNG\r\n\x1a\n') or len(b)>5_000_000:raise EvaluationError('Figura no válida.')
            self.figures[name]=b
        self.digest=sha(canonical(obj));self.source_sha256=obj['source_sha256'];self.instructions=content['instructions']


def encrypt_bundle(obj,key):
    Bank(obj); nonce=os.urandom(12)
    return MAGIC+nonce+AESGCM(key).encrypt(nonce,canonical(obj),AAD)

def decrypt_bundle(blob,key):
    try:
        if not blob.startswith(MAGIC) or not 28<len(blob)-len(MAGIC)<=16_000_000:raise ValueError()
        n=len(MAGIC);raw=AESGCM(key).decrypt(blob[n:n+12],blob[n+12:],AAD)
        return Bank(strict_json(raw))
    except (InvalidTag,ValueError,TypeError,KeyError):raise EvaluationError('No se pudo verificar el contenido cifrado.') from None


def all_orders(bank,ids,key):
    """All 21 different question orders; 21 of 24 different permutations per item.
    Use domain-separated HMAC seeds and reject duplicate question sequences.
    No client-side randomness, no reordering on rerun or recovery.
    """
    ids=sorted(ids)
    if not 1<=len(ids)<=24 or len(set(ids))!=len(ids):raise EvaluationError('Registro incompatible con cuatro alternativas.')
    out={}; used=set();qids=sorted(bank.items)
    for sid in ids:
        counter=0
        while True:
            arr=qids[:];random.Random(signature(key,['questions',bank.digest,sid,counter])).shuffle(arr)
            tup=tuple(arr)
            if tup not in used:break
            counter+=1
        used.add(tup);out[sid]={'questions':arr,'options':{}}
    for qid in qids:
        perms=list(itertools.permutations(('o1','o2','o3','o4')))
        random.Random(signature(key,['alternatives',bank.digest,qid])).shuffle(perms)
        for sid,perm in zip(ids,perms):out[sid]['options'][qid]=list(perm)
    return out


def question_view(bank,assignment,qid):
    q=copy.deepcopy(bank.items[qid]);q.pop('number')
    opts={o['id']:o for o in q['options']};q['options']=[opts[x] for x in assignment['options'][qid]]
    return q

class Backend:
    """Local SQLite in rehearsal, optional PostgreSQL for a durable official host.
    The PostgreSQL path requires a validated, institutionally authorized service.
    """
    def __init__(self,path=None,dsn=None):
        if (path is None)==(dsn is None):raise EvaluationError('Seleccione un almacenamiento.')
        self.pg=dsn is not None;self.dsn=dsn;self.path=None
        if self.pg:
            import psycopg
            from psycopg.conninfo import conninfo_to_dict
            cfg=conninfo_to_dict(dsn)
            if cfg.get('sslmode')!='verify-full':raise EvaluationError('PostgreSQL requiere sslmode=verify-full y una CA confiable.')
            self.driver=psycopg
        else:
            self.path=Path(path).resolve();self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
            fd=os.open(self.path,os.O_CREAT|os.O_WRONLY,0o600);os.close(fd);os.chmod(self.path,0o600)
            c=sqlite3.connect(self.path,timeout=20)
            try:c.execute('PRAGMA journal_mode=WAL');c.commit()
            finally:c.close()
    def sql(self,c,query,args=()):return c.execute(query.replace('?', '%s') if self.pg else query,args)
    @contextmanager
    def tx(self,write=False):
        if self.pg:c=self.driver.connect(self.dsn,connect_timeout=10)
        else:
            c=sqlite3.connect(self.path,timeout=20);c.execute('PRAGMA synchronous=FULL');c.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
        try:
            yield c;c.commit()
        except BaseException:
            c.rollback();raise
        finally:c.close()

class Store:
    """A separate, encrypted namespace per mode. Server time is checked inside writes."""
    def __init__(self,backend,bank,ids,master,mode,clock=now,*,allow_ephemeral_official=False):
        if mode not in ('ensayo','docente','oficial'):raise EvaluationError('Modo no válido.')
        if mode=='oficial' and not backend.pg and not allow_ephemeral_official:raise EvaluationError('La evaluación oficial exige almacenamiento persistente configurado.')
        if mode=='docente' and list(ids)!=['DOCENTE']:raise EvaluationError('Registro docente inválido.')
        if mode!='docente' and (len(ids)!=N or any(not re.fullmatch(SID_RE,x) for x in ids)):raise EvaluationError('Registro de 21 perfiles requerido.')
        self.backend=backend;self.bank=bank;self.ids=tuple(sorted(ids));self.mode=mode;self.clock=clock
        self.namespace=EXAM+'-'+mode
        self.key=derive(master,'p3/'+mode)
        self.sign_key=derive(self.key,'receipt')
        self.assignments=all_orders(bank,self.ids,derive(self.key,'assignments'))
        self.fingerprint=signature(self.key,[VERSION,self.namespace,bank.digest,self.ids,stamp(OPEN),stamp(CLOSE)])
        s=backend.sql
        with backend.tx(True) as c:
            if backend.pg:s(c,'SELECT pg_advisory_xact_lock(2736031201)')
            s(c,'CREATE TABLE IF NOT EXISTS eee_p3_config (namespace TEXT PRIMARY KEY, fingerprint TEXT NOT NULL)')
            s(c,'CREATE TABLE IF NOT EXISTS eee_p3_attempts (namespace TEXT NOT NULL, sid_index TEXT NOT NULL, attempt_id TEXT NOT NULL, recovery_index TEXT NOT NULL, encrypted '+('BYTEA' if backend.pg else 'BLOB')+' NOT NULL, PRIMARY KEY(namespace,sid_index), UNIQUE(namespace,attempt_id), UNIQUE(namespace,recovery_index))')
            s(c,'INSERT INTO eee_p3_config VALUES (?,?) ON CONFLICT (namespace) DO NOTHING',(self.namespace,self.fingerprint))
            if s(c,'SELECT fingerprint FROM eee_p3_config WHERE namespace=?',(self.namespace,)).fetchone()[0]!=self.fingerprint:raise EvaluationError('La configuración cambió: no se abre ni se reemplaza el registro existente.')
    def _sid(self,sid):
        if sid not in self.ids:raise EvaluationError('Acceso no autorizado.')
        return blind_index(self.key,'p3-profile',sid)
    def _recovery(self,code):
        if not isinstance(code,str) or not re.fullmatch(r'[A-Za-z0-9_-]{32,128}',code.strip()):raise EvaluationError('Código de recuperación no válido.')
        return blind_index(self.key,'p3-recovery',code.strip())
    def _context(self,idx,attempt,rec):return f'{self.namespace}/{self.bank.digest}/{idx}/{attempt}/{rec}'
    def _decode(self,row,sid=None):
        idx,aid,rec,blob=row
        r=strict_json(unseal(self.key,blob,self._context(idx,aid,rec)))
        if r['attempt_id']!=aid or self._sid(r['sid'])!=idx or (sid is not None and r['sid']!=sid) or r['assignment']!=self.assignments[r['sid']]:raise EvaluationError('Registro no verificable.')
        return r
    def _lookup(self,c,sid,code=None,write=False):
        q='SELECT sid_index,attempt_id,recovery_index,encrypted FROM eee_p3_attempts WHERE namespace=? AND sid_index=?'
        row=self.backend.sql(c,q+(' FOR UPDATE' if write and self.backend.pg else ''),(self.namespace,self._sid(sid))).fetchone()
        if row is None:raise EvaluationError('No se encontró un intento para este acceso.')
        if code is not None and not hmac.compare_digest(row[2],self._recovery(code)):raise EvaluationError('Código de recuperación no corresponde a este acceso.')
        return row,self._decode(row,sid)
    def _update(self,c,row,r):
        idx,aid,rec,_=row;blob=seal(self.key,canonical(r),self._context(idx,aid,rec))
        self.backend.sql(c,'UPDATE eee_p3_attempts SET encrypted=? WHERE namespace=? AND sid_index=?',(blob,self.namespace,idx))
    def _open(self,t):return self.mode!='oficial' or OPEN<=t<CLOSE
    def _read_allowed(self,t):
        if self.mode=='oficial' and t<OPEN:raise EvaluationError('La prueba todavía no está disponible.')
    def editable(self):return self._open(self.clock())
    def exists(self,sid):
        self._read_allowed(self.clock())
        with self.backend.tx() as c:return self.backend.sql(c,'SELECT 1 FROM eee_p3_attempts WHERE namespace=? AND sid_index=?',(self.namespace,self._sid(sid))).fetchone() is not None
    def start(self,sid,declared,acknowledgement=None):
        if declared is not True:raise EvaluationError('Confirme la declaración de autoría.')
        idx=self._sid(sid);recovery=secrets.token_urlsafe(32);rec=self._recovery(recovery);aid=secrets.token_hex(8).upper()
        with self.backend.tx(True) as c:
            t=self.clock()
            if not self._open(t):raise EvaluationError('No se admiten nuevos intentos fuera del horario.')
            if (self.mode=='oficial' or acknowledgement is not None) and not verify_ack_key(self.key,self.mode,sid,acknowledgement,t):raise EvaluationError('Confirme las instrucciones vigentes antes de iniciar.')
            r={'sid':sid,'attempt_id':aid,'started_at_utc':stamp(t),'saved_at_utc':stamp(t),'finalized_at_utc':None,'finish_reason':None,'assignment':self.assignments[sid],'answers':{},'revision':0}
            if acknowledgement is not None:r['instructions_ack']=copy.deepcopy(acknowledgement)
            blob=seal(self.key,canonical(r),self._context(idx,aid,rec))
            cur=self.backend.sql(c,'INSERT INTO eee_p3_attempts VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING',(self.namespace,idx,aid,rec,blob))
            if cur.rowcount!=1:raise EvaluationError('Ya existe un intento. Use su código de recuperación.')
        return recovery
    def read(self,sid,code):
        self._read_allowed(self.clock())
        if code is None:raise EvaluationError('Código de recuperación requerido.')
        with self.backend.tx() as c:return self._lookup(c,sid,code)[1]
    def save(self,sid,code,qid,option,justification):
        if code is None or qid not in self.bank.items:raise EvaluationError('Pregunta o recuperación inválida.')
        if not isinstance(option,str) or option not in ('','o1','o2','o3','o4') or not isinstance(justification,str) or len(justification)>1200:raise EvaluationError('Respuesta no válida.')
        j=justification.strip()
        with self.backend.tx(True) as c:
            row,r=self._lookup(c,sid,code,True);t=self.clock()
            if not self._open(t) or r['finalized_at_utc']:raise EvaluationError('La prueba está cerrada para cambios. Conserve o descargue lo guardado.')
            if option or j:r['answers'][qid]={'option':option,'justification':j}
            else:r['answers'].pop(qid,None)
            r['saved_at_utc']=stamp(t);r['revision']=r.get('revision',0)+1;self._update(c,row,r);return r
    def finish(self,sid,code,confirmed):
        if code is None or confirmed is not True:raise EvaluationError('Confirme la finalización.')
        with self.backend.tx(True) as c:
            row,r=self._lookup(c,sid,code,True);t=self.clock();self._read_allowed(t)
            if not r['finalized_at_utc']:
                r['revision']=r.get('revision',0)+1;r['finalized_at_utc']=stamp(t);r['finish_reason']='plazo_vencido_sin_cambios' if not self._open(t) else 'voluntaria'
                self._update(c,row,r)
            return r
    def counts(self,r):
        return sum(bool(x['option']) for x in r['answers'].values()),sum(bool(x['option'] and x['justification']) for x in r['answers'].values())
    def _snapshot(self,r,backup=False):
        if not backup and not r['finalized_at_utc']:raise EvaluationError('Finalice antes de descargar la entrega.')
        if backup and r['finalized_at_utc']:raise EvaluationError('Descargue la entrega final.')
        items=[]
        for qid in r['assignment']['questions']:
            q=question_view(self.bank,r['assignment'],qid);a=r['answers'].get(qid,{'option':'','justification':''})
            q.update(selected_option_id=a['option'] or None,selected_option_text=next((o['text'] for o in q['options'] if o['id']==a['option']),None),justification=a['justification'])
            items.append(q)
        marked,complete=self.counts(r)
        p={'schema':'eee.p3.delivery/1','version':VERSION,'exam_id':EXAM,'mode':self.mode,'kind':'respaldo' if backup else 'entrega','bank_sha256':self.bank.digest,'source_sha256':self.bank.source_sha256,'profile_id':r['sid'],'attempt_id':r['attempt_id'],'declaration':DECLARATION,'declared':True,'started_at_utc':r['started_at_utc'],'saved_at_utc':r['saved_at_utc'],'finalized_at_utc':r['finalized_at_utc'],'finish_reason':r['finish_reason'],'total':25,'selected':marked,'complete':complete,'items':items}
        if 'instructions_ack' in r:p['instructions_ack']=copy.deepcopy(r['instructions_ack'])
        out={'payload':p,'integrity_sha256':sha(canonical(p)),'server_hmac_sha256':signature(self.sign_key,p)}
        filename=f'{EXAM}_{self.mode}_{"RESPALDO" if backup else "ENTREGA"}_{r["attempt_id"]}.json'
        return filename,canonical(out)+b'\n'
    def export(self,sid,code,backup=False):return self._snapshot(self.read(sid,code),backup)
    def records(self):
        with self.backend.tx() as c:
            rows=self.backend.sql(c,'SELECT sid_index,attempt_id,recovery_index,encrypted FROM eee_p3_attempts WHERE namespace=?',(self.namespace,)).fetchall()
            return [self._decode(row) for row in rows]
    def audit(self):
        rows=self.records();f=sum(bool(r['finalized_at_utc']) for r in rows)
        integrity=None
        if not self.backend.pg:
            with self.backend.tx() as c:integrity=self.backend.sql(c,'PRAGMA quick_check').fetchone()[0]
        return {'version':VERSION,'release':RELEASE,'mode':self.mode,'storage':'postgresql' if self.backend.pg else 'sqlite','sqlite_integrity':integrity,'bank_sha256':self.bank.digest,'enabled':len(self.ids),'not_started':len(self.ids)-len(rows),'in_progress':len(rows)-f,'finalized':f,'complete_finalized':sum(bool(r['finalized_at_utc']) and self.counts(r)[1]==25 for r in rows),'unique_question_orders':len({tuple(r['assignment']['questions']) for r in rows}),'min_unique_option_orders_per_question':min(len({tuple(r['assignment']['options'][qid]) for r in rows}) for qid in self.bank.items),'total_pairs_saved':sum(self.counts(r)[1] for r in rows),'total_selected_saved':sum(self.counts(r)[0] for r in rows),'all_selected_finalized':sum(bool(r['finalized_at_utc']) and self.counts(r)[0]==25 for r in rows),'total_justifications_saved':sum(bool(x['justification'].strip()) for r in rows for x in r['answers'].values())}
    def snapshots(self):
        return [self._snapshot(r,backup=not r['finalized_at_utc']) for r in self.records()]


def verify_receipt(raw,master,bank,ids,mode):
    """Independent local check; no answer key required or stored on server."""
    obj=strict_json(raw);p=obj['payload'];sign=derive(derive(master,'p3/'+mode),'receipt')
    if not hmac.compare_digest(obj['integrity_sha256'],sha(canonical(p))) or not hmac.compare_digest(obj['server_hmac_sha256'],signature(sign,p)):raise EvaluationError('Firma o integridad no coincide.')
    if (p['schema'],p['version'],p['exam_id'],p['mode'],p['bank_sha256'],p['source_sha256'])!=('eee.p3.delivery/1',VERSION,EXAM,mode,bank.digest,bank.source_sha256) or p['profile_id'] not in ids:raise EvaluationError('Entrega de otra actividad o modo.')
    assignment=all_orders(bank,ids,derive(derive(master,'p3/'+mode),'assignments'))[p['profile_id']]
    if p['declared'] is not True or p['declaration']!=DECLARATION or p['kind'] not in ('respaldo','entrega') or not re.fullmatch(r'[A-F0-9]{16}',p['attempt_id']):raise EvaluationError('Declaración o intento no válido.')
    start=datetime.fromisoformat(p['started_at_utc']);saved=datetime.fromisoformat(p['saved_at_utc'])
    if start.utcoffset() is None or saved.utcoffset() is None or saved<start:raise EvaluationError('Fechas no válidas.')
    if mode=='oficial' and not (OPEN<=start<=saved<CLOSE):raise EvaluationError('Guardado fuera del plazo.')
    if mode=='oficial' or 'instructions_ack' in p:
        if not verify_ack(master,mode,p['profile_id'],p.get('instructions_ack'),start):raise EvaluationError('Confirmación de instrucciones no verificable.')
    if p['kind']=='entrega':
        end=datetime.fromisoformat(p['finalized_at_utc'])
        if end.utcoffset() is None or end<saved or p['finish_reason'] not in ('voluntaria','plazo_vencido_sin_cambios'):raise EvaluationError('Finalización no válida.')
        if mode=='oficial' and (end>=CLOSE)!=(p['finish_reason']=='plazo_vencido_sin_cambios'):raise EvaluationError('Motivo de finalización no válido.')
    elif p['finalized_at_utc'] is not None or p['finish_reason'] is not None:raise EvaluationError('Respaldo no válido.')
    if p['total']!=25 or len(p['items'])!=25:raise EvaluationError('Número de preguntas no válido.')
    m=c=0
    for qid,item in zip(assignment['questions'],p['items']):
        q=question_view(bank,assignment,qid);o=item['selected_option_id'];j=item['justification']
        if o not in (None,'o1','o2','o3','o4') or not isinstance(j,str) or len(j)>1200:raise EvaluationError('Respuesta no válida.')
        q.update(selected_option_id=o,selected_option_text=next((x['text'] for x in q['options'] if x['id']==o),None),justification=j)
        if item!=q:raise EvaluationError('Orden o contenido de pregunta no coincide.')
        m+=bool(o);c+=bool(o and j)
    if (m,c)!=(p['selected'],p['complete']):raise EvaluationError('Conteo inconsistente.')
    return p
