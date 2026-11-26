"""Pseudonymous, temporary practice only. No names, RUTs or e-mails of real people."""
from __future__ import annotations
import csv, hashlib, hmac, io, json, re, tempfile, threading
from pathlib import Path
from preparar_demo import demo_rows
from workspace import init_workspace, import_roster, create_activity, set_gate, load_bundle, lock_workspace
from evaluation_engine import Store, EvaluationError

ROOT = Path(__file__).resolve().parent
ACTIVITY = 'EEE-2026-T1-PRACTICA'
N = 21
_LOCK = threading.Lock()
_TEMP = _WORKSPACE = _LOCK_FD = _FINGERPRINT = None


def parse_accounts(raw):
    if not isinstance(raw, str) or len(raw)>12000:
        raise ValueError('Configuración inválida')
    def unique(pairs):
        d = dict(pairs)
        if len(d)!=len(pairs): raise ValueError('Clave JSON duplicada')
        return d
    obj = json.loads(raw, object_pairs_hook=unique)
    if not isinstance(obj,dict) or set(obj)!={'schema','activity_id','accounts'} or obj['schema']!='eee.access.sha256.v1' or obj['activity_id']!=ACTIVITY:
        raise ValueError('Configuración inválida')
    rows = obj['accounts']
    if not isinstance(rows,list) or len(rows)!=N: raise ValueError('Se requieren 21 perfiles')
    out = {}
    for r in rows:
        if not isinstance(r,dict) or set(r)!={'id','sha256'}: raise ValueError('Perfil inválido')
        sid,digest = r['id'],r['sha256']
        if not isinstance(sid,str) or not re.fullmatch(r'EEE-[0-9A-F]{16}',sid) or not isinstance(digest,str) or not re.fullmatch(r'[a-f0-9]{64}',digest) or sid in out or digest in out.values():
            raise ValueError('Perfil inválido o duplicado')
        out[sid]=digest
    return dict(sorted(out.items()))


def identify(candidate, accounts, teacher_digest):
    if not isinstance(candidate,str) or not 24<=len(candidate)<=128: return None
    dig = hashlib.sha256(candidate.encode('utf-8')).hexdigest()
    if teacher_digest and hmac.compare_digest(dig,teacher_digest): return ('teacher','DOCENTE',dig)
    if not re.fullmatch(r'[A-Za-z0-9_-]{32}',candidate): return None
    for sid,expected in accounts.items():
        if hmac.compare_digest(dig,expected): return ('student',sid,dig)
    return None


def session_identity(value, accounts, teacher_digest):
    if not isinstance(value,(tuple,list)) or len(value)!=3 or not all(isinstance(x,str) for x in value): return None
    role,sid,dig=value
    expected = teacher_digest if role=='teacher' and sid=='DOCENTE' else accounts.get(sid) if role=='student' else None
    if not expected or not re.fullmatch(r'[a-f0-9]{64}',dig) or not hmac.compare_digest(expected,dig): return None
    return role,sid


def identity_for(sid,accounts,teacher=False):
    # Synthetic placeholders keep the homologated Store API intact; only the
    # opaque identifier is linked to a person, and that mapping is offline.
    if teacher:
        if sid!='DOCENTE': raise ValueError('Perfil inválido')
        rut,email=demo_rows(N+1)[-1]
        return ('Profesor de prueba',rut,email)
    if sid not in accounts: raise ValueError('Perfil inválido')
    rut,email=demo_rows(N)[list(sorted(accounts)).index(sid)]
    return (sid,rut,email)


def read_owned(store, token, identity):
    r=store.read(token)
    if (r['name'],r['rut'],r['email'])!=tuple(identity):
        raise EvaluationError('No se pudo recuperar este intento con su acceso personal.')
    return r


def practice_workspace(accounts):
    global _TEMP,_WORKSPACE,_LOCK_FD,_FINGERPRINT
    fingerprint=hashlib.sha256(json.dumps(accounts,sort_keys=True).encode()).hexdigest()
    with _LOCK:
        if _WORKSPACE is not None:
            if fingerprint!=_FINGERPRINT: raise ValueError('La configuración cambió. Contacte al profesor.')
            return _WORKSPACE
        if len(accounts)!=N: raise ValueError('Registro incompleto')
        tmp=tempfile.TemporaryDirectory(prefix='eee-codes-practice-')
        root=Path(tmp.name)/'workspace'
        try:
            init_workspace(root,'demo')
            s=io.StringIO(newline='');w=csv.writer(s);w.writerow(['rut','correo'])
            w.writerows(demo_rows(N));import_roster(root,'PRACTICA',s.getvalue().encode())
            manifest=json.loads((ROOT/'examples/practica.json').read_text(encoding='utf-8'))
            if manifest['id']!=ACTIVITY or manifest['graded'] or len(manifest['questions'])!=5: raise ValueError('Actividad inválida')
            manifest['title']='Simulacro de la Prueba 3'
            manifest['instructions']='Actividad de familiarización sin calificación. Practique el guardado, la recuperación, la revisión y la descarga del archivo final. No envíe correos ni incluya datos personales en sus respuestas.'
            path=Path(tmp.name)/'practice.json';path.write_text(json.dumps(manifest,ensure_ascii=False),encoding='utf-8')
            aid,n,_=create_activity(root,'PRACTICA',path,ROOT/'examples/figures')
            if aid!=ACTIVITY or n!=N: raise ValueError('Actividad inválida')
            set_gate(root,aid,True)
            fd=lock_workspace(root)
        except BaseException:
            tmp.cleanup();raise
        _TEMP,_WORKSPACE,_LOCK_FD,_FINGERPRINT=tmp,root,fd,fingerprint
        return root


def audit(accounts):
    root=practice_workspace(accounts)
    d,a,cfg=load_bundle(root,ACTIVITY)
    store=Store(d/'activity.sqlite3',cfg,a,d)
    with store.connection() as c:
        c.execute('BEGIN')
        integrity=c.execute('PRAGMA quick_check').fetchone()[0]
        rows=store.all_attempts(c)
    f=sum(bool(r['finalized_at']) for r in rows)
    return {'version':'2.0.1-cloud-codes','mode':'practice','storage':'temporary','activities':[{'id':ACTIVITY,'enabled':N,'sqlite':integrity,'not_started':N-len(rows),'in_progress':len(rows)-f,'finalized':f,'complete_finalized':sum(bool(r['finalized_at']) and len(r['answers'])==len(a.questions) for r in rows)}]}
