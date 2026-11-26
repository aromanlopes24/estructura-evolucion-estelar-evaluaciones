"""Private persistent registry. All student data encrypted at rest; backups exclude keys."""
from __future__ import annotations
import csv, fcntl, hashlib, io, json, os, re, secrets, shutil, sqlite3, stat, tempfile
from contextlib import contextmanager, closing
from datetime import datetime, timezone
from pathlib import Path
from activity import valid_id, load_activity, check_roster_size, capacity, accepting, read_gate
from evaluation_config import load_config, normalize_rut, norm_email, EvaluationError
from evaluation_engine import Store, canonical
from privacy import seal, unseal
CODE_ROOT=Path(__file__).resolve().parent

def private_dir(p):
    p=Path(p).expanduser().absolute()
    if p.is_symlink() or not p.is_dir() or p.stat().st_uid!=os.getuid() or stat.S_IMODE(p.stat().st_mode)&0o077:raise EvaluationError('Directorio privado requerido (propietario actual, chmod 700).')
    return p

def private_file(p):
    p=Path(p)
    if p.is_symlink() or not p.is_file() or p.stat().st_uid!=os.getuid() or stat.S_IMODE(p.stat().st_mode)&0o077:raise EvaluationError(f'Archivo privado requerido: {p.name} (chmod 600).')
    return p

def write_new(path,data):
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())

def write_json(path,obj):write_new(path,canonical(obj)+b'\n')

def replace_json(path,obj):
    path=Path(path);private_file(path)
    fd,tmp=tempfile.mkstemp(prefix='.access-',dir=path.parent)
    try:
        with os.fdopen(fd,'wb') as f:f.write(canonical(obj)+b'\n');f.flush();os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def init_workspace(root,mode,email=''):
    root=Path(root).expanduser().resolve()
    if root.is_relative_to(CODE_ROOT) or mode not in ('demo','roster'):raise EvaluationError('Use un directorio privado fuera del código y un modo válido.')
    if mode=='roster':
        email=norm_email(email)
        if not email.endswith('@userena.cl'):raise EvaluationError('Use el correo institucional del profesor (@userena.cl).')
    else:email=''
    root.mkdir(parents=True,mode=0o700,exist_ok=False);private_dir(root)
    for name in ('turmas','activities','backups','keys','deleted'): (root/name).mkdir(mode=0o700)
    for name in ('turmas','activities'):(root/'keys'/name).mkdir(mode=0o700);(root/'deleted'/name).mkdir(mode=0o700)
    write_new(root/'.maintenance.lock',b'')
    write_json(root/'workspace.json',{'mode':mode,'professor_email':email,'schema':'eee-private-encrypted/1'})
    return root

def meta(root):
    root=private_dir(root);m=json.loads(private_file(root/'workspace.json').read_text())
    if set(m)!={'mode','professor_email','schema'} or m['schema']!='eee-private-encrypted/1' or m['mode'] not in ('demo','roster'):raise EvaluationError('Registro privado inválido o anterior; cree un registro nuevo.')
    if m['mode']=='roster' and not norm_email(m['professor_email']).endswith('@userena.cl'):raise EvaluationError('Correo del profesor inválido.')
    return m

def lock_workspace(root,exclusive=False):
    path=private_file(private_dir(root)/'.maintenance.lock');fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW)
    try:fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
    except BlockingIOError:os.close(fd);raise EvaluationError('Registro en uso. Detenga servidores de estudiantes y administración antes de eliminar datos.') from None
    return fd

@contextmanager
def maintenance(root,exclusive=False):
    fd=lock_workspace(root,exclusive)
    try:yield
    finally:os.close(fd)

def keypath(root,kind,id):return private_dir(private_dir(root/'keys')/kind)/(valid_id(id)+'.hex')

def read_key(root,kind,id):
    if (root/'deleted'/kind/valid_id(id)).exists():raise EvaluationError('Identificador retirado.')
    text=private_file(keypath(root,kind,id)).read_text().strip()
    if not re.fullmatch(r'[a-fA-F0-9]{64}',text):raise EvaluationError('Clave privada inválida.')
    return bytes.fromhex(text)

def new_key(root,kind,id):
    key=secrets.token_bytes(32);write_new(keypath(root,kind,id),(key.hex()+'\n').encode());return key

def roster_rows(source,mode):
    raw=source if isinstance(source,bytes) else Path(source).read_bytes()
    if len(raw)>1_000_000:raise EvaluationError('Lista demasiado grande.')
    rows=[];ruts=set();emails=set();reader=csv.DictReader(io.StringIO(raw.decode('utf-8-sig')))
    if not {'rut','correo'}<=set(reader.fieldnames or []):raise EvaluationError('CSV requiere rut,correo.')
    for row in reader:
        if not any(str(v or '').strip() for v in row.values()):continue
        r=normalize_rut(row['rut']);e=norm_email(row['correo'])
        if r in ruts or e in emails:raise EvaluationError('RUT o correo duplicado.')
        if not e.endswith('@example.invalid' if mode=='demo' else '@userena.cl'):raise EvaluationError('Dominio de correo incompatible con el modo del registro.')
        ruts.add(r);emails.add(e);rows.append((r,e,str(row.get('nombre','') or '').strip()))
    if not 1<=len(rows)<=120:raise EvaluationError('Se requieren entre 1 y 120 estudiantes.')
    return rows

def csv_data(rows):
    buf=io.StringIO();w=csv.writer(buf);w.writerow(['rut','correo','nombre']);w.writerows(rows);return buf.getvalue().encode('utf-8')

def cohort_data(root,tid):
    d=private_dir(private_dir(root/'turmas')/valid_id(tid));key=read_key(root,'turmas',tid)
    return unseal(key,private_file(d/'estudiantes.enc').read_bytes(),'roster/turma/'+tid)

def import_roster(root,tid,source):
    root=private_dir(root);m=meta(root);tid=valid_id(tid);rows=roster_rows(source,m['mode'])
    if (root/'deleted'/'turmas'/tid).exists():raise EvaluationError('Identificador retirado; utilice un ID nuevo.')
    dest=private_dir(root/'turmas')/tid;dest.mkdir(mode=0o700,exist_ok=False);created=False
    try:
        key=new_key(root,'turmas',tid);created=True;write_new(dest/'estudiantes.enc',seal(key,csv_data(rows),'roster/turma/'+tid))
    except Exception:
        shutil.rmtree(dest); 
        if created:keypath(root,'turmas',tid).unlink()
        raise
    return len(rows)

def activity_dir(root,aid):return private_dir(private_dir(root/'activities')/valid_id(aid))

def roster_context(a):return 'roster/activity/'+a.id+'/'+a.digest

def config_from(root,raw,key):
    m=meta(root);return load_config({'EEE_MODE':m['mode'],'EEE_ROSTER_CSV':raw.decode('utf-8'),'EEE_SIGNING_KEY':key.hex(),'EEE_PROFESSOR_EMAIL':m['professor_email']}.get)

def create_activity(root,tid,manifest,figdir):
    root=private_dir(root);tid=valid_id(tid);raw=cohort_data(root,tid);a=load_activity(manifest);rows=roster_rows(raw,meta(root)['mode']);check_roster_size(a,len(rows));target=root/'activities'/a.id
    if target.exists() or (root/'deleted'/'activities'/a.id).exists():raise EvaluationError('ID de actividad ya existe o fue retirado. Cree otro ID/revisión.')
    staged=Path(tempfile.mkdtemp(prefix='.new-',dir=private_dir(root/'activities')));created=False
    try:
        key=new_key(root,'activities',a.id);created=True;write_json(staged/'activity.json',a.data);write_new(staged/'estudiantes.enc',seal(key,raw,roster_context(a)));write_json(staged/'access.json',{'open':False,'published':False});write_json(staged/'class.json',{'turma':tid,'students':len(rows)})
        (staged/'figures').mkdir(mode=0o700);hashes={}
        for fig in sorted(a.figures):
            p=Path(figdir)/f'{fig}.png'
            if p.is_symlink() or not p.is_file() or p.stat().st_size>12_000_000:raise EvaluationError(f'Figura no disponible: {fig}.png')
            b=p.read_bytes()
            if not b.startswith(b'\x89PNG\r\n\x1a\n'):raise EvaluationError('Figura PNG inválida.')
            write_new(staged/'figures'/p.name,b);hashes[p.name]=hashlib.sha256(b).hexdigest()
        write_json(staged/'figures.json',hashes);cfg=config_from(root,raw,key);Store(staged/'activity.sqlite3',cfg,a,staged);staged.rename(target)
    except Exception:
        shutil.rmtree(staged,ignore_errors=True)
        if created:keypath(root,'activities',a.id).unlink(missing_ok=True)
        raise
    return a.id,len(rows),capacity(a,len(rows))

def activity_roster(root,d,a,key=None):
    return unseal(key if key is not None else read_key(root,'activities',a.id),private_file(d/'estudiantes.enc').read_bytes(),roster_context(a))

def load_bundle(root,aid,check_figures=True):
    d=activity_dir(root,aid);a=load_activity(private_file(d/'activity.json'))
    if a.id!=aid:raise EvaluationError('ID de manifiesto no coincide.')
    key=read_key(root,'activities',aid);cfg=config_from(root,activity_roster(root,d,a,key),key);check_roster_size(a,len(cfg.roster));private_file(d/'access.json');read_gate(d)
    if check_figures:
        hashes=json.loads(private_file(d/'figures.json').read_text())
        if set(hashes)!={f'{f}.png' for f in a.figures}:raise EvaluationError('Manifest de figuras no coincide.')
        for fn,h in hashes.items():
            if hashlib.sha256(private_file(d/'figures'/fn).read_bytes()).hexdigest()!=h:raise EvaluationError('Figura alterada: revise la versión de la actividad.')
    private_file(d/'activity.sqlite3');return d,a,cfg

def list_activities(root):
    result=[]
    for d in sorted(private_dir(root/'activities').iterdir()):
        if d.name.startswith('.') or not d.is_dir():continue
        if (root/'deleted'/'activities'/d.name).exists():continue
        d=activity_dir(root,d.name);a=load_activity(private_file(d/'activity.json'));n=json.loads(private_file(d/'class.json').read_text())['students']
        if not keypath(root,'activities',a.id).is_file():continue # fail closed after key deletion, even if data remain
        result.append({'id':a.id,'title':a.title,'kind':a.data['kind'],'graded':a.data['graded'],'open':accepting(d),'published':read_gate(d)[0]['published'],'students':n,'questions':len(a.questions),'distinct_order_capacity':capacity(a,n)})
    return result

def set_gate(root,aid,opened,opens_at=None,closes_at=None):
    d,_,_=load_bundle(root,aid);g={'open':bool(opened),'published':bool(opened) or read_gate(d)[0]['published'],'opens_at':opens_at,'closes_at':closes_at}
    for val in (opens_at,closes_at):
        if val is not None:
            try:dt=datetime.fromisoformat(val)
            except ValueError:raise EvaluationError('Fecha ISO 8601 inválida.') from None
            if dt.utcoffset() is None:raise EvaluationError('Incluya zona horaria.')
    if opens_at and closes_at and datetime.fromisoformat(opens_at)>=datetime.fromisoformat(closes_at):raise EvaluationError('Intervalo inválido.')
    replace_json(d/'access.json',g)

def status(root,aid):
    d,a,cfg=load_bundle(root,aid);store=Store(d/'activity.sqlite3',cfg,a,d)
    with store.connection() as c:
        rs={r['rut']:r for r in store.all_attempts(c)};integrity=c.execute('PRAGMA quick_check').fetchone()[0]
    names={r:name for r,_,name in roster_rows(activity_roster(root,d,a),cfg.mode)};rows=[]
    for rut,email in cfg.roster.items():
        r=rs.get(rut);rows.append({'rut':rut,'nombre':names.get(rut,''),'correo':email,'estado':'finalizada' if r and r['finalized_at'] else 'en curso' if r else 'sin iniciar','respondidas':len(r['answers']) if r else 0,'total':len(a.questions),'ultimo_guardado_utc':r['saved_at'] if r else ''})
    return integrity,rows

def backup(root,aid):
    d,a,cfg=load_bundle(root,aid);tag=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ');parent=private_dir(root/'backups')/aid;parent.mkdir(mode=0o700,exist_ok=True);target=private_dir(parent)/tag;target.mkdir(mode=0o700,exist_ok=False)
    try:
        for name in ('activity.json','estudiantes.enc','access.json','class.json','figures.json'):write_new(target/name,private_file(d/name).read_bytes())
        (target/'figures').mkdir(mode=0o700)
        for f in a.figures:write_new(target/'figures'/f'{f}.png',private_file(d/'figures'/f'{f}.png').read_bytes())
        write_new(target/'activity.sqlite3',b'')
        with closing(sqlite3.connect(d/'activity.sqlite3')) as src,closing(sqlite3.connect(target/'activity.sqlite3')) as dst:
            src.backup(dst)
            if dst.execute('PRAGMA quick_check').fetchone()[0]!='ok':raise EvaluationError('Backup no íntegro.')
        return target
    except Exception:shutil.rmtree(target,ignore_errors=True);raise

def deletion_plan(root,kind,id):
    root=private_dir(root);id=valid_id(id)
    if kind not in ('activities','turmas'):raise EvaluationError('Tipo inválido.')
    d=private_dir(root/kind)/id;k=keypath(root,kind,id);backups=private_dir(root/'backups')/id
    if not d.exists() and not k.exists() and not (kind=='activities' and backups.exists()):raise EvaluationError('No existe el objeto solicitado.')
    if d.exists():private_dir(d)
    if k.exists():private_file(k)
    if kind=='activities':
        if d.exists() and not (root/'deleted'/kind/id).exists() and read_gate(d)[0]['open']:raise EvaluationError('Cierre explícitamente los nuevos accesos antes de eliminar la actividad.')
        if backups.exists():private_dir(backups)
        n=len(list(backups.iterdir())) if backups.exists() else 0
        return {'tipo':'actividad','id':id,'backups_gestionados':n,'clave_presente':k.exists(),'ruta':str(d)}
    # Refuse deleting the reusable cohort until ALL its activity copies are retired.
    refs=[]
    for ad in private_dir(root/'activities').iterdir():
        if ad.name.startswith('.') or not ad.is_dir():continue
        if json.loads(private_file(private_dir(ad)/'class.json').read_text())['turma']==id:refs.append(ad.name)
    if refs:raise EvaluationError('La turma todavía tiene actividades: '+', '.join(sorted(refs))+'. Elimine primero las copias de actividad.')
    return {'tipo':'turma','id':id,'clave_presente':k.exists(),'ruta':str(d)}

def purge(root,kind,id,confirmation):
    """Only explicit offline administrative operation; never automatic. Excludes external copies."""
    root=private_dir(root);id=valid_id(id)
    if confirmation!='ELIMINAR '+id:raise EvaluationError('Confirmación exacta requerida.')
    with maintenance(root,True):
        plan=deletion_plan(root,kind,id);d=Path(plan['ruta']);k=keypath(root,kind,id)
        tomb=private_dir(root/'deleted'/kind)/id
        # Record intent first: ID cannot be re-used even if cleanup is interrupted.
        if not tomb.exists():write_json(tomb,{'id':id,'retired_at_utc':datetime.now(timezone.utc).isoformat(timespec='seconds')})
        # Delete sole managed root key first; copies in managed backups contain no key.
        if k.exists():private_file(k).unlink()
        if d.exists():shutil.rmtree(private_dir(d))
        if kind=='activities':
            b=private_dir(root/'backups')/id
            if b.exists():shutil.rmtree(private_dir(b))
        return dict(plan,eliminado=True)
