"""R02 browser checkpoint protocol. Encrypted, versioned cumulative snapshots.
Browser receives no recovery code, access code, signing key or answer key.
Restore only to an empty profile, with exact capsule-specific teacher grant.
"""
from __future__ import annotations
import base64, hmac, re
from datetime import datetime
from core import (EXAM, OPEN, CLOSE, canonical, sha, signature, strict_json,
                  EvaluationError, verify_ack_key)
from privacy import derive, seal, unseal

SCHEMA='eee.p3.browser/1'
MAX_TOKEN=180_000


def slot_for(store,sid):
    return signature(derive(store.key,'browser-slot'),[EXAM,store.bank.digest,store._sid(sid)])


def _context(store,sid):
    return SCHEMA+'/'+store.namespace+'/'+store.bank.digest+'/'+slot_for(store,sid)


def _key(store):return derive(store.key,'browser-capsule')


def make_packet(store,sid,code,r):
    if r['sid']!=sid or r['assignment']!=store.assignments[sid]:raise EvaluationError('Intento no verificable.')
    rec=store._recovery(code)
    # Sign the same canonical receipt used for the student's only final download.
    _,raw=store._snapshot(r,backup=not r['finalized_at_utc'])
    payload={'schema':SCHEMA,'mode':store.mode,'bank':store.bank.digest,
             'sid':sid,'recovery_index':rec,'record':r,'receipt_sha256':sha(raw)}
    token=base64.urlsafe_b64encode(seal(_key(store),canonical(payload),_context(store,sid))).decode('ascii')
    if len(token)>MAX_TOKEN:raise EvaluationError('Respaldo demasiado grande.')
    return {'aid':r['attempt_id'],'revision':r.get('revision',0),'token':token,'digest':sha(token.encode('ascii'))}


def grant_for(master,mode,bank_digest,reference):
    if mode not in ('ensayo','docente','oficial') or not isinstance(reference,str) or not re.fullmatch(r'[a-f0-9]{64}',reference):raise EvaluationError('Referencia no válida.')
    return signature(derive(derive(master,'p3/'+mode),'browser-grant'),[SCHEMA,EXAM,mode,bank_digest,reference])


def restore(store,sid,code,packet,grant):
    """Never overwrite an existing attempt. Trust only authenticated server time.
    The offline grant is tied to exact ciphertext; no client data can become a new save.
    After total DB loss, an old valid capsule may exist: teacher checks incident/reference.
    """
    try:
        if not isinstance(packet,dict) or set(packet)!={'aid','revision','token','digest'}:raise ValueError()
        token=packet['token'];ref=packet['digest']
        if not isinstance(token,str) or not 1<=len(token)<=MAX_TOKEN or not token.isascii():raise ValueError()
        if not isinstance(ref,str) or not hmac.compare_digest(ref,sha(token.encode('ascii'))):raise ValueError()
        expected=signature(derive(store.key,'browser-grant'),[SCHEMA,EXAM,store.mode,store.bank.digest,ref])
        if not isinstance(grant,str) or not hmac.compare_digest(expected,grant.strip()):raise EvaluationError('Autorización docente no válida para este respaldo.')
        p=strict_json(unseal(_key(store),base64.b64decode(token,altchars=b'-_',validate=True),_context(store,sid)))
        if set(p)!={'schema','mode','bank','sid','recovery_index','record','receipt_sha256'} or (p['schema'],p['mode'],p['bank'],p['sid'])!=(SCHEMA,store.mode,store.bank.digest,sid):raise ValueError()
        rec=store._recovery(code)
        if not hmac.compare_digest(rec,p['recovery_index']):raise EvaluationError('Código de recuperación no corresponde al respaldo.')
        r=p['record']
        if set(r)-{'sid','attempt_id','started_at_utc','saved_at_utc','finalized_at_utc','finish_reason','assignment','answers','revision','instructions_ack'}:raise ValueError()
        revision=r.get('revision',0)
        if type(revision) is not int or revision<0 or type(packet['revision']) is not int or packet['revision']!=revision or packet['aid']!=r['attempt_id'] or not re.fullmatch(r'[A-F0-9]{16}',r['attempt_id']) or r['sid']!=sid or r['assignment']!=store.assignments[sid]:raise ValueError()
        # Independently reconstruct the signed receipt from the record; exact match.
        _,raw=store._snapshot(r,backup=not r['finalized_at_utc'])
        if sha(raw)!=p['receipt_sha256']:raise ValueError()
        # Validate all times and answers using the authenticated record, no changes.
        if not set(r['answers'])<=set(store.bank.items):raise ValueError()
        for a in r['answers'].values():
            if set(a)!={'option','justification'} or a['option'] not in ('','o1','o2','o3','o4') or not isinstance(a['justification'],str) or len(a['justification'])>1200 or a['justification']!=a['justification'].strip() or not (a['option'] or a['justification']):raise ValueError()
        times=[datetime.fromisoformat(r[k]) for k in ('started_at_utc','saved_at_utc')]
        if r['finalized_at_utc'] is not None:times.append(datetime.fromisoformat(r['finalized_at_utc']))
        if any(t.utcoffset() is None for t in times) or times!=sorted(times):raise ValueError()
        if store.mode=='oficial' and not OPEN<=times[0]<=times[1]<CLOSE:raise ValueError()
        if store.mode=='oficial' or 'instructions_ack' in r:
            if not verify_ack_key(store.key,store.mode,sid,r.get('instructions_ack'),times[0]):raise ValueError()
        if len(times)==3:
            if r['finish_reason'] not in ('voluntaria','plazo_vencido_sin_cambios') or (store.mode=='oficial' and (times[2]>=CLOSE)!=(r['finish_reason']=='plazo_vencido_sin_cambios')):raise ValueError()
        elif r['finish_reason'] is not None:raise ValueError()
    except EvaluationError:raise
    except Exception:raise EvaluationError('Respaldo local no verificable.') from None
    idx=store._sid(sid);aid=r['attempt_id']
    with store.backend.tx(True) as c:
        t=store.clock();store._read_allowed(t)
        if any(x>t for x in times):raise EvaluationError('Fecha de respaldo no válida.')
        blob=seal(store.key,canonical(r),store._context(idx,aid,rec))
        cur=store.backend.sql(c,'INSERT INTO eee_p3_attempts VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING',(store.namespace,idx,aid,rec,blob))
        if cur.rowcount!=1:raise EvaluationError('Ya existe un intento en el servidor. No se permite reemplazarlo por un respaldo.')
    return r
