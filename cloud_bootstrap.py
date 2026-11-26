"""Create one strictly synthetic, temporary registry per Cloud Python process."""
from __future__ import annotations
import csv
import hashlib
import hmac
import io
import tempfile
import threading
from collections import Counter
from pathlib import Path
from preparar_demo import demo_rows
from workspace import init_workspace, import_roster, create_activity, set_gate, list_activities, load_bundle, lock_workspace
from evaluation_engine import Store

ROOT = Path(__file__).resolve().parent
N_DEMO = 21
ACTIVITY_IDS = ('EEE-2026-T1-PRACTICA', 'EEE-EJEMPLO-02')
_LOCK = threading.Lock()
_TEMP = None
_WORKSPACE = None
_LOCK_FD = None


def token_digest(secret):
    if not isinstance(secret, str) or len(secret) < 24 or len(secret) > 128:
        raise ValueError('DEMO token must have 24–128 characters')
    return hashlib.sha256(secret.encode('utf-8')).hexdigest()


def authorized(candidate, digest):
    return isinstance(candidate, str) and len(candidate) <= 128 and hmac.compare_digest(
        hashlib.sha256(candidate.encode('utf-8')).hexdigest(), digest)


def workspace():
    """Seed once; no caller-supplied path, roster, signing key or recipient."""
    global _TEMP, _WORKSPACE, _LOCK_FD
    with _LOCK:
        if _WORKSPACE is not None:
            return _WORKSPACE
        tmp = tempfile.TemporaryDirectory(prefix='eee-v201-cloud-demo-')
        root = Path(tmp.name) / 'workspace'
        try:
            init_workspace(root, 'demo')
            data = io.StringIO(newline='')
            w = csv.writer(data)
            w.writerow(['rut', 'correo'])
            w.writerows(demo_rows(N_DEMO))
            import_roster(root, 'DEMO', data.getvalue().encode('utf-8'))
            for filename, expected in zip(('practica.json', 'actividad_ejemplo.json'), ACTIVITY_IDS):
                aid, n, _ = create_activity(root, 'DEMO', ROOT/'examples'/filename, ROOT/'examples/figures')
                if aid != expected or n != N_DEMO:
                    raise ValueError('Unexpected demo activity')
                set_gate(root, aid, True)
            if {a['id'] for a in list_activities(root)} != set(ACTIVITY_IDS):
                raise ValueError('Unexpected demo catalog')
            for aid in ACTIVITY_IDS:
                _, activity, cfg = load_bundle(root, aid)
                if cfg.mode != 'demo' or cfg.professor_email or cfg.roster != dict(demo_rows(N_DEMO)) or activity.data['graded']:
                    raise ValueError('Non-synthetic configuration')
            fd = lock_workspace(root)
        except BaseException:
            tmp.cleanup()
            raise
        _TEMP, _WORKSPACE, _LOCK_FD = tmp, root, fd
        return root


def audit_summary(root):
    """Read-only synthetic counters. No identities, answers, tokens or keys returned."""
    if root != workspace():
        raise ValueError('Only temporary DEMO allowed')
    result = {'version': '2.0.1-cloud-demo', 'mode': 'demo', 'storage': 'temporary', 'activities': []}
    for aid in ACTIVITY_IDS:
        d, a, cfg = load_bundle(root, aid)
        store = Store(d/'activity.sqlite3', cfg, a, d)
        with store.connection() as c:
            c.execute('BEGIN')
            integrity = c.execute('PRAGMA quick_check').fetchone()[0]
            rows = store.all_attempts(c)
        counts = Counter('finalizada' if r['finalized_at'] else 'en curso' for r in rows)
        result['activities'].append({'id': aid, 'enabled': len(cfg.roster), 'sqlite': integrity,
            'not_started': len(cfg.roster)-len(rows), 'in_progress': counts['en curso'],
            'finalized': counts['finalizada'], 'complete_finalized': sum(bool(r['finalized_at']) and len(r['answers'])==len(a.questions) for r in rows),
            'unique_attempts': len({r['attempt_id'] for r in rows}),
            'unique_question_orders': len({tuple(q['id'] for q in r['questions']) for r in rows}),
            'unique_numeric_variants': len({tuple((q['id'], str(q.get('parameters'))) for q in r['questions'] if q['type']=='numeric') for r in rows}) if any(q['type']=='numeric' for q in a.questions) else None})
    return result
