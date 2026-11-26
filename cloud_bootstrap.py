"""Create one strictly synthetic, temporary registry per Cloud Python process."""
from __future__ import annotations
import csv
import hashlib
import hmac
import io
import json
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
_TEACHER_TEMP = None
_TEACHER_WORKSPACE = None
_TEACHER_LOCK_FD = None
TEACHER_ACTIVITY_ID = "EEE-2026-T1-PRACTICA-DOCENTE"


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


# A teacher login is not a student login. Bind each authenticated session to
# its explicit role and digest, including after rotation of either secret.
def teacher_token_digest(secret, student_digest):
    try:
        value = token_digest(secret)
    except (TypeError, ValueError):
        return None
    return None if hmac.compare_digest(value, student_digest) else value


def access_for_candidate(candidate, student_digest, teacher_digest):
    if teacher_digest is not None and authorized(candidate, teacher_digest):
        return ('teacher', teacher_digest)
    if authorized(candidate, student_digest):
        return ('student', student_digest)
    return None


def authenticated_role(session, student_digest, teacher_digest):
    if not isinstance(session, (list, tuple)) or len(session) != 2:
        return None
    role, digest = session
    expected = {'student': student_digest, 'teacher': teacher_digest}.get(role) if isinstance(role, str) else None
    if not isinstance(digest, str) or expected is None:
        return None
    if hmac.compare_digest(digest.encode('utf-8'), expected.encode('utf-8')):
        return role
    return None


def teacher_workspace():
    """One private synthetic account and a separate copy of the five-question practice.

    Not a 22nd row in the student roster. Never uses student keys or a student DB.
    The cloned manifest marks the resulting exports unmistakably as teacher tests.
    """
    global _TEACHER_TEMP, _TEACHER_WORKSPACE, _TEACHER_LOCK_FD
    with _LOCK:
        if _TEACHER_WORKSPACE is not None:
            return _TEACHER_WORKSPACE
        tmp = tempfile.TemporaryDirectory(prefix='eee-v201-teacher-test-')
        root = Path(tmp.name) / 'workspace'
        try:
            init_workspace(root, 'demo')
            data = io.StringIO(newline='')
            w = csv.writer(data)
            w.writerow(['rut', 'correo'])
            teacher = demo_rows(N_DEMO + 1)[-1]
            w.writerow(teacher)
            import_roster(root, 'DOCENTE', data.getvalue().encode('utf-8'))
            manifest = json.loads((ROOT/'examples/practica.json').read_text(encoding='utf-8'))
            manifest['id'] = TEACHER_ACTIVITY_ID
            manifest['title'] = manifest['title'] + ' · prueba privada docente'
            manifest['instructions'] = ('Prueba privada del profesor, sin calificación y fuera de los recuentos '
                                        'del curso. Use sólo los datos ficticios de su perfil de prueba. '
                                        'Practique el guardado, la recuperación y la descarga. No envíe correos.')
            if manifest['graded']:
                raise ValueError('Teacher test must not be graded')
            path = Path(tmp.name)/'teacher_activity.json'
            path.write_text(json.dumps(manifest, ensure_ascii=False), encoding='utf-8')
            aid, n, _ = create_activity(root, 'DOCENTE', path, ROOT/'examples/figures')
            if aid != TEACHER_ACTIVITY_ID or n != 1:
                raise ValueError('Unexpected teacher test configuration')
            set_gate(root, aid, True)
            _, a, cfg = load_bundle(root, aid)
            if cfg.mode != 'demo' or cfg.professor_email or cfg.roster != dict([teacher]) or a.data['graded']:
                raise ValueError('Unexpected teacher test configuration')
            fd = lock_workspace(root)
        except BaseException:
            tmp.cleanup()
            raise
        _TEACHER_TEMP, _TEACHER_WORKSPACE, _TEACHER_LOCK_FD = tmp, root, fd
        return root
