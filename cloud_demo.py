"""Streamlit Community Cloud: controlled synthetic demo, never a real exam."""
import runpy
from pathlib import Path
import streamlit as st
from cloud_bootstrap import (workspace, token_digest, audit_summary, teacher_workspace,
                             teacher_token_digest, access_for_candidate, authenticated_role)

ROOT = Path(__file__).resolve().parent

try:
    digest = token_digest(st.secrets['EEE_DEMO_TOKEN'])
except Exception:
    st.title('Estructura y Evolución Estelar · DEMO')
    st.error('Instancia de prueba no configurada. Contacte al profesor.')
    st.stop()

# Optional independent credential, kept only in Streamlit Secrets. A missing,
# malformed or identical teacher token never enables the teacher workspace.
try:
    teacher_digest = teacher_token_digest(st.secrets.get('EEE_TEACHER_TOKEN'), digest)
except Exception:
    teacher_digest = None
role = authenticated_role(st.session_state.get('cloud_access_v201'), digest, teacher_digest)
if role is None:
    # Never carry a student attempt or activity across a change of credentials.
    st.session_state.pop('cloud_access_v201', None)
    st.session_state.pop('cloud_demo_auth', None)
    for key in list(st.session_state.keys()):
        if key.startswith('ev_'):
            del st.session_state[key]
    st.set_page_config(page_title='EEE · DEMO v2.0.1', page_icon='⭐')
    st.title('Estructura y Evolución Estelar · DEMO')
    st.caption('Pregrado · Universidad de La Serena · v2.0.1')
    st.warning('Ensayo técnico exclusivamente con datos ficticios. No ingrese nombres, RUT, correos ni respuestas personales reales. El almacenamiento es temporal; no se conserva después de un reinicio completo.')
    with st.form('cloud_demo_access'):
        candidate = st.text_input('Clave de acceso DEMO', type='password', max_chars=128)
        submitted = st.form_submit_button('Entrar al ensayo', type='primary')
    if submitted:
        access = access_for_candidate(candidate, digest, teacher_digest)
        if access is not None:
            st.session_state['cloud_access_v201'] = access
            st.rerun()
        st.error('Acceso no autorizado.')
    st.stop()

try:
    # The synthetic class audit always describes the 21 student accounts.
    root = workspace() if role == 'student' or st.query_params.get('auditoria') == '1' else teacher_workspace()
except Exception:
    st.error('No se pudo iniciar el registro ficticio. Contacte al profesor.')
    st.stop()

if st.query_params.get('auditoria') == '1':
    st.set_page_config(page_title='EEE · Auditoría DEMO', page_icon='⭐')
    st.title('Auditoría técnica · DEMO v2.0.1')
    st.caption('Sólo recuentos técnicos de datos ficticios; sin administración ni identidades.')
    try:
        report = audit_summary(root)
        st.json(report)
        import json
        st.download_button('Descargar resumen DEMO', json.dumps(report, ensure_ascii=False, indent=2)+'\n', file_name='auditoria_demo_v201.json', mime='application/json', on_click='ignore')
    except Exception:
        st.error('No se pudo consultar el resumen del ensayo.')
    st.stop()

# Explicit, per-execution workspace selection; do not mutate os.environ because
# concurrent Streamlit sessions share a process. Only the authenticated launcher
# supplies this path; no path from the browser is accepted.
runpy.run_path(str(ROOT/'evaluaciones.py'), run_name='__main__',
               init_globals={'_EEE_CLOUD_WORKSPACE': str(root),
                             '_EEE_CLOUD_TEACHER': role == 'teacher'})
