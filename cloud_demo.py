"""Streamlit Community Cloud: controlled synthetic demo, never a real exam."""
import os
import runpy
from pathlib import Path
import streamlit as st
from cloud_bootstrap import workspace, token_digest, authorized, audit_summary

ROOT = Path(__file__).resolve().parent

try:
    digest = token_digest(st.secrets['EEE_DEMO_TOKEN'])
except Exception:
    st.title('Estructura y Evolución Estelar · DEMO')
    st.error('Instancia de prueba no configurada. Contacte al profesor.')
    st.stop()

if st.session_state.get('cloud_demo_auth') != digest:
    st.set_page_config(page_title='EEE · DEMO v2.0.1', page_icon='⭐')
    st.title('Estructura y Evolución Estelar · DEMO')
    st.caption('Pregrado · Universidad de La Serena · v2.0.1')
    st.warning('Ensayo técnico exclusivamente con datos ficticios. No ingrese nombres, RUT, correos ni respuestas personales reales. El almacenamiento es temporal; no se conserva después de un reinicio completo.')
    with st.form('cloud_demo_access'):
        candidate = st.text_input('Clave de acceso DEMO', type='password', max_chars=128)
        submitted = st.form_submit_button('Entrar al ensayo', type='primary')
    if submitted:
        if authorized(candidate, digest):
            st.session_state['cloud_demo_auth'] = digest
            st.rerun()
        st.error('Acceso no autorizado.')
    st.stop()

try:
    root = workspace()
except Exception:
    st.error('No se pudo iniciar el registro ficticio. Contacte al profesor.')
    st.stop()

# Always override any inherited workspace. No external roster/key/path is accepted.
os.environ['EEE_WORKSPACE'] = str(root)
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

# Execute the original, homologated student UI on every Streamlit rerun.
runpy.run_path(str(ROOT/'evaluaciones.py'), run_name='__main__')
