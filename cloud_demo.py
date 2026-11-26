"""Cloud practice with individual pseudonymous codes and isolated teacher access."""
import json
import runpy
from pathlib import Path
import streamlit as st
from cloud_bootstrap import teacher_workspace, token_digest
from cloud_codes import parse_accounts, identify, session_identity, identity_for, practice_workspace, audit

ROOT=Path(__file__).resolve().parent
try:
    teacher_digest=token_digest(st.secrets['EEE_TEACHER_TOKEN'])
except Exception:
    teacher_digest=None
try:
    accounts=parse_accounts(st.secrets['EEE_ACCESS_VERIFIERS_JSON'])
    if not teacher_digest or teacher_digest in accounts.values(): raise ValueError('Configuración no válida')
except Exception:
    accounts={}

identity=session_identity(st.session_state.get('cloud_code_access'),accounts,teacher_digest)
if identity is None:
    for key in list(st.session_state.keys()):
        if key.startswith('ev_') or key in ('cloud_access_v201','cloud_demo_auth','cloud_code_access'):
            del st.session_state[key]
    st.set_page_config(page_title='EEE · Simulacro P3',page_icon='⭐')
    st.title('Estructura y Evolución Estelar')
    st.caption('Pregrado · Universidad de La Serena')
    st.subheader('Simulacro de la Prueba 3 — sin calificación')
    st.info('Ingrese su código personal, disponible en Moodle. No ingrese su nombre, RUT ni correo. Conserve sus archivos descargados: el almacenamiento del servidor es temporal.')
    if not accounts: st.warning('El acceso de estudiantes todavía no está habilitado.')
    with st.form('cloud_code_login',clear_on_submit=True):
        candidate=st.text_input('Código personal de acceso',type='password',max_chars=128)
        submitted=st.form_submit_button('Entrar',type='primary')
    if submitted:
        access=identify(candidate.strip(),accounts,teacher_digest)
        if access is not None:
            st.session_state['cloud_code_access']=access
            st.rerun()
        st.error('Código no autorizado. Revise su código o contacte al profesor.')
    st.stop()
role,sid=identity
if st.query_params.get('auditoria')=='1':
    st.set_page_config(page_title='EEE · Auditoría privada',page_icon='⭐')
    if role!='teacher':
        st.error('Acceso reservado al profesor.');st.stop()
    st.title('Auditoría técnica · Simulacro P3')
    if not accounts: st.warning('Acceso de estudiantes todavía no configurado.');st.stop()
    try:
        report=audit(accounts);st.json(report)
        st.download_button('Descargar resumen',json.dumps(report,ensure_ascii=False,indent=2)+'\n',file_name='auditoria_simulacro.json',mime='application/json',on_click='ignore')
    except Exception:
        st.error('No se pudo consultar la auditoría.');st.stop()
    st.stop()
try:
    root=teacher_workspace() if role=='teacher' else practice_workspace(accounts)
    profile=identity_for(sid,accounts,teacher=role=='teacher')
except Exception:
    st.error('No se pudo iniciar el simulacro. Contacte al profesor.');st.stop()
runpy.run_path(str(ROOT/'evaluaciones.py'),run_name='__main__',init_globals={'_EEE_CLOUD_WORKSPACE':str(root),'_EEE_CLOUD_TEACHER':role=='teacher','_EEE_CODE_IDENTITY':profile})
