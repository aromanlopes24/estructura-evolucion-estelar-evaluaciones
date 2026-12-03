"""Streamlit student mirror, independent of the running five-question simulacro."""
from __future__ import annotations
import io, json, secrets, tempfile, time, zipfile
from pathlib import Path
from datetime import datetime
import streamlit as st
import streamlit.components.v1 as components
from local_checkpoint import slot_for,make_packet,restore
from core import (Bank, Backend, Store, EXAM, VERSION, RELEASE, DECLARATION, OPEN, CLOSE, TZ, now,
                  key_bytes, accounts_from, token_digest, identify, session_role, decrypt_bundle,
                  question_view, canonical, sha, EvaluationError, ACK_LABEL, INSTRUCTIONS,
                  content_available, acknowledgement_slot, acknowledge, verify_ack)

ROOT=Path(__file__).resolve().parent
st.set_page_config(page_title='EEE · Prueba 3',page_icon='⭐',layout='centered',initial_sidebar_state='expanded')
st.markdown('''<style>.block-container {padding-top:2rem;max-width:980px;}</style>''',unsafe_allow_html=True)

def stop_error(msg):
    st.error(msg);st.stop()

try:
    mode=st.secrets['EEE_P3_MODE']
    if mode not in ('ensayo','bloqueado','oficial'):raise ValueError()
    teacher_digest=token_digest(st.secrets['EEE_P3_TEACHER_TOKEN'])
    accounts=accounts_from(st.secrets['EEE_P3_ACCOUNTS_JSON'],EXAM)
    if not teacher_digest or teacher_digest in accounts.values():raise ValueError()
    # Official mode stays locked until explicit approval of either storage route.
    dsn=st.secrets.get('EEE_P3_DB_DSN','')
    browser_approved=st.secrets.get('EEE_P3_BROWSER_BACKUP_APPROVED') is True
    master=key_bytes(st.secrets['EEE_P3_STORAGE_KEY'])
    preflight_only=st.secrets.get('EEE_P3_PREFLIGHT_ONLY') is True
    if mode=='oficial' and (st.secrets.get('EEE_P3_APPROVED') is not True or (not dsn and not browser_approved)):raise ValueError()
except Exception:
    st.title('Estructura y Evolución Estelar')
    stop_error('Evaluación no habilitada. Contacte al profesor.')


def logout():
    for k in list(st.session_state):
        if k.startswith('p3_'):del st.session_state[k]

def move(screen,index=None):
    st.session_state['p3_screen']=screen
    if index is not None:st.session_state['p3_index']=index
    st.rerun()

# The browser never chooses the role, identity, activity, namespace or DB.
identity=session_role(st.session_state.get('p3_login'),accounts,teacher_digest)
if st.session_state.get('p3_login_mode') != mode:identity=None
if identity is None:
    for k in list(st.session_state):
        if k.startswith('p3_'):del st.session_state[k]
    st.title('Estructura y Evolución Estelar')
    st.caption('Pregrado · Universidad de La Serena')
    st.subheader('Prueba 3')
    st.info('Ingrese su código personal de acceso. No introduzca su nombre, RUT ni correo.')
    if mode=='ensayo':st.warning('Instancia reservada de homologación · Sólo perfiles de prueba autorizados.')
    if mode=='bloqueado':st.info('La evaluación todavía no está habilitada para estudiantes.')
    st.caption('Horario de la evaluación oficial: jueves 3 de diciembre de 2026, 15:00–16:30 (hora de Chile).')
    with st.form('p3_access',clear_on_submit=True):
        candidate=st.text_input('Código personal de acceso',type='password',max_chars=128)
        submitted=st.form_submit_button('Entrar',type='primary')
    if submitted:
        login=identify(candidate,accounts,teacher_digest)
        if login is None or (mode=='bloqueado' and login[0]!='teacher'):
            st.error('Código no autorizado o evaluación no habilitada.')
        else:
            st.session_state['p3_login']=login;st.session_state['p3_login_mode']=mode;st.rerun()
    st.stop()
role,sid=identity
if (st.query_params.get('auditoria')=='1' or st.query_params.get('verificar_acessos')=='1') and role!='teacher':stop_error('Acceso reservado al profesor.')

# Read-only teacher preflight: prove which cohort is loaded without opening the bank,
# reading attempts, disclosing individual hashes, or accepting an exam declaration.
if st.query_params.get('verificar_acessos')=='1':
    st.title('Verificación privada de accesos · Prueba 3')
    report={'release':RELEASE,'mode':mode,'enabled':len(accounts),
            'accounts_sha256':sha(canonical(accounts)),
            'open_local':OPEN.astimezone(TZ).isoformat(),
            'close_local':CLOSE.astimezone(TZ).isoformat(),
            'preflight_only':preflight_only,
            'official_approved':st.secrets.get('EEE_P3_APPROVED') is True,
            'browser_backup_approved':browser_approved,
            'external_storage_configured':bool(dsn),
            'before_open':now()<OPEN}
    st.json(report)
    st.download_button('Descargar verificación de accesos',canonical(report)+b'\n','verificacion_accesos_p3.json','application/json',on_click='ignore')
    st.button('Cerrar acceso',on_click=logout)
    st.stop()

selected_mode='docente' if role=='teacher' else mode

def instructions_panel():
    st.subheader('Instrucciones generales')
    for i,line in enumerate(INSTRUCTIONS,1):st.markdown(f'{i}. {line}')

def clock_panel(waiting=False):
    # Browser animation only: no repeated full-app reruns, no widget drafts lost.
    # Time remaining is initialized by the server, never read from the user's wall clock.
    remaining=max(0,int(((OPEN if waiting else CLOSE)-now()).total_seconds()*1000))
    label='Tiempo hasta la apertura' if waiting else 'Tiempo restante de la evaluación'
    html="""<!doctype html><html lang="es"><meta charset="utf-8"><style>body{margin:0;font:14px system-ui;color:#333}#clock{padding:7px 10px;background:#f4f5f6;border:1px solid #d5d8dc;border-radius:8px}#value{font-size:29px;font-weight:700;font-variant-numeric:tabular-nums}#hint{font-size:12px;line-height:1.3;color:#333}</style><div id="clock"><div id="label"></div><div id="value"></div><div id="hint" role="status"></div></div><script>const base=__REMAIN__,waiting=__WAITING__,start=performance.now();document.getElementById('label').textContent=__LABEL__;let last='';function tick(){const s=Math.max(0,Math.ceil((base-(performance.now()-start))/1000)),h=Math.floor(s/3600),m=Math.floor(s/60)%60,v=s%60;let c='#237341',msg='Tiempo disponible. Guarde cada respuesta.';if(waiting){c='#355e83';msg=s?'Las instrucciones ya están disponibles.':'Apertura: espere la actualización automática.'}else if(s===0){c='#a52222';msg='Plazo vencido. Finalice y descargue lo ya guardado.'}else if(s<=300){c='#a52222';msg='Guarde los cambios y finalice ahora.'}else if(s<=900){c='#a34e12';msg='Revise sus respuestas y prepare la entrega.'}else if(s<=1800){c='#806100';msg='Organice el tiempo restante.'}const value=document.getElementById('value');value.style.color=c;value.textContent=[h,m,v].map(x=>String(x).padStart(2,'0')).join(':');if(last!==msg){document.getElementById('hint').textContent=msg;last=msg;}}tick();setInterval(tick,250);</script></html>"""
    components.html(html.replace('__REMAIN__',str(remaining)).replace('__WAITING__','true' if waiting else 'false').replace('__LABEL__',json.dumps(label)),height=106,scrolling=False)

ack_component=components.declare_component('eee_p3_instructions',path=str(ROOT/'instructions_component'))
def acknowledgement_ui():
    if selected_mode=='oficial' and not OPEN<=now()<CLOSE:return None
    slot=acknowledgement_slot(master,selected_mode,sid)
    ack=st.session_state.get('p3_instructions_ack')
    if not verify_ack(master,selected_mode,sid,ack,now()):ack=None
    returned=ack_component(slot=slot,record=ack,key='p3_ack_'+slot,default=None)
    if not ack and isinstance(returned,dict) and returned.get('slot')==slot and verify_ack(master,selected_mode,sid,returned.get('record'),now()):
        ack=returned['record'];st.session_state['p3_instructions_ack']=ack
    if ack:
        st.success('Lectura de instrucciones y declaración confirmadas.')
        st.caption('Confirmación registrada: '+datetime.fromisoformat(ack['payload']['accepted_at_utc']).astimezone(TZ).strftime('%d/%m/%Y %H:%M:%S (hora de Chile)'))
        return ack
    if mode=='oficial' and now()>=CLOSE:return None
    with st.form('p3_instructions'):
        read=st.checkbox(ACK_LABEL,value=False,key='p3_ack_read')
        declared=st.checkbox(DECLARATION,value=False,key='p3_ack_declared')
        accepted=st.form_submit_button('Confirmar instrucciones',type='primary')
    if accepted:
        try:st.session_state['p3_instructions_ack']=acknowledge(master,selected_mode,sid,now(),read,declared);st.rerun()
        except EvaluationError as exc:st.warning(str(exc))
    return None

@st.fragment(run_every='5s')
def opening_watch():
    if not preflight_only and content_available(mode,now()):st.rerun(scope='app')

if preflight_only or not content_available(mode,now()):
    st.title('Prueba 3 — Estructura y Evolución Estelar')
    st.caption('Pregrado · Universidad de La Serena · '+RELEASE)
    st.info('La evaluación aún no está habilitada. Las preguntas se habilitarán a las 15:00 del jueves 3 de diciembre de 2026.')
    if mode=='oficial':clock_panel(waiting=True)
    instructions_panel()
    st.button('Iniciar actividad',disabled=True,type='primary')
    st.button('Actualizar estado')
    st.button('Cerrar acceso',on_click=logout)
    if mode=='oficial':opening_watch()
    st.stop()


@st.cache_resource
def local_storage():
    # TempDirectory object remains referenced; only rehearsal/teacher uses it.
    return tempfile.TemporaryDirectory(prefix='eee-p3-mirror-')

@st.cache_resource
def load_bank(cipher_digest, _blob, content_key):
    return decrypt_bundle(_blob,key_bytes(content_key))

@st.cache_resource
def open_store(role_mode, profile_ids, bank_digest, storage_key, dsn, allow_browser, _bank):
    if role_mode in ('oficial','ensayo') and dsn:backend=Backend(dsn=dsn)
    else:backend=Backend(path=Path(local_storage().name)/'p3.sqlite3')
    return Store(backend,_bank,profile_ids,key_bytes(storage_key),role_mode,allow_ephemeral_official=allow_browser)

try:
    blob=(ROOT/'contenido_p3.bin').read_bytes()
    bank=load_bank(sha(blob),blob,st.secrets['EEE_P3_CONTENT_KEY'])
    store_key=st.secrets['EEE_P3_STORAGE_KEY'];key_bytes(store_key)
    selected_mode='docente' if role=='teacher' else mode
    ids=('DOCENTE',) if role=='teacher' else tuple(accounts)
    store=open_store(selected_mode,ids,bank.digest,store_key,dsn if role=='student' else '',browser_approved,bank)
except Exception:
    stop_error('No se pudo abrir el contenido o el almacenamiento. Contacte al profesor.')

if st.query_params.get('auditoria')=='1':
    st.title('Auditoría privada · Prueba 3')
    if mode=='bloqueado':st.info('Evaluación oficial aún bloqueada.');st.stop()
    try:
        cohort=open_store(mode,tuple(accounts),bank.digest,store_key,dsn,browser_approved,bank)
        report=cohort.audit();st.json(report)
        st.download_button('Descargar resumen de auditoría',canonical(report)+b'\n','auditoria_p3.json','application/json',on_click='ignore')
        # Private recovery/export, never accessible to student role.
        if st.button('Preparar respaldo privado de intentos'):
            b=io.BytesIO()
            with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
                for name,data in cohort.snapshots():z.writestr(name,data)
            st.session_state['p3_admin_zip']=b.getvalue()
        if 'p3_admin_zip' in st.session_state:
            st.download_button('Descargar respaldo privado (.zip)',st.session_state['p3_admin_zip'],'P3_RESPALDO_PRIVADO.zip','application/zip',on_click='ignore')
        st.caption('El ZIP contiene respuestas pseudonimizadas en texto claro. Guárdelo exclusivamente en un directorio privado.')
    except Exception:stop_error('No se pudo consultar el registro. Contacte al profesor.')
    st.button('Cerrar acceso',on_click=logout);st.stop()

st.title('Prueba 3 — Estructura y Evolución Estelar')
st.caption('Pregrado · Universidad de La Serena · '+RELEASE)
if role=='teacher':st.info('Perfil privado de prueba docente · fuera de los recuentos de la clase.')
elif mode=='ensayo':st.warning('Homologación reservada · no constituye una entrega oficial.')
st.caption('Las respuestas guardadas se respaldan automáticamente, de forma cifrada, en este navegador. Use el mismo navegador si necesita recuperar la prueba. Al finalizar, descargue un único archivo de entrega.')
if selected_mode=='oficial':clock_panel()

def exam_clock():
    if selected_mode!='oficial':
        st.caption('Ensayo sin límite horario; prueba oficial 15:00–16:30.')
    else:clock_panel()

with st.sidebar:
    st.markdown('### Estructura y Evolución Estelar')
    st.caption('Perfil: '+sid)
    st.markdown('**Modo oficial**' if selected_mode=='oficial' else '**Ensayo privado**')
    exam_clock()
    st.button('Cerrar sesión',on_click=logout,width='stretch')

# Stable component location and opaque per-profile storage slot.
checkpoint_component=components.declare_component('eee_p3_respaldo',path=str(ROOT/'local_component'))
slot=slot_for(store,sid)

def local_status(packet=None,request=False):
    status=checkpoint_component(slot=slot,packet=packet,request=request,key='p3_local_'+slot,default=None)
    return status if isinstance(status,dict) and status.get('slot')==slot else {}

def waiting_for_local():
    st.caption('Comprobando el respaldo local…')
    # A disabled/missing component must not trap a student indefinitely.
    with st.expander('Si el respaldo local no responde'):
        st.caption('Si la espera persiste, continúe con el registro del servidor y avise al profesor.')
        if st.button('Continuar sin confirmación local',key='p3_local_fallback'):
            st.session_state['p3_local_bypass']=True;st.rerun()
    st.stop()

recovery=st.session_state.get('p3_recovery')
if not recovery:
    st.info('Evaluación individual. Las respuestas deben ser de autoría propia. 25 preguntas de selección única. Cada alternativa correcta vale 3,2 puntos. La justificación es facultativa y aporta hasta 0,8 puntos adicionales por pregunta. Puede entregar sin justificar: con las 25 alternativas correctas obtiene 80 de 100 puntos (nota 5,5). Escala de notas de 1,0 a 7,0 con exigencia del 60 %. Guarde cada respuesta antes de cambiar de pregunta y reserve tiempo para revisar, finalizar y descargar.')
    try:exists=store.exists(sid)
    except Exception:stop_error('No se pudo consultar su intento. Vuelva a entrar o contacte al profesor.')
    local=local_status(request=not exists)
    if not exists:
        if not local and not st.session_state.get('p3_local_bypass'):waiting_for_local()
        if local.get('state') in ('stored','conflict'):
            st.subheader('Recuperación excepcional desde este navegador')
            st.warning('El servidor no encuentra su intento, pero existe un respaldo local. No inicie otro intento. Solicite autorización al profesor.')
            packet=local.get('packet')
            if not isinstance(packet,dict) or not packet.get('digest'):
                st.error('El respaldo no está disponible para recuperación. Contacte al profesor.');st.stop()
            st.caption('Referencia del respaldo (compártala sólo con el profesor):')
            st.caption('Revisión registrada en el navegador: '+str(packet.get('revision','—')))
            st.code(packet['digest'],language=None)
            with st.form('p3_restore'):
                rc=st.text_input('Código de recuperación',type='password',max_chars=128)
                grant=st.text_input('Autorización del profesor',type='password',max_chars=128)
                submit=st.form_submit_button('Restaurar respaldo local',type='primary')
            if submit:
                try:restore(store,sid,rc,packet,grant);st.session_state['p3_recovery']=rc.strip();move('review',0)
                except EvaluationError as exc:st.warning(str(exc))
                except Exception:st.error('No se pudo restaurar. No se ha reemplazado ningún intento.')
            st.stop()
        if local.get('state')!='empty':
            st.warning('El respaldo automático local no está disponible. Use un navegador compatible y contacte al profesor si el problema persiste.')
            if selected_mode=='oficial' and not store.backend.pg:st.stop()
    a,b=st.tabs(['Iniciar actividad','Recuperar un intento'])
    with a:
        if exists:st.info('Ya existe un intento. Use la pestaña Recuperar un intento.')
        if not exists and store.editable():
            with st.expander('Instrucciones generales',expanded=True):instructions_panel()
            accepted_ack=acknowledgement_ui()
        else:accepted_ack=None
        with st.form('p3_start'):
            start=st.form_submit_button('Iniciar actividad',disabled=exists or not store.editable() or not accepted_ack,type='primary')
        if start:
            try:st.session_state['p3_recovery']=store.start(sid,True,accepted_ack);move('recovery_code',0)
            except EvaluationError as exc:st.warning(str(exc))
            except Exception:st.error('No se pudo confirmar el inicio. Consulte al profesor antes de repetir.')
    with b:
        with st.form('p3_resume',clear_on_submit=True):
            code=st.text_input('Código de recuperación',type='password',max_chars=128)
            resume=st.form_submit_button('Recuperar',type='primary')
        if resume:
            try:store.read(sid,code);st.session_state['p3_recovery']=code.strip();move('review',0)
            except EvaluationError as exc:st.warning(str(exc))
            except Exception:st.error('No se pudo recuperar el intento.')
    st.stop()

try:r=store.read(sid,recovery)
except EvaluationError as exc:
    st.warning(str(exc));st.button('Volver al acceso',on_click=logout);st.stop()
except Exception:stop_error('No se pudo acceder al intento. Conserve su código de recuperación.')
with st.sidebar:
    with st.expander('Ver código de recuperación'):
        st.code(recovery,language=None);st.caption('Consérvelo en privado. No lo envíe por correo.')
    st.caption('Intento: '+r['attempt_id'])
# The packet is created from the committed server record, never from a client draft.
# Cache exactly one packet per record revision to avoid generating a new nonce on rerun.
try:
    fingerprint=sha(canonical(r))
    cached=st.session_state.get('p3_packet')
    if not cached or cached[0]!=fingerprint:
        cached=(fingerprint,make_packet(store,sid,recovery,r));st.session_state['p3_packet']=cached
    packet=cached[1];local=local_status(packet)
except Exception:
    packet=None;local={'state':'error'}
ack=bool(packet and local.get('state')=='stored' and local.get('digest')==packet['digest'] and local.get('aid')==packet['aid'] and local.get('revision')==packet['revision'])
if ack:
    st.caption('Respaldo local confirmado.')
    st.session_state.pop('p3_local_bypass',None)
elif local.get('state')=='conflict':
    st.error('Existe un respaldo local diferente o más reciente. No se ha sobrescrito. Contacte al profesor antes de continuar.')
    st.stop()
elif local.get('state')=='error' or st.session_state.get('p3_local_bypass'):
    st.warning('Registro del servidor disponible, pero respaldo local no confirmado. Descargue un respaldo manual desde la revisión y avise al profesor.')
else:waiting_for_local()
marked,complete=store.counts(r)
justified=sum(bool(x['justification'].strip()) for x in r['answers'].values())

if r['finalized_at_utc']:
    st.success('Actividad finalizada. Las respuestas ya no se pueden modificar.')
    st.write(f'{marked}/25 alternativas seleccionadas · {justified}/25 justificaciones facultativas registradas.')
    if r['finish_reason']=='plazo_vencido_sin_cambios':st.warning('Archivo generado después del cierre, exclusivamente con las respuestas guardadas antes del plazo.')
    try:name,data=store.export(sid,recovery)
    except Exception:stop_error('No se pudo generar la entrega. Recupere el intento y vuelva a descargar.')
    st.download_button('Descargar archivo de entrega (.json)',data,name,'application/json',on_click='ignore',type='primary',width='stretch')
    if selected_mode=='oficial':
        st.info('Envíe el archivo JSON desde su correo institucional según las instrucciones del profesor en Moodle. No cambie el archivo ni incluya sus códigos en el mensaje.')
    else:st.info('Entrega de ensayo. Consérvela para comprobar el funcionamiento; no envíe correos.')
    st.caption('La descarga no envía automáticamente ningún correo.')
    st.stop()

if st.session_state.get('p3_screen')=='recovery_code' and store.editable():
    st.subheader('Guarde su código de recuperación')
    st.code(recovery,language=None)
    st.write('Para recuperar el intento necesitará su código personal de acceso y este código de recuperación.')
    confirm=st.checkbox('He guardado el código de recuperación.')
    if st.button('Comenzar las preguntas',type='primary',disabled=not confirm):move('question',0)
    st.stop()

st.progress(marked/25,text=f'{marked}/25 preguntas respondidas (alternativas seleccionadas)')
st.caption(f'Justificaciones facultativas registradas: {justified}/25. Alternativa correcta: 3,2 puntos; justificación: hasta 0,8 puntos adicionales. Puntaje máximo: 100. Exigencia: 60 %. Escala de notas: 1,0–7,0.')
st.caption('Sólo se guardan los cambios al pulsar un botón Guardar. Revise la confirmación antes de cerrar la página.')
if not store.editable():
    st.warning('Plazo vencido. Sólo podrá revisar y generar un archivo de las respuestas ya guardadas.')
    st.session_state['p3_screen']='review'
screen=st.session_state.get('p3_screen','review');order=r['assignment']['questions']
if screen=='review':
    st.subheader('Revisión antes de la entrega')
    for i,qid in enumerate(order):
        q=question_view(bank,r['assignment'],qid);a=r['answers'].get(qid,{'option':'','justification':''})
        left,right=st.columns([5,1])
        with left:
            state=('Respondida · con justificación' if a['justification'] else 'Respondida · sin justificación (opcional)') if a['option'] else ('Sin alternativa · con justificación' if a['justification'] else 'Sin responder')
            st.markdown(f'**{i+1}. {q["title"]}** · {state}')
            if a['option']:
                opt=next(o for o in q['options'] if o['id']==a['option']);letter='ABCD'[q['options'].index(opt)]
                st.markdown(f'{letter}. '+opt['text'])
            if a['justification']:st.text(a['justification'])
        with right:
            if st.button('Editar',key='p3_edit_'+qid,disabled=not store.editable()):move('question',i)
    if marked<25:st.warning(f'Hay {25-marked} preguntas sin alternativa seleccionada. Puede finalizar con preguntas sin responder.')
    else:st.success('Las 25 preguntas tienen alternativa seleccionada. Puede finalizar aunque no haya escrito justificaciones.')
    if st.button('Volver a la primera pendiente',disabled=marked==25 or not store.editable(),width='stretch'):
        i=next(i for i,qid in enumerate(order) if not r['answers'].get(qid,{}).get('option'));move('question',i)
    try:name,data=store.export(sid,recovery,backup=True);st.download_button('Descargar respaldo de respuestas guardadas (.json)',data,name,'application/json',on_click='ignore',width='stretch')
    except Exception:st.warning('No se pudo generar el respaldo.')
    st.caption('El respaldo descargado no es la entrega final. La copia automática del navegador permite una recuperación excepcional con autorización del profesor.')
    with st.form('p3_finish'):
        confirmed=st.checkbox('Confirmo que deseo entregar estas respuestas de forma definitiva.')
        finish=st.form_submit_button('Finalizar y generar archivo',type='primary',width='stretch')
    if finish:
        try:store.finish(sid,recovery,confirmed);st.rerun()
        except EvaluationError as exc:st.warning(str(exc))
        except Exception:st.error('No se pudo confirmar la finalización. Conserve el respaldo y vuelva a intentar.')
    st.stop()

i=min(24,max(0,int(st.session_state.get('p3_index',0))));qid=order[i];q=question_view(bank,r['assignment'],qid);a=r['answers'].get(qid,{'option':'','justification':''})
st.subheader(f'Pregunta {i+1} de 25 · {q["title"]}')
st.markdown(q['prompt'])
if q['figure']:
    st.image(bank.figures[q['figure']],width='stretch')
    if q['figure_caption']:st.caption(q['figure_caption'])
# Render math in Markdown, not in radio labels, which may not render LaTeX.
for letter,opt in zip('ABCD',q['options']):st.markdown(f'**{letter}.** '+opt['text'])
opts=['']+[x['id'] for x in q['options']];labels={'':'Dejar sin responder',**{o['id']:letter for letter,o in zip('ABCD',q['options'])}}
formkey='p3_q_'+r['attempt_id']+'_'+qid
with st.form(formkey):
    option=st.radio('Seleccione una alternativa',opts,index=opts.index(a['option']),format_func=labels.__getitem__,key=formkey+'_option',horizontal=True)
    st.markdown('**Justificación breve (facultativa · hasta 0,8 puntos adicionales)**')
    st.markdown(q['justification_prompt'])
    j=st.text_area('Justifique su elección (opcional; una o dos frases)',value=a['justification'],height=140,max_chars=1200,key=formkey+'_just')
    c1,c2=st.columns(2)
    with c1:prev=st.form_submit_button('← Guardar y anterior',disabled=i==0,width='stretch')
    with c2:nxt=st.form_submit_button('Guardar y siguiente →' if i<24 else 'Guardar e ir a revisión →',type='primary',width='stretch')
    c1,c2=st.columns(2)
    with c1:save=st.form_submit_button('Guardar respuesta',width='stretch')
    with c2:review=st.form_submit_button('Guardar e ir a revisión',width='stretch')
if prev or nxt or save or review:
    try:store.save(sid,recovery,qid,option,j)
    except EvaluationError as exc:st.warning(str(exc))
    except Exception:st.error('Guardado no confirmado. No cierre la página; vuelva a intentarlo.')
    else:
        if prev:move('question',i-1)
        if nxt:move('question',i+1) if i<24 else move('review')
        if review:move('review')
        if save:st.session_state['p3_saved']=True;st.rerun()
if st.session_state.pop('p3_saved',False):st.success('Respuesta guardada. Se ha registrado también la justificación, si fue ingresada.')
if st.button('Ir a revisión sin guardar cambios de esta pregunta',width='stretch'):move('review')
