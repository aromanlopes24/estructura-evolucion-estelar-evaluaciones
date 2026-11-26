> **Atualización:** para el simulacro con códigos individuales, use las instrucciones de la última sección. La antigua clave colectiva y la lista ficticia compartida ya no habilitan el acceso de estudiantes.

# Estructura y Evolución Estelar — Pregrado — ULS
## Plataforma de evaluaciones v2.0.1: publicación DEMO en Streamlit Community Cloud

Esta copia contiene la interfaz y motor de estudiantes congelados, más un lanzador para el ensayo online. No contiene el panel administrativo, listas reales, claves, bases de datos ni informes con datos personales. No admite configuración de una lista real. Los 21 registros de prueba (correos example.invalid) y las dos actividades de ejemplo se crean automáticamente en un directorio temporal privado. Las claves son aleatorias, por actividad. Un reinicio completo del proceso puede eliminar todos los intentos; esto no es una implantación persistente ni autorizada para evaluaciones reales.

### Publicación

1. Crear un repositorio privado nuevo y vacío `estructura-evolucion-estelar-evaluaciones`, separado de los dos cursos/apps previos. No inicializar con README, licencia ni .gitignore (ya están los archivos necesarios en este paquete; no se asigna licencia en este paso).
2. Verificar `sha256sum -c SHA256SUMS`. Desde esta carpeta ejecutar `git init -b main`, `git add .`, `git commit -m "EEE v2.0.1: demo cloud"`, `git remote add origin <URL del nuevo repositorio>` y `git push -u origin main`. No agregar datos o secretos.
3. En https://share.streamlit.io crear una app nueva desde GitHub: repositorio anterior, branch `main`, archivo `cloud_demo.py`, Python 3.12. En Advanced settings / Secrets incluir una única línea `EEE_DEMO_TOKEN = "<secreto aleatorio>"`. Generar localmente con `python3 -c 'import secrets; print(secrets.token_urlsafe(32))'`. No publicar ni enviar el secreto; guardarlo de manera privada. No usar la clave de ninguna otra aplicación.
4. Si el repositorio privado no aparece, autorizar Streamlit a acceder al nuevo repositorio según su configuración de GitHub/Linked accounts. Si la app es privada, conservar el acceso privado para la primera comprobación; para el posterior ensayo automatizado con múltiples sesiones se revisará la visibilidad. El token compartido es sólo un control de acceso a la DEMO, no autenticación institucional.
5. Abrir la URL que devuelve Streamlit y entrar con la clave. Deben aparecer `Tutorial de familiarización` y `Actividad de ejemplo 02 — configuración`. No iniciar la práctica de cinco preguntas todavía: reservar sus 21 cuentas para la prueba automatizada. Para una comprobación manual sin afectar esa actividad, usar la segunda actividad con uno de los identificadores ficticios de abajo. No utilizar nombres ni datos reales; no enviar ningún correo.

La página `?auditoria=1` (requiere la misma clave) ofrece un resumen de recuentos sintéticos y la integridad SQLite, no permite administración ni descarga de datos personales o claves. El código de estudiante ejecutado es idéntico al homologado localmente; el rótulo interno de versión del motor original se conserva. El rótulo de la puerta de entrada identifica v2.0.1.

### Límites

- Almacenamiento temporal: no hay persistencia garantizada en Community Cloud. El ensayo online no demuestra persistencia después de reinicio. No usar para estudiantes reales ni exámenes con nota.
- Antes de cualquier uso real: confirmar términos del servicio, autorización institucional, tratamiento de RUT/correo/respuestas, persistencia, gestión de claves y eliminación. Añadir un banco externo no resuelve por sí mismo el tratamiento de datos en la nube.
- No se ha publicado la aplicación desde este paquete. No se ha ejecutado el lanzador con Streamlit en el entorno de preparación; sí se prueba el arranque sintético, el control de acceso como función y el motor fuera del navegador.

### Identificador ficticio para la comprobación manual (segunda actividad)

Nombre: Estudiante ficticio 21. RUT: `90000021-9`. Correo: `prueba21@example.invalid`. No corresponde a un registro de la ULS.


### Perfil de prueba docente (2026-11-26)

Opcional: añadir en Streamlit Secrets `EEE_TEACHER_TOKEN` con una clave aleatoria
nueva, distinta de `EEE_DEMO_TOKEN`. Sin esa clave, el perfil docente está desactivado.
En una ventana privada del navegador, abrir la misma URL y entrar con la clave docente.
Nombre ficticio: Profesor de prueba; RUT `90000022-7`; correo `prueba22@example.invalid`.
La copia docente incluye las mismas cinco preguntas y figuras, con su propio ID,
registro, clave y SQLite. No aparece en el catálogo de estudiantes ni cambia la auditoría
de la clase. No se envían correos. No se cambia el modo sintético ni se habilita el uso
de datos personales reales. La actualización/reinicio puede borrar los intentos temporales;
no desplegar durante una actividad en curso. Para terminar el ensayo, conservar el JSON
localmente y cerrar la ventana privada. La credencial docente no debe compartirse.

## Simulacro con códigos individuales (pregrado)
El punto de entrada `cloud_demo.py` requiere `EEE_TEACHER_TOKEN` y `EEE_ACCESS_VERIFIERS_JSON` en Secrets. El segundo es el JSON generado localmente con 21 identificadores aleatorios y SHA-256 de códigos de alta entropía. No subirlo al repositorio ni publicar el mapa privado. No se utiliza la antigua clave colectiva `EEE_DEMO_TOKEN`. Sin configuración válida, sólo es posible el acceso docente mediante una clave válida. Auditoría `?auditoria=1` exclusiva del docente. El código personal se requiere también para recuperar un intento; el código de recuperación debe corresponder al mismo perfil. Los campos RUT y correo del motor son marcadores sintéticos, no datos de los estudiantes. La actividad es sin nota, temporal y sin envío por correo. No reiniciar ni cambiar la configuración mientras se realiza. El almacenamiento temporal no es adecuado para una prueba oficial. Los datos pseudonimizados siguen sujetos a obligaciones de privacidad.
