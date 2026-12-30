# Changelog

Todos los cambios reseñables de WebsTools. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa
[versionado semantico](https://semver.org/lang/es/).

## [2.6.0] - 2026-12-30

### Cambiado

- La imagen y el paquete de instalación pierden la «v» de la versión: ahora son
  `ghcr.io/franciscofdez05/webstools:2.6.0` y `webstools-docker-2.6.0.tar.gz`. En la 2.5.0 eran `:v2.5.0` y
  `webstools-docker-v2.5.0.tar.gz`. No hay que hacer nada: `./webstools.sh --actualizar` y el botón de la web
  funcionan desde la 2.5.0, porque esta versión se publica también con los nombres anteriores.
- Los paquetes 2.3.0 y 2.4.0 vuelven a actualizarse solos con `./webstools.sh --actualizar`. Ya no hace falta
  pasar antes a la 2.5.0 a mano.
- La etiqueta `:latest` de la imagen cambia cuando se publica la release. Antes cambiaba al terminar de
  construir la imagen, con la release todavía en borrador.

### Añadido

- **Cifrar / Descifrar Archivo** deja elegir el formato. Además del propio (`.cifrado`, que sigue siendo el de
  siempre), cifra y descifra OpenPGP (`.gpg`), age (`.age`), ZIP con AES-256 (`.zip`) y OpenSSL AES-256-CBC o
  AES-128-CBC (`.enc`). Así puedes intercambiar archivos con quien usa GnuPG, Kleopatra, age, 7-Zip, WinRAR u
  `openssl`. Al descifrar, el formato se reconoce solo.
- La misma herramienta tiene la operación **Ver codigo**: da el programa para descifrar cada formato desde
  Python, Node.js, PHP, Java, C#, Go, Ruby o la terminal. No todos los formatos tienen todos los lenguajes.
- El panel Dev tiene la pestaña **Entorno**: muestra si `.venv` funciona y lo rehace con el Python que elijas,
  salvo en Docker, donde no se usa. Si la aplicación no arranca porque está roto, `tools/recrear_venv.py` hace
  lo mismo desde la terminal (`py -3.13 tools/recrear_venv.py` en Windows). Si algo falla, se queda el `.venv`
  anterior.
- README y documentación técnica en español y en inglés.
- La imagen Docker incluye `THIRD-PARTY-NOTICES.txt`, con las licencias de sus componentes. Dos de ellos
  (holehe y pcodedmp) usan la GPLv3, así que la imagen en conjunto se distribuye con esa licencia. El código de
  WebsTools sigue siendo MIT.

No hay dependencias nuevas respecto a la 2.5.0.

## [v2.5.0] - 2026-12-23

### Cambiado

- La imagen y el paquete de instalación llevan ahora una «v» delante de la versión:
  `ghcr.io/franciscofdez05/webstools:v2.5.0` y `webstools-docker-v2.5.0.tar.gz`. Antes eran `:2.4.0` y
  `webstools-docker-2.4.0.tar.gz`.
- **Si instalaste el paquete 2.3.0 o 2.4.0**, `./webstools.sh --actualizar` y el botón de la web no
  encuentran esta versión y avisan de que no se ha cambiado nada. Pasa a la v2.5.0 a mano una sola
  vez, desde la carpeta que contiene `webstools/`. La configuración y los datos se conservan:

  ```bash
  curl -fsSLO https://github.com/FranciscoFdez05/WebsTools/releases/download/v2.5.0/webstools-docker-v2.5.0.tar.gz
  tar -xzf webstools-docker-v2.5.0.tar.gz --exclude=webstools/config.ini
  cd webstools && ./webstools.sh
  ```

- Las instalaciones con el repositorio clonado se actualizan como siempre, con `./docker-update.sh` o
  `./install.sh --actualizar`. No hay dependencias nuevas respecto a la 2.4.0.

### Añadido

- La imagen Docker funciona también en servidores ARM de 64 bits (`linux/arm64`), como una Raspberry Pi
  con sistema de 64 bits. Antes solo se publicaba para `linux/amd64`. Docker elige sola la adecuada:

  ```bash
  docker pull ghcr.io/franciscofdez05/webstools:v2.5.0
  ```

- Cada release incluye `SHA256SUMS`, para comprobar con `sha256sum -c SHA256SUMS` que el paquete se ha
  descargado bien.

## [2.4.0] - 2026-12-23

Seis herramientas nuevas para analizar capturas, malware, vulnerabilidades, logs y configuraciones.

**Al actualizar desde la 2.3.0:** hay una dependencia nueva (`yara-python`). Usa la actualizacion completa,
`./docker-update.sh` o `./install.sh --actualizar`: con "Traer cambios ahora" las rutas nuevas no
funcionan hasta reiniciar y el Escaner YARA avisa de que le falta la biblioteca.

### Anadido

- **Analizar Captura de Red (PCAP)** en Analisis de Archivos: conversaciones, DNS, servidores TLS,
  peticiones HTTP y credenciales en claro de un pcap o pcapng, con aviso de barridos de puertos y
  suplantacion ARP.
- **Escaner YARA** en Analisis de Archivos, con 13 reglas incluidas y las que quieras anadir.
- **Buscador de CVE** en OSINT: CVSS, EPSS, si la CISA confirma que se explota, productos
  afectados y las vulnerabilidades mas recientes de un producto.
- **Reputacion de Hash, IP o Dominio** en OSINT: VirusTotal y AbuseIPDB, con la clave de cada uno
  o la del servidor (`VIRUSTOTAL_API_KEY` y `ABUSEIPDB_API_KEY` en el `.env`).
- **Analizador de Logs Web** en Utilidades: ataques, escaneres, fuerza bruta y trafico en logs de
  nginx, Apache y Caddy.
- **Auditor de Configuraciones** en Utilidades: fallos de seguridad en `sshd_config`, Dockerfile,
  docker-compose y nginx.

### Cambiado

- El boton **Documentacion** de cada herramienta pasa a su cabecera, junto al enlace para volver, y
  abre la guia encima del formulario.

## [2.3.0] - 2026-12-23

Cifrado de archivos con contrasena e instalacion con la imagen Docker ya construida.

**Al actualizar desde la 2.2.0:** no hay dependencias nuevas ni nada que cambiar a mano. Usa la
actualizacion completa, `./docker-update.sh` o `./install.sh --actualizar`.

### Anadido

- **Cifrar / Descifrar Archivo** en Analisis de Archivos: protege cualquier archivo con una
  contrasena y lo recupera con su nombre original.
- **Instalacion sin clonar ni compilar**: cada release trae la imagen Docker ya construida
  (`ghcr.io/franciscofdez05/webstools`) y un paquete `webstools-docker` que la arranca, la
  actualiza y vuelve atras si la version nueva no responde.
- `[actualizaciones] canal` en `config.ini`: avisar de la ultima release (por defecto) o de lo que
  haya en la rama.

### Cambiado

- El aviso de version nueva sale de la ultima release de GitHub, que solo se publica cuando ha
  pasado todas las pruebas.
- La documentacion de cada herramienta aparece plegada y se abre con el boton **Documentacion**.

### Corregido

- Una expresion regular que se colgaba podia dar "el proceso de analisis termino sin respuesta" en
  vez del aviso de retroceso catastrofico.

## [2.2.0] - 2026-12-22

Documentacion de las 123 herramientas, con capturas y casos de uso.

**Al actualizar desde la 2.1.2:** no hay dependencias nuevas. Usa la actualizacion completa, o
reinicia la app si traes los cambios con "Traer cambios ahora": hasta entonces algunas paginas
pueden dar error.

### Anadido

- **Documentacion completa** en el boton **Documentacion** del pie de pagina: que hace cada
  herramienta, que datos pide, un ejemplo con su captura, casos de uso y avisos. Va agrupada por
  categorias y en el mismo orden que la web.
- La misma guia se puede leer en GitHub: `docs/DOCUMENTACION.md`.

### Cambiado

- Cada herramienta muestra su documentacion debajo del formulario, siempre a la vista, en lugar
  del desplegable "Como funciona y cuando usarla".

## [2.1.2] - 2026-12-15

### Anadido

- **Megapixeles por imagen** en Ajustes > Limites (`[sandbox] maxMegapixeles`, 100 por defecto).
- `WEBTOOLS_MEM_LIMIT` en `.env`: memoria maxima del contenedor (2 GB por defecto).
- Cuando una herramienta falla, el administrador ve un acceso directo a Ajustes > Limites.

### Cambiado

- **El administrador (`root`) no tiene cuotas** con la sesion iniciada: subida, caracteres,
  megapixeles, peticiones por minuto en las herramientas, memoria y plazo del analisis.
- La subida maxima, global y por cuenta, admite hasta 1 TB (antes 2 GB), y los caracteres por
  campo, hasta 10.000 millones (antes 100).
- El navegador espera mas cuanto mayor es el archivo, y Caddy ya no corta a los 5 minutos.
- Los menus desplegables siguen el tema oscuro de la web.

### Corregido

- Las fotos de mas de 40 megapixeles, como las DNG de un iPhone, se rechazaban sin poder cambiarlo.
- Los analisis de archivos de mas de 256 MB podian fallar aunque la subida se aceptase.

## [2.1.1] - 2026-12-15

### Anadido

- **Mantener la sesion iniciada** en el formulario de acceso, marcada por defecto: sin marcar, la
  sesion termina al cerrar el navegador.

### Cambiado

- **El administrador entra con el usuario `root`**. `admin` y `webstools` siguen valiendo. Una
  cuenta que ya se llamase `root` no podra entrar: borrala y creala con otro nombre.
- La sesion se muestra en la cabecera (nombre, rol y boton de cerrar sesion) en lugar del bloque
  amarillo de encima, y el boton Dev pasa a ser un icono de terminal.
- Pagina de acceso redisenada, y casillas y campos numericos adaptados al tema oscuro.

### Corregido

- **La app no arrancaba con Python 3.11**: una anotacion de tipos fallaba al importar `clientes_tls`.
- **La espera de `docker-update.sh` podia no acabar nunca** si la version nueva aceptaba conexiones
  sin responder: cada consulta a `/healthz` tiene ahora un plazo y la vuelta atras llega a los 90 s.

## [2.1.0] - 2026-12-15

Cuentas de usuario, certificados de cliente, panel Dev, limites editables desde la web, modo
mantenimiento y 7 herramientas nuevas (de 116 a 123), con un analisis de archivos mas rapido.

**Al actualizar desde la 2.0.0:**

- Hay una dependencia nueva de Python (`pyfiglet`) y un paquete del sistema (`nmap`). En Docker,
  usa la actualizacion completa, que reconstruye la imagen; con `install.sh`, ejecuta
  `./install.sh --actualizar` por SSH para que pueda instalar el paquete con `sudo`.
- `config.ini` cambia junto a `[app] secretKey` y `maxUploadMb`. Si editaste alguna de esas dos
  lineas, devuelvelas a su valor original antes de actualizar y vuelve a ponerlas despues: si no,
  git no puede combinar los cambios y deja el archivo con marcas de conflicto. Cambiar los puertos
  o `ajustesPassword` no da problemas.
- La subida maxima por defecto pasa de 32 a 256 MB. Se cambia en Ajustes > Limites.

### Anadido

- **Ventana de actualizacion al comprobar versiones**: "Comprobar versiones" abre directamente la
  ventana con lo que trae cada version (plegable) y el boton de actualizar. Una actualizacion en
  curso se retoma al recargar la pagina o desde otra pestana ("Ver como va"), un fallo muestra la
  salida del script y permite reintentar, y estando al dia se puede reinstalar la misma version.
- **El vigilante recupera un cerrojo huerfano**: si el servidor se reiniciaba a mitad de una
  actualizacion, `data/tmp/actualizacion.lock` dejaba el boton sin efecto para siempre.
- **Vuelta atras tambien si el contenedor no se puede levantar**: un fallo de `docker compose up`
  cortaba `docker-update.sh` antes de volver a la version anterior.
- **Vuelta atras automatica en `install.sh --actualizar`**: si algo falla tras descargar, restaura
  codigo, `config.ini` y dependencias, y reinicia la version anterior. Los paquetes del sistema
  que anada la version nueva se instalan ya en esa misma actualizacion.
- **Actualizar desde la web sin `sudo` sin contrasena** (systemd): el vigilante reinicia el servicio
  sin permisos de root; si la version necesita paquetes o cambios en el servicio, lo avisa.
- **Emborronar u ocultar la IP publica de la cabecera**: cada clic en la pastilla alterna
  visible, emborronada y oculta, para hacer capturas o compartir pantalla sin ensenarla. En los
  dos modos privados el tooltip tampoco muestra la IP del servidor ni la del cliente. Se guarda
  en el navegador (`localStorage`), no en el servidor.
- **Panel Dev con pestanas Logs, Procesos y Sandbox** (boton Dev de la cabecera, solo
  administrador): las ultimas lineas del log en vivo con filtro por nivel y texto; los procesos
  que la app tiene lanzados (sandbox, ping, traceroute, wget, git) y los streams de VLC, con
  boton para matar un analisis colgado o cortar un stream; y el estado del sandbox (turnos,
  ajustes, servidor de fork). Topes nuevos en `config.ini`: `[dev] maxLineasLog` y `nivelLogs`.
- **Modo mantenimiento** (Ajustes > Sistema): cierra la web a todos menos al administrador con un
  aviso propio y 503 en las APIs. Se guarda en `data/ajustes/modos.json`.
- **Limites editables en Ajustes > Limites**: subida maxima, caracteres por campo, puertos, streams,
  sandbox y peticiones por IP, sin tocar `config.ini`. Se guardan en `data/ajustes/limites.json`,
  ganan a `config.ini` y se pueden restablecer.
- **Exigir aislamiento y Servidor de fork en Ajustes > Limites**, como casillas que se aplican sin
  reiniciar; desactivar el aislamiento pide confirmacion.
- **Errores de JavaScript en el panel Dev**: las excepciones no capturadas y las promesas
  rechazadas del navegador del administrador aparecen en la lista de errores con origen
  *Navegador*, la pagina, el archivo, la linea y la pila.
- **Arranque tolerante a fallos y panel Dev**: una categoria que no se puede importar ya no
  impide arrancar; la app sirve el resto y la rota sale de la portada. Los errores de arranque,
  de **Actualizar herramientas** y de las herramientas en ejecucion se ven en el boton **Dev** de
  la cabecera (solo administrador), con contador, traza y boton Limpiar. Con una categoria sin
  cargar, `/healthz` responde 503 `degradado` para que la actualizacion vuelva atras. Tope nuevo
  en `config.ini`: `[dev] maxErrores`.
- **Cuentas de usuario** (Ajustes > Cuentas): el administrador crea cuentas que solo pueden usar
  las herramientas, cada una con su limite de subida en MB por archivo (nunca por encima del
  global). Login unico en `/ajustes/acceso` con usuario `admin` para el administrador, bloque
  de sesion encima de la cabecera e interruptor **Exigir inicio de sesion** para cerrar la web a
  quien no tenga sesion. Se guardan en `data/cuentas/cuentas.json`.
- **Usuarios con certificado de cliente en el HTTPS** (Ajustes > HTTPS): alta de usuarios con un
  `.p12` propio firmado por una CA de usuarios en `data/tls/clientes/`, revocacion inmediata
  (lista blanca recargada en Caddy) e interruptor para exigir el certificado en el puerto HTTPS.
  El puerto HTTP no lo pide y sigue de acceso de rescate; tambien se puede dejar de exigir con
  `python -m clientes_tls desactivar`.
- **Compartir por QR** (Descargas): pasa un archivo a otro aparato con un QR que lleva la URL de
  descarga y la clave. El navegador cifra el archivo y su nombre con AES-256-GCM antes de subirlo y
  la clave va tras el `#`, que no llega nunca al servidor; quien escanea descarga el cifrado y lo
  descifra en su navegador. Caduca a los 10 minutos, 1 hora o 24 horas, o al agotar 1, 5 o
  ilimitadas descargas, y se puede retirar antes. Exige HTTPS (Ajustes > HTTPS) en el movil. Topes
  nuevos en `config.ini`: `[compartir] maxTotalMb` y `maxActivos`.
- **Autocompletar y datos guardados en todas las herramientas**: el boton Autocompletar
  recupera los valores de la ultima ejecucion, los campos de una linea sugieren los ultimos
  valores usados y la barra Datos guardados guarda, carga y borra juegos de valores con nombre.
  Vive en el navegador (`localStorage`) y nunca guarda contrasenas, claves privadas, secretos,
  tokens ni frases BIP39.
- **Herramientas de reconocimiento en Redes**: Banner de Servicios (saludo de hasta 20 puertos
  TCP con identificacion de SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL, Redis y VNC), Huella de SO
  por TTL, Escaner nmap (perfiles fijos de TCP connect con deteccion de version), Descubrir
  Servicios de la LAN (SSDP y mDNS) y Nombres NetBIOS (NBSTAT a una IP o una /24 privada). Las
  dos ultimas exigen siempre la sesion de Ajustes; el resto, solo para IPs internas. Todas menos
  la Huella por TTL llevan el limite de peticiones de las herramientas pesadas. Anade el paquete
  del sistema `nmap`: hay que reconstruir la imagen de Docker o volver a ejecutar `install.sh`.
- **Texto a ASCII Art** (Texto): dibuja un texto con letras grandes eligiendo entre
  mas de 500 fuentes FIGlet, con ancho maximo y alineacion. Anade la dependencia `pyfiglet`: hay
  que reconstruir la imagen de Docker o volver a ejecutar `install.sh`.

### Cambiado

- **Subida maxima por defecto**: `[app] maxUploadMb` pasa de 32 a 256.
- **Metricas de la cabecera mas al dia**: CPU, RAM, disco y tiempo encendido se refrescan cada
  5 s en vez de cada 30 s (solo con la pestana visible).
- **Sandbox mas rapido en Linux**: un proceso auxiliar precarga Pillow, pypdf, oletools, pefile y
  libmagic y crea cada analisis con `fork` en vez de arrancar un interprete nuevo (antes 230-550 ms
  por peticion solo en arrancar). Cada hijo sigue siendo de un solo uso y se encierra con limites,
  Landlock y seccomp antes de leer el archivo. Si el auxiliar falla se usa el proceso nuevo de
  siempre. Se desactiva con `[sandbox] servidorFork = false`.
- **Tope de procesos de analisis a la vez**: `[sandbox] maxSimultaneos` (3),
  `[sandbox] esperaSegundos` (10) y `[sandbox] maxEnEspera` (3), editables en Ajustes > Limites.
  Sin el, cada hilo de gunicorn podia lanzar un proceso de hasta `memoriaMb`. Los turnos se dan
  por orden de llegada; al agotarse la espera, o si ya esperan demasiadas peticiones, se responde
  503 para que la web no se quede sin hilos.
- **Portada a toda la altura**: en escritorio las tarjetas de categoria crecen hasta ocupar el hueco
  entre la cabecera y el pie, con el icono y el titulo proporcionados al alto de la ventana.
- **Cabecera de herramienta compacta**: icono, titulo, descripcion y enlace de vuelta comparten una
  sola franja, para que el formulario y el resultado empiecen mas arriba.
- **Ventana de actualizacion paso a paso**: la barra muestra el porcentaje y debajo aparece la
  lista de pasos (recogida, descarga, construccion, reinicio y comprobacion) con lo que tarda
  cada uno, e indica en cual ha fallado si se vuelve a la version anterior. `docker-update.sh` e
  `install.sh` anuncian la fase en `data/tmp/actualizacion.fase`. La actualizacion que instala
  este cambio aun la ejecutan los scripts anteriores: el detalle completo se ve desde la siguiente.
- **Iconos de herramienta como imagenes SVG**: cada herramienta tiene ahora su icono en
  `static/img/herramientas/<categoria>/<herramienta>.svg`, una baldosa con el mismo degradado
  azul-violeta que las ilustraciones de categoria en lugar del trazo fino sobre fondo
  translucido. Se generan con `tools/generar_iconos_herramientas.py` a partir del `icono` de
  cada `TOOLS`; las herramientas sin archivo generado usan `_defecto.svg`.

### Corregido

- **Cabecera sin IP publica, velocidad ni recursos del servidor**: `estado-cabecera.js` y
  `actualizacion.js` definian la misma funcion global y la segunda pisaba a la primera, asi que
  los datos llegaban pero se descartaban. Ahora `estado-cabecera.js` se carga como modulo.
- **Segunda actualizacion completa dada por perdida**: se usaba la hora de la anterior, asi que la
  ventana no la mostraba en marcha hasta que el vigilante la recogia y se podia pedir dos veces.

### Seguridad

- **Redireccion a otra web tras iniciar sesion**: un enlace a `/ajustes/acceso` con un tabulador en
  `siguiente` (`/%09/otro.host`) llevaba a otro dominio despues de entrar. Afecta a la 2.0.0.
- **La imagen de Docker ya no incluye `data/`**: al construirla en el servidor se copiaban dentro la
  contrasena de Ajustes (como hash) y el resto del estado.
- **Leer QR** (Utilidades) ya no abre la imagen con Pillow y zbar dentro de la aplicacion: pasa por
  el proceso aislado del sandbox.
- **Probador de regex** (Texto): su proceso ya no hereda el entorno de la aplicacion
  (`SECRET_KEY`, `AJUSTES_PASSWORD`) y en Linux queda encerrado con Landlock y seccomp como el
  analisis de archivos. Ahora respeta `[sandbox] exigirAislamiento` y mantiene su tope de 512 MB.

## [2.0.0] - 2026-12-09

Estado del servidor y prueba de velocidad en la cabecera, 37 herramientas nuevas (de 79 a 116),
pagina de herramienta renovada y analisis de archivos dentro de un sandbox.

**Al actualizar desde la 1.8.x:**

- Hay dependencias nuevas de Python y de sistema (`iputils-ping` y `traceroute`). En Docker,
  usa la actualizacion completa, que reconstruye la imagen; con `install.sh`, vuelve a
  ejecutarlo o instala esos dos paquetes con `apt`. Un `git pull` solo no basta.
- Las herramientas de Analisis de Archivos necesitan Linux 5.13 o superior con Landlock, en
  x86_64 o aarch64 (lo cumplen Ubuntu 22.04 y 24.04 y Debian 12). Sin el responden `503` hasta
  actualizar el kernel o poner `[sandbox] exigirAislamiento = false` en `config.ini`, que las
  deja analizar con menos proteccion.
- Ping y Traceroute hacia IPs internas y el Barrido de la LAN piden la sesion de Ajustes; sin
  ella responden `403`.

### Anadido

- **Estado del servidor en la cabecera**: CPU, RAM y disco del servidor, tiempo encendido,
  IP publica real del servidor (antes la pastilla mostraba la IP del cliente, que pasa al
  tooltip) y latencia del navegador hasta WebTools. El punto de la IP se pone rojo si la app
  deja de responder o el equipo pierde la red.
- **Prueba de velocidad**: boton en la cabecera que mide bajada, subida, ping y jitter de la
  conexion del servidor contra `speed.cloudflare.com`. Una prueba a la vez, como mucho una por
  minuto, y el ultimo resultado se guarda en `data/estado/velocidad.json`. Se configura en la
  seccion `[estado]` de `config.ini`.
- **37 herramientas nuevas** (de 79 a 116):
  - *Analisis de Archivos*: Inspeccionar ZIP / TAR, Analizar PDF Sospechoso, Visor
    Hexadecimal, Analizar Ejecutable (PE / ELF) y Analizar Macros de Office.
  - *Criptografia*: Decodificar Certificado / CSR, TOTP (2FA), Identificar Tipo de Hash, Hash
    de Contrasena (Argon2 / bcrypt), Claves SSH, Claves Poscuanticas (ML-KEM / ML-DSA) y
    Cifrados Clasicos (CTF).
  - *OSINT*: Analizar Cabeceras de Correo, Certificado TLS de un Host, Contrasena Filtrada
    (Pwned Passwords), Listas Negras (DNSBL), Detector de Typosquatting y Politicas de
    Seguridad del Dominio.
  - *Redes*: Wake-on-LAN, Fabricante por MAC (base OUI del IEEE embebida y regenerable con
    `tools/generar_oui.py`), Calculadora VLSM, Agregar CIDRs, IP en Lista de Rangos, Ping,
    Traceroute y Barrido de la LAN.
  - *Texto*: Extractor de IoCs y Probador de Regex.
  - *Utilidades*: Explicador de Cron, Calculadora chmod, docker run a Compose, Generador de
    .htpasswd y Analizador de auth.log.
  - *JSON y Programacion*: Conversor JSON / YAML / TOML / CSV, Consulta JSONPath, Diff de JSON
    y Formatear SQL.
- **Sondeo de la red interna con sesion de Ajustes**: Ping y Traceroute hacia IPs internas y el
  Barrido de la LAN solo funcionan con la sesion de Ajustes iniciada; sin ella responden `403`.

### Cambiado

- **Dependencias**: nuevas `PyYAML`, `tomli-w`, `bcrypt`, `argon2-cffi`, `sqlparse`, `oletools`
  y `pyparsing`, y los paquetes del sistema `iputils-ping` y `traceroute` en la imagen Docker y
  en `install.sh`. Al actualizar, la actualizacion completa reconstruye la imagen; con
  `install.sh`, vuelve a ejecutarlo o instala esos dos paquetes con `apt`.
- **cryptography** pasa de 42.0.8 a 51.0.1: trae ML-KEM y ML-DSA para Claves Poscuanticas.
- **Limites de peticiones**: Detector de Typosquatting, Traceroute, Barrido de la LAN y
  Analizar Macros usan el limite de las herramientas pesadas (`rateLimitPesadas`).
- **Pagina de herramienta**: cabecera con el icono de la herramienta y la categoria, y un
  desplegable "Como funciona y cuando usarla" con el detalle y los casos de uso que antes solo
  se veian en la tarjeta.
- **Uso de las herramientas**: contador de caracteres y lineas en los campos de texto, tiempo
  transcurrido mientras se ejecuta, `Esc` cancela la ejecucion en curso, el atajo muestra `Cmd`
  en Mac y el estado final indica duracion y tamano de la respuesta. En movil la pagina baja
  sola hasta el resultado.
- **Tablas de resultado**: recuento de filas, filtro de filas (a partir de 8) y boton
  "Copiar CSV" con todas las filas, tambien las que no se pintan.

### Seguridad

- **Analisis de Archivos dentro de un sandbox**: las 17 herramientas leen el archivo en un
  proceso de un solo uso, fuera del servidor, para que uno manipulado no pueda tumbarlo ni
  llegar a sus datos:
  - *Recursos*: plazo maximo y, en Linux, topes de memoria, CPU, tamano de fichero y
    descriptores. Al terminar se elimina el proceso con todos los que haya creado.
  - *Secretos*: no recibe `SECRET_KEY`, `AJUSTES_PASSWORD` ni el resto del entorno de la app.
  - *Disco y red* (Linux): Landlock y seccomp le impiden usar la red, leer el `.env` o `data/` y
    escribir fuera de su directorio temporal. Solo las tres herramientas de metadatos pueden
    lanzar otro programa (exiftool). No exige root ni privilegios extra en el contenedor.
  - *Errores*: un archivo que no se puede procesar devuelve `400`, un fallo de la herramienta
    `500` y un servidor que no puede aislar `503`.
  - *Configuracion*: seccion `[sandbox]` de `config.ini` (`plazoSegundos`, `memoriaMb` y
    `exigirAislamiento`). Cada peticion tarda unas decimas mas por arrancar el proceso.

## [1.8.2] - 2026-12-08

La actualizacion completa vuelve a poderse pedir desde la web con sesion en Ajustes.

### Corregido

- **Ventana "Actualizar WebsTools"**: el boton se quedaba desactivado cuando
  `[actualizaciones] permitirAplicar` estaba en `false` (siempre en Docker), aunque esa
  ventana pide la actualizacion completa al vigilante del servidor, que no depende de esa
  opcion. Ahora se habilita si hay version nueva y basta con tener sesion en Ajustes; sin
  sesion, el boton pasa a "Entrar para actualizar" y lleva al formulario de acceso.
- **Ajustes**: "Actualizacion completa" aparece siempre que hay version nueva, aunque
  "Traer cambios ahora" (el `git pull` dentro del proceso) no este disponible.

## [1.8.1] - 2026-12-08

Ajustes visuales de la pantalla principal y del formulario de acceso a Ajustes.

### Cambiado

- **Tarjetas de categoria**: mas apaisadas (3:2 en lugar de 4:3) y con el icono algo mas
  pequeno, para que la rejilla ocupe menos alto en escritorio.
- **Formulario de acceso a Ajustes** (`/ajustes/acceso`): mas margen interior, titulo y texto
  con mejor espaciado, campos separados del texto por una linea y boton alineado a la
  izquierda. En pantallas estrechas el boton ocupa todo el ancho.

## [1.8.0] - 2026-12-08

Acceso a Ajustes con formulario y sesion, pantalla de Ajustes nueva, tarjetas de herramienta
con icono, detalle y casos de uso, y categoria Descargas propia.

**Al actualizar desde la 1.7.x:**

- Ajustes ya no abre el dialogo de usuario y contrasena del navegador: redirige a
  `/ajustes/acceso`. Los scripts que mandan la contrasena por HTTP Basic siguen funcionando.
- Si cambias la contrasena desde la web, la de `.env` y `config.ini` deja de valer; para volver
  a ella, borra `data/ajustes/password.json`.

### Anadido

- **Acceso a Ajustes con formulario y cookie**: la contrasena se pide en `/ajustes/acceso` en
  vez del dialogo HTTP Basic, y el navegador la recuerda `[app] ajustesSesionDias` dias (30 por
  defecto). Boton "Cerrar sesion" en Ajustes. HTTP Basic sigue valiendo para scripts.
- **Crear la contrasena desde la red**: sin contrasena, Ajustes ya no responde 403 desde otro
  equipo: ofrece crearla con un codigo de un solo uso que la app escribe en su log al arrancar.
- **Cambiar la contrasena desde Ajustes**: se guarda como hash en `data/ajustes/password.json`
  y gana a la de `.env` y `config.ini`; los demas navegadores tienen que volver a entrar.
- **Tarjetas de herramienta con icono, detalle y casos de uso**: cada herramienta tiene su
  icono, y al pasar el raton (o enfocarla con el teclado) la tarjeta se expande en la rejilla
  con una descripcion mas larga y sus casos de uso. En pantallas tactiles se muestra la
  descripcion corta. El buscador de la portada y el filtro de categoria buscan tambien en el
  detalle.
- `[app] ajustesSesionDias` en `config.ini`.

### Cambiado

- **Pantalla de Ajustes redisenada**: ventana con menu lateral y tres secciones (Sistema,
  Conexion y Seguridad) en lugar de una pagina larga con todo seguido.
- **HTTPS**: "Descargar CA" esta siempre visible; si aun no hay certificado, lo emite primero
  y despues descarga la CA.
- `docker-up.sh` e `install.sh` no generan contrasena en `.env` si ya hay una creada desde la
  web.
- **Categoria Descargas**: Descargador de Video/Audio, URL Directa de Video (VLC), Internet
  Downloader y Descargador de Paginas Web salen de Utilidades a su propia categoria en
  `/descargas/`. Las URLs antiguas de esas herramientas y `/utilidades/vlc` redirigen a las
  nuevas.
- Las tarjetas de categoria de la pantalla principal miden todas lo mismo: la ultima fila ya
  no se estira.

## [1.7.0] - 2026-12-08

Auditoria de seguridad, robustez y rendimiento de todas las herramientas, y cabecera nueva.

**Al actualizar desde la 1.6.x:**

- Ajustes pide contrasena desde la red. Si no tenias, la actualizacion genera una y la guarda
  en el `.env` del servidor (`AJUSTES_PASSWORD`); consultala alli. Si la actualizacion la hizo
  el boton de Ajustes, ejecuta una vez `./docker-up.sh` en el servidor para generarla.
- Si entras por un nombre (no por IP), anadelo en `config.ini` (`[server] hostsPermitidos`) o
  en los nombres de Ajustes > HTTPS; si no, la app responde 400.

### Seguridad

- **Editar metadatos**: ya no acepta las pseudo-etiquetas de exiftool que mueven o enlazan el
  archivo (`FileName`, `Directory`, `HardLink`, `SymLink`, `Geotag`...), que permitian crear
  archivos en cualquier ruta del servidor.
- **Probador de API**: rechaza destinos de la red interna, igual que las herramientas OSINT.
- **Proteccion SSRF frente a DNS rebinding**: las herramientas que visitan URLs conectan a la
  IP que validaron, no a la que devuelva una segunda resolucion. El Descargador de Paginas Web
  pasa wget por un proxy local que solo conecta a esa IP. Se bloquean tambien `100.64.0.0/10`
  (CGNAT, Tailscale) y cualquier direccion no publica.
- **Ajustes sin contrasena solo desde el propio servidor**; `docker-up.sh` e `install.sh`
  generan una si falta.
- Peticiones de otras webs a las herramientas (CSRF) rechazadas con 403, y nombres de host
  desconocidos con 400 (DNS rebinding contra la propia app).
- Cabeceras de seguridad en todas las respuestas: CSP, `X-Content-Type-Options`,
  `X-Frame-Options` y `Referrer-Policy`.
- **Docker**: la app ya no corre como root, el codigo va montado en solo lectura (solo `data/`
  es escribible) y el contenedor lleva `no-new-privileges` y limites de memoria y procesos.
- **Streams de VLC**: limite de peticiones en `/utilidades/vlc`, el panel ya no muestra las IPs
  de otros equipos y un stream solo lo finaliza su equipo, el servidor o quien tenga la
  contrasena de Ajustes.
- `gunicorn` 23.0.0 y `pypdf` 6.21.4, con correcciones de seguridad.

### Corregido

- Entradas que bloqueaban el servidor: la extraccion de emails de "Extraer datos web" (3 MB
  tardaban horas), vistas recursivas en el Visor de BD SQLite, HTML/JS/CSS/JSON muy anidados
  en los embellecedores, dominios enormes en las herramientas DNS y el Comparador de textos
  con miles de lineas repetidas.
- Errores 500 con JSON muy anidado en Editar metadatos, una longitud minima enorme en Extraer
  strings y textos con caracteres UTF-16 sueltos; ahora son errores 400 con un mensaje claro.
- Un cuerpo JSON roto ya no se trata como un formulario vacio que "funciona".
- El ofuscador JS `charcode` ya no corrompe los emoji.
- Mensajes propios para un QR demasiado largo y para caracteres no validos.
- **Las paginas no se quedan bloqueadas**: el boton Ejecutar pasa a ser **Cancelar** mientras
  corre, las peticiones se cortan solas a los 170 s, y Ajustes, el Probador de API y el panel de
  streams se recuperan de un fallo de red.

### Cambiado

- Cabecera y pie como barras flotantes con las esquinas redondeadas, fondo nuevo y botones de
  la cabecera redisenados.
- Limites nuevos: 500 KB y 1000 niveles en los embellecedores, 5000 lineas y 200 KB por texto
  en el Comparador, 2953 bytes en el generador de QR, 4096 de longitud minima en Extraer
  strings y 253 caracteres por dominio.
- En Docker, el boton de Ajustes que hacia `git pull` queda desactivado: se usa la
  actualizacion completa.

### Rendimiento

- Propagacion DNS y transferencia de zona consultan los servidores en paralelo (de hasta 20-40 s
  a lo que tarde el mas lento).
- Esteganografia: el PNG se guarda un 40 % mas rapido.
- CSS y JS se cachean un ano en el navegador (la URL cambia al cambiar el archivo) y Caddy
  comprime HTML, CSS, JS y JSON.
- Lecturas acotadas de crt.sh, geolocalizacion, Wayback y la lista de Sherlock, y DNS inverso
  con timeout.

### Anadido

- `[server] hostsPermitidos` en `config.ini`.
- Bateria de tests de robustez que recorre todas las herramientas del catalogo con entradas
  vacias, basura, enormes y fallos de red simulados.

## [1.6.2] - 2026-12-08

### Corregido

- **URL Directa de Video (VLC)**: pegar la opcion `:input-slave` de la 1.6.1 en VLC era
  confuso y fallaba si iba al campo de la URL. Ahora la herramienta da una sola URL de
  WebsTools (`/utilidades/vlc`) que lanza un `ffmpeg`, une video y audio sin recodificar y los
  emite como Matroska. La respuesta trae `urlVlc` en lugar de `urlDirecta`, `urlsDirectas`,
  `extension`, `comandoVlc` y `opcionVlcAudio`.
- **Vigilante de actualizaciones**: con Docker, el contenedor (que corre como root) creaba
  `data/tmp` a nombre de root al pedir una actualizacion. El vigilante, que corre como el
  usuario del clon, no podia tocar su latido y fallaba en cada pasada, asi que el panel decia
  que "no da senales de vida" con el timer activo. Ahora `instalar-vigilante.sh` deja
  `data/tmp` a nombre de ese usuario y `docker-up.sh` la crea antes de levantar el contenedor.
- El vigilante explica en el journal por que no puede escribir el latido y con que comando
  se arregla, en vez de un "Permission denied" suelto.

### Anadido

- Boton **Copiar URL para VLC** en el resultado de URL Directa de Video.
- Panel **Streams activos** en la misma pagina: lista los streams en curso (titulo, calidad,
  IP del reproductor, MB enviados) y permite finalizarlos. Al cerrar VLC se liberan solos.
- `[limites] maxStreamsVlc` en `config.ini` (4 por defecto): streams simultaneos maximos.

## [1.6.1] - 2026-12-07

### Corregido

- **URL Directa de Video (VLC)**: con pistas separadas (video y audio) el video se abria sin
  sonido al pegarlo en *Abrir medio > Red*, que solo admite una URL. La respuesta incluye
  `opcionVlcAudio` (`:input-slave=<URL del audio>`) para pegarlo en *Mostrar mas opciones >
  Opciones adicionales*.

## [1.6.0] - 2026-12-07

HTTPS gestionado desde Ajustes, con Caddy delante (solo Docker), y menu de actualizacion nuevo.

### Anadido

- **Ajustes > HTTPS**: emitir el certificado con la CA interna de Caddy, descargar la CA,
  comprobar desde cada aparato que se fia de ella, probar cada nombre desde el servidor y
  activar o desactivar el HTTPS sin reiniciar nada. El puerto HTTP sigue siempre en claro.
- Contenedor `webtools-caddy` en `docker-compose.yml`, con su propia CA en el volumen
  `caddy_data` y la API de admin solo en la red interna de Compose.
- Puertos HTTP y HTTPS configurables desde Ajustes; se aplican al recrear los contenedores
  (`docker-up.sh`, `docker-update.sh` o la actualizacion completa). `tools/puertos.py` reune la
  regla de prioridad.
- **Ventana "Actualizar WebsTools"**: desde el popup de la version, "Actualizar ahora" abre una
  ventana con la version instalada y la publicada, **que trae** (las secciones del CHANGELOG
  posteriores a la instalada), el progreso de la actualizacion completa con el tiempo
  transcurrido y un boton para recargar la pagina cuando termina.
- Punto de aviso sobre la version de la cabecera cuando hay una publicada mas nueva.
- `[actualizaciones] rama` y `cacheSegundos` en `config.ini`.

### Cambiado

- La version publicada se lee del `version.py` de la rama configurada (por defecto `main`) en
  vez de la ultima release de GitHub. Es lo que trae de verdad la actualizacion (`git pull`) y ya
  no hace falta crear una release a mano. La respuesta se guarda en `data/tmp/` una hora (cinco
  minutos si fallo); "Comprobar versiones" salta esa cache.

- Puertos por defecto: `8580` para HTTP (antes `8500`) y `8543` para HTTPS. **Al actualizar,
  entra por el puerto nuevo** y abre los dos en el firewall.
- El contenedor `webtools` ya no publica puertos: se entra siempre por Caddy, y la app confia en
  el `X-Forwarded-For` que pone el proxy para que el limitador cuente por cliente.

### Corregido

- El popup de la version decia "El repositorio todavia no tiene ninguna release publicada" y no
  dejaba actualizar: el repositorio publica etiquetas, no releases, y GitHub respondia 404.

## [1.5.0] - 2026-11-05

Frases BIP39 en Criptografia: generarlas, verlas como puntos y leerlas desde los puntos.

### Anadido

- **Generador de Frases BIP39**: de 1 a 10 frases de 12, 15, 18, 21 o 24 palabras, en ingles
  (por defecto) o espanol. A `os.urandom` se le puede sumar entropia del navegador, tiradas de
  dados, monedas, texto libre y movimiento del raton; todo se mezcla con SHA-256, asi que un aporte
  malo no debilita el resultado. Cada frase incluye sus puntos, la entropia, la semilla BIP39 con
  passphrase opcional y una contrasena y una clave de 256 bits derivadas con HKDF, que no son
  estandar BIP39 y una cartera no reproduce.
- **Lector de Puntos BIP39**: al marcar los puntos se ve cada palabra al momento y, al ejecutar,
  la frase y si su checksum es valido. Incluye el diccionario completo con sus puntos y un filtro.
- Ambas herramientas avisan de que no deben usarse para carteras con fondos reales, porque la
  frase pasa por el servidor. Sus respuestas llevan `Cache-Control: no-store`.

## [1.4.1] - 2026-10-13

Version y actualizacion a un clic desde la cabecera.

### Anadido

- **Popup de version**: al pulsar la version de la cabecera se abre un popup con la version
  instalada, la ultima publicada y dos botones: **Comprobar versiones** y **Actualizar ahora**
  (este ultimo solo aparece si hay una version nueva y se puede aplicar; pide la actualizacion
  completa y muestra el progreso en el propio popup).

## [1.4.0] - 2026-10-11

Esteganografia en Analisis de Archivos: esconder un archivo dentro de una imagen y recuperarlo.

### Anadido

- **Ocultar Archivo en Imagen**: mete una imagen o cualquier otro archivo en los bits menos
  significativos (LSB) de los canales RGB de una imagen portadora, sin cambio visible. Se guarda
  tambien el nombre original, los datos se comprimen si sale a cuenta y, con contrasena, se
  cifran con AES-GCM (clave derivada con scrypt). La portadora puede ser PNG, JPG, BMP o
  cualquier formato que abra Pillow, pero el resultado se entrega siempre en PNG: un formato con
  perdida destruiria los datos. Si el archivo no cabe, el error dice cuanto ocupa y cuanto admite
  la imagen (unos 3 bits por pixel: una imagen Full HD admite ~760 KB).
- **Extraer Archivo de Imagen**: recupera el archivo oculto y lo descarga con su nombre original;
  si es una imagen se previsualiza en la pagina. Avisa si la imagen no contiene datos ocultos, si
  hace falta contrasena o si la contrasena no es correcta.

## [1.3.0] - 2026-09-28

Actualizacion completa desde Ajustes: el boton ya no se queda en un simple `git pull`.

### Anadido

- **Actualizacion completa desde Ajustes**: junto a "Traer cambios ahora" (el `git pull` de
  siempre) hay un boton nuevo, **Actualizacion completa**, que pide de verdad lo mismo que
  `docker-update.sh` o `install.sh --actualizar`: reconstruir, comprobar `/healthz` y volver
  atras si algo falla. Como la propia app no puede reconstruirse ni reiniciarse a si misma sin
  matarse a mitad de la operacion, el boton solo deja una senial; quien la recoge y ejecuta la
  actualizacion es un **vigilante** nuevo —un temporizador de systemd en el host, fuera del
  contenedor— que la comprueba cada 30 segundos. El panel hace polling del estado mientras
  tanto y avisa si el vigilante no esta instalado o lleva mucho sin dar senales.
- `install.sh` instala el vigilante solo, al final de la instalacion. Para quien despliega con
  Docker hay un instalador aparte, `tools/actualizador/instalar-vigilante.sh` (solo pide sudo
  y systemd, sin tocar paquetes), documentado en el README.

## [1.2.0] - 2026-09-28

Nueva herramienta en Utilidades: descarga paginas web completas para verlas sin conexion.

### Anadido

- **Descargador de Paginas Web**: dale una URL y baja, con `wget` en segundo plano, la pagina
  con sus recursos (imagenes, CSS, JS) o un sitio completo limitado a dos niveles de
  profundidad, y lo entrega listo en un ZIP. Misma proteccion contra SSRF que Internet
  Downloader: se rechaza el host si resuelve a una IP privada o reservada antes de lanzar la
  descarga. Requiere `wget`, que ya trae la imagen Docker y que `install.sh` instala como quinta
  dependencia nativa.

## [1.1.1] - 2026-09-25

Mejoras en el Probador de API: mas detalle sobre por que se acepta o rechaza una clave, y un
modo de envio en lote para probarla varias veces seguidas.

### Anadido

- **Envio en lote en el Probador de API**: numero de peticiones (hasta 100) e intervalo entre
  ellas configurables, con un boton para detener el lote a medias. Cada peticion queda registrada
  en una tabla -numero, si fue aceptada o rechazada, hora, codigo HTTP y duracion- y un clic en la
  fila despliega el detalle completo de esa peticion (cabeceras, cuerpo de la respuesta). Un
  resumen en vivo cuenta cuantas se han aceptado, rechazado o quedado en otro estado.
- La respuesta del Probador de API incluye ahora `categoriaEstado` (exito, rechazada, no
  encontrada, limite alcanzado, error del servidor o desconocido), para distinguir de un vistazo
  el tipo de resultado sin mirar el codigo HTTP.

### Cambiado

- El motivo de un 401 y el de un 403 ya no comparten el mismo mensaje: ahora dicen si la clave no
  esta autenticada o si esta autenticada pero sin permisos. Cuando la API devuelve un mensaje de
  error en el cuerpo (campos como `error`, `message` o `detail`) o una cabecera
  `WWW-Authenticate`, se anaden al motivo en vez de quedarse solo con el codigo de estado.

## [1.1.0] - 2026-09-13

Ocho herramientas de reconocimiento nuevas, un probador de claves API y un instalador para
Ubuntu Server sin Docker. Con esta version WebsTools llega a **74 herramientas** y se despliega
de dos maneras: con Docker, como hasta ahora, o como servicio de systemd sobre el propio
sistema.

### Anadido

- **Ocho herramientas de reconocimiento y OSINT** (la categoria pasa de 11 a 19):
  - **Buscar Usuario (Sherlock)**: busca un nombre de usuario en mas de 400 redes sociales y
    sitios web con la lista de sitios y las reglas de deteccion del proyecto Sherlock. La lista
    se refresca a diario desde GitHub y viene una copia en el repositorio por si no responde.
    Se puede limitar a unos 80 sitios populares (unos diez segundos) o recorrerlos todos, con o
    sin los marcados como NSFW. Un 403, un 429 o una pagina de desafio de un WAF se cuentan
    como "nos bloquean" en vez de como perfil encontrado, que es el falso positivo mas comun.
  - **Comprobar Email (Holehe)**: en que servicios esta registrado un email, con los 120
    modulos de la libreria holehe. Se excluyen siempre los cuatro modulos que averiguan la
    respuesta pidiendo un restablecimiento de contrasena, porque avisan al dueno de la cuenta.
  - **Analizar Cabeceras HTTP**: cabeceras de respuesta, cadena de redirecciones, cookies con
    sus atributos `Secure`/`HttpOnly`/`SameSite`, tecnologias que delatan servidor, framework o
    CDN, y las seis cabeceras de seguridad habituales con cual falta y para que sirve cada una.
  - **Escaner de Puertos**: conexion TCP a los 48 puertos mas habituales o a la lista y rangos
    que se indiquen (hasta 1024 por escaneo), con el nombre del servicio de cada uno abierto.
  - **Transferencia de Zona DNS (AXFR)**: pide la zona completa a cada servidor de nombres del
    dominio y, si alguno la entrega, muestra los registros expuestos.
  - **Wayback Machine**: primera captura, ultimas veinte capturas y enlaces al historico de una
    URL en archive.org.
  - **Extraer Datos de una Pagina**: emails, telefonos, perfiles en redes sociales, dominios
    enlazados, scripts de terceros y comentarios HTML de una pagina, junto a su titulo,
    descripcion, idioma y generador.
  - **robots.txt y Sitemap**: reglas por `User-agent`, sitemaps declarados y URLs que publican
    (sigue un indice de sitemaps y lee tambien los comprimidos).
- Limite propio de **3 ejecuciones por minuto** en Buscar Usuario, Comprobar Email y el Escaner
  de Puertos, que abren cientos de conexiones cada vez.
- `[osint] sherlockSitiosUrl` en `config.ini`: de donde se refresca la lista de sitios de
  Sherlock; vacia, se usa solo la copia del repositorio.
- **Probador de API** en Utilidades: envia una clave API (y un secreto opcional) a la URL que se
  indique -por cabecera `Authorization: Bearer`, `X-API-Key`, autenticacion basica o parametro
  de consulta, a eleccion- y dice si la clave fue aceptada, rechazada o si el endpoint dio algun
  otro error, junto al codigo de estado, la duracion, las cabeceras de limite de peticiones y el
  cuerpo de la respuesta.
- Dependencias nuevas: `holehe`, `httpx` y `trio`. No hacen falta paquetes nativos nuevos.
- **`install.sh`: instalacion nativa en Ubuntu Server**, sin Docker. Fuera de Docker habia que
  instalar a mano los cuatro paquetes nativos (`libmagic1`, `libzbar0`,
  `libimage-exiftool-perl`, `ffmpeg`) de los que dependen la deteccion de tipo, la lectura de
  QR, los metadatos y la conversion de video, y el que se dejaba uno lo descubria al usar esa
  herramienta. El script los instala con `apt`, crea el entorno virtual con Python 3.11+ (en
  Ubuntu 22.04 explica como traerlo del PPA deadsnakes), genera el `.env` con una `SECRET_KEY`
  aleatoria y registra el servicio `webstools` en systemd con los mismos parametros de gunicorn
  que la imagen Docker y el puerto de `config.ini`. Corre con el usuario que instala, dueno del
  clon, asi que el boton de actualizar de la web sigue funcionando. Abre el puerto en `ufw` si
  esta activo y espera a que `/healthz` responda antes de dar la instalacion por buena. Se
  puede relanzar para reinstalar o tras cambiar el puerto, y con `--actualizar` hace el `git
  pull` (apartando `config.ini` como `docker-update.sh`), reinstala las dependencias y
  reinicia.
- La CI ejecuta `install.sh` en un Ubuntu limpio y comprueba que el servicio queda activo,
  `/healthz` responde, las dependencias nativas cargan y el script es idempotente.

### Cambiado

- Los mensajes de la pantalla de ajustes dicen como reiniciar y como actualizar en los dos
  despliegues (`docker compose restart webtools` / `sudo systemctl restart webstools`).

### Corregido

- `docker-up.sh` y `docker-update.sh` estaban en el repositorio sin el bit de
  ejecucion (el proyecto se desarrolla en Windows, donde no existe): en un clon nuevo en Linux
  `./docker-up.sh` fallaba con `Permission denied` y habia que hacer `chmod +x` a mano.
- Ese `chmod +x` era ademas para git un cambio local, y `docker-update.sh` se negaba a
  actualizar por el ("Hay cambios locales que el pull pisaria: docker-up.sh,
  docker-update.sh") sin que nadie hubiese editado nada. Ahora solo cuentan los cambios de
  contenido: los de permisos se apartan y se restauran solos, como los de `config.ini`.

## [1.0.0] - 2026-09-03

Primera version publica. WebsTools reune 65 herramientas de ciberseguridad y administracion de
sistemas en una sola web, pensada para desplegarse en un servidor de la red local y usarse
desde el navegador de cualquier dispositivo de la LAN.

### Anadido

- **65 herramientas** repartidas en siete categorias: analisis de archivos (10), criptografia
  (9), OSINT (11), redes (7), texto (8), utilidades (12) y JSON/programacion (8).
- **Buscador global** en la pantalla principal, con filtro por nombre, descripcion y categoria,
  atajo `/` para enfocarlo, `Enter` para abrir la primera coincidencia y `Esc` para limpiar.
  Cada categoria tiene ademas su propio filtro.
- **Panel de resultados legible**: fichas de campo, tablas e insignias en lugar de un volcado de
  JSON, con estado y tiempo de la peticion, copia de un valor con un clic, botones de copiar y
  guardar el resultado entero y vista del JSON crudo.
- **Formularios con ayudas**: ejemplos dentro del campo, obligatorios marcados y validados antes
  de enviar, `Ctrl + Enter` para ejecutar y boton de limpiar.
- **Errores explicados** en el propio panel, tambien los del limitador y los archivos demasiado
  grandes, en vez de la pagina de error del servidor.
- **Rate limiting por IP**: 20 ejecuciones/minuto en general, 15 en OSINT, 6 en el descargador
  de video y 2 al actualizar la aplicacion. Navegar por el catalogo no gasta cupo.
- **Actualizacion desde la propia web**: `/ajustes` compara la version instalada con la ultima
  release publicada en GitHub y, si hay una nueva, la trae con un `git pull --ff-only` sobre el
  clon desde el que corre la app. Se puede desactivar con `[actualizaciones] permitirAplicar`.
- **Recarga del catalogo de herramientas** desde `/ajustes`, sin reiniciar el servidor.
- **Aviso de version nueva en la cabecera** de cualquier pagina, con el resultado cacheado una
  hora en el navegador para no gastar peticiones a GitHub en cada cambio de pagina.
- **Herramientas usadas recientemente** en la pantalla principal, guardadas en el navegador de
  quien mira y no en el servidor.
- **Contrasena opcional para los ajustes** (`[app] ajustesPassword` o `AJUSTES_PASSWORD`), que
  cubre la pantalla y las dos acciones capaces de cambiar el codigo que ejecuta el servidor.
- **`docker-update.sh`**: actualiza la instalacion en marcha con un comando. Aparta los
  cambios locales de `config.ini` para que el pull no choque, etiqueta cada imagen con su
  version, espera a que la aplicacion responda de verdad y **vuelve sola a la version anterior**
  si la nueva no arranca en 90 segundos. Se reejecuta desde una copia, porque el propio `git
  pull` reemplaza el fichero que el interprete esta leyendo.
- **`/healthz` y healthcheck** en `docker-compose.yml`. No dice solo que el proceso siga vivo:
  cuenta las herramientas del catalogo y responde 503 si no hay ninguna, que es como se
  manifiesta una actualizacion con un modulo de categoria roto.
- **Integracion continua** en GitHub Actions: la suite completa en Linux con las cuatro
  dependencias nativas instaladas -las que hacen que en Windows esos tests se salten-,
  construccion de la imagen Docker con arranque real contra `/healthz`, y comprobacion de que
  cada etiqueta `v*` coincide con el numero de `version.py`.
- **Despliegue en un comando** con `./docker-up.sh`: genera el `.env`, crea la `SECRET_KEY`,
  lee el puerto de `config.ini` y levanta el contenedor con las dependencias nativas incluidas.
- **Configuracion centralizada** en `config.ini`: puerto, tamano maximo de subida, timeouts de
  OSINT, confianza en `X-Forwarded-For` y ajustes de actualizacion.

### Corregido

- Las tarjetas de herramienta se pintaban debajo de las categorias en la pantalla principal y
  el buscador no ocultaba nada: el `display: flex` de las tarjetas y de las cuadriculas ganaba
  a la regla `display: none` que el navegador aplica al atributo `hidden`.
- El limite de peticiones era el doble del configurado: las cuentas por IP viven en la memoria
  del proceso y gunicorn arrancaba con dos workers, cada uno con su propio contador. Ahora
  arranca un solo proceso con ocho hilos, que ademas atiende mas peticiones a la vez.
- Detectar el tipo real de un archivo colgaba el proceso en Windows: `python-magic` busca
  `libmagic` al importarse y, si no la encuentra, el import se queda bloqueado en vez de
  fallar. Ahora se salta directamente a la deteccion por cabecera. Colgaba tambien la suite de
  tests entera, que ahora termina en un par de segundos.
- Analizar la firma de un ejecutable PE que declaraba menos entradas de directorio de las
  necesarias devolvia un error 500 (`IndexError`) en vez de informar de que no esta firmado.
- `X-Forwarded-For` se creia por defecto. Sin un proxy inverso delante, esa cabecera la elige
  quien hace la peticion, asi que bastaba con cambiarla en cada llamada para saltarse el rate
  limit. Ahora hay que activarla a mano (`[proxy] confiarXForwardedFor`).
- La imagen Docker copiaba dentro el entorno virtual del equipo de desarrollo, 110 MB de
  paquetes compilados para otro sistema operativo que ademas quedaban sin usar. Anadido un
  `.dockerignore`.
- Aviso al arrancar si la aplicacion esta usando la `SECRET_KEY` de ejemplo del repositorio,
  que es publica.

[1.1.1]: https://github.com/FranciscoFdez05/WebsTools/releases/tag/v1.1.1
[1.1.0]: https://github.com/FranciscoFdez05/WebsTools/releases/tag/v1.1.0
[1.0.0]: https://github.com/FranciscoFdez05/WebsTools/releases/tag/v1.0.0
