# Documentación de WebsTools

Detalles técnicos y de administración de WebsTools. Para instalarlo y empezar a usarlo, consulta el [README](README.md). Los datos que pide cada herramienta, con un ejemplo y su captura, están en la [guía de herramientas](docs/DOCUMENTACION.md), que también se abre dentro de la aplicación con el botón **Documentacion**.

[Read in English](DOCUMENTATION.en.md)

## Índice

- [Arquitectura](#arquitectura)
- [Estructura de carpetas](#estructura-de-carpetas)
- [Herramientas](#herramientas)
- [Uso de la interfaz](#uso-de-la-interfaz)
- [Herramientas con particularidades](#herramientas-con-particularidades)
- [Análisis en un proceso aislado](#análisis-en-un-proceso-aislado)
- [Seguridad y accesos](#seguridad-y-accesos)
- [HTTPS](#https)
- [Configuración](#configuración)
- [Instalación en detalle](#instalación-en-detalle)
- [Actualizaciones](#actualizaciones)
- [Administración](#administración)
- [API](#api)
- [Datos guardados](#datos-guardados)
- [Desarrollo](#desarrollo)
- [Publicación](#publicación)

## Arquitectura

WebsTools es una aplicación Flask que genera las páginas en el servidor y usa JavaScript sin bibliotecas en el navegador. Corre en un solo proceso de gunicorn con 8 hilos y un plazo de 180 segundos por petición.

El proceso es único a propósito: el límite de peticiones, los streams de VLC, los errores y los logs del panel Dev viven en su memoria. Con varios procesos, cada uno llevaría su propia cuenta.

| Pieza | Función |
| --- | --- |
| Aplicación (`webtools`) | Páginas, API y herramientas |
| Caddy (`webtools-caddy`) | Solo en Docker. Publica los puertos y gestiona el HTTPS |
| Proceso aislado | Uno por análisis. Lee los archivos subidos |
| Servidor de fork | Solo en Linux. Crea los procesos aislados con las bibliotecas ya cargadas |
| Vigilante | Temporizador de systemd en el servidor. Ejecuta las actualizaciones pedidas desde la web |

Recorrido de una petición a una herramienta:

1. Se comprueban el nombre de host, el origen de la petición, el modo mantenimiento y la sesión.
2. Se aplica el límite de peticiones por IP.
3. La ruta de la categoría valida los campos y llama a su lógica.
4. Si hay un archivo, la lógica se ejecuta en el proceso aislado.
5. La respuesta vuelve en JSON, o como archivo si la herramienta genera uno.

Una categoría que no se puede importar no impide arrancar: desaparece de la portada, el error queda en el panel Dev y `/healthz` responde 503.

## Estructura de carpetas

| Ruta | Contenido |
| --- | --- |
| `app.py` | Creación de la aplicación, seguridad, límites y rutas de Ajustes |
| `catalogo.py` | Registro de categorías y recarga del catálogo |
| `config.py`, `config.ini` | Lectura de la configuración y valores por defecto |
| `ajustes_limites.py` | Límites que se cambian desde la web |
| `acceso_ajustes.py`, `cuentas.py`, `cuentas_routes.py` | Contraseña de Ajustes y cuentas de usuario |
| `tls.py`, `tls_routes.py`, `clientes_tls.py` | HTTPS con Caddy y certificados de cliente |
| `actualizador.py`, `version_remota.py`, `version.py` | Versión instalada, versión publicada y actualización |
| `estado_servidor.py`, `estado_routes.py` | Métricas de la cabecera |
| `dev_routes.py`, `registro_*.py` | Panel Dev: errores, logs, procesos, sandbox y entorno |
| `modos.py` | Modo mantenimiento |
| `entrada.py`, `limites_peticion.py`, `salida.py` | Validación de campos, cuotas y respuestas JSON |
| `documentacion.py` | Convierte `docs/DOCUMENTACION.md` en las páginas de ayuda |
| `categories/<categoria>/` | `routes.py` con el catálogo y las rutas, y `logic.py` y otros módulos con la lógica |
| `templates/`, `static/` | Plantillas, estilos, JavaScript, iconos y capturas |
| `tools/` | Puertos, contraseña inicial, iconos, base de fabricantes, empaquetado y vigilante |
| `despliegue/` | Archivos del paquete que instala la imagen publicada |
| `tests/` | Pruebas con pytest |
| `perf/` | Scripts para medir el rendimiento |
| `data/` | Datos de la instalación. No está versionada |

## Herramientas

Hay 130 herramientas en ocho categorías. Los nombres aparecen como en la aplicación.

### Análisis de archivos (20)

| Herramienta | Descripción |
| --- | --- |
| Generar Hashes | Calcula MD5, SHA1, SHA256 y SHA512 de un archivo |
| Verificar Hash | Comprueba si el hash de un archivo coincide con el esperado |
| Detectar Tipo Real | Detecta el tipo real de un archivo por su contenido, no por la extensión |
| Calcular Entropia | Entropía de Shannon, para detectar cifrado o empaquetado |
| Ver Metadatos | Muestra los metadatos EXIF de una imagen o de un PDF |
| Eliminar Metadatos | Limpia los metadatos y descarga el archivo saneado |
| Editar Metadatos | Edita etiquetas EXIF de una imagen y descarga el resultado |
| Extraer Strings | Extrae cadenas imprimibles de un binario (equivalente a `strings`) |
| Visor de Base de Datos | Explora una SQLite: tablas, vistas, esquema y filas |
| Analizar Firma Digital | Comprueba la firma Authenticode de un ejecutable PE de Windows |
| Ocultar Archivo en Imagen | Esteganografía LSB: esconde una imagen o cualquier archivo dentro de otra imagen, con contraseña opcional |
| Extraer Archivo de Imagen | Recupera el archivo oculto con su nombre original |
| Cifrar / Descifrar Archivo | Protege cualquier archivo con contraseña, en formato propio (AES-256-GCM) o en uno compatible con GnuPG, age, 7-Zip y OpenSSL, y da el código para descifrarlo en Python, Node.js, PHP, Java, C#, Go, Ruby o la terminal, según el formato |
| Inspeccionar ZIP / TAR | Lista el contenido sin extraerlo y avisa de Zip Slip, enlaces, bombas de descompresión, cifrado, ejecutables y setuid |
| Analizar PDF Sospechoso | Cuenta JavaScript, OpenAction, Launch, archivos incrustados (también ofuscados con `#xx`) y extrae URLs, sin abrir el PDF |
| Visor Hexadecimal | Volcado al estilo `hexdump -C` desde cualquier desplazamiento, por páginas |
| Analizar Ejecutable (PE / ELF) | Secciones con entropía, imports, APIs sospechosas, empaquetadores, imphash y protecciones (ASLR, DEP/NX, CFG, PIE, RELRO) |
| Analizar Macros de Office | Extrae con olevba las macros VBA y XLM y señala autoejecución, shell, descargas, ofuscación e IoCs (en un proceso aparte con plazo) |
| Analizar Captura de Red (PCAP) | Conversaciones, consultas DNS, servidores TLS (SNI), peticiones HTTP y credenciales en claro de un pcap o pcapng, con aviso de barridos de puertos y suplantación ARP |
| Escaner YARA | Busca patrones de malware y claves expuestas con las reglas incluidas o con las tuyas, pegadas o en un `.yar` |

### Criptografía (18)

| Herramienta | Descripción |
| --- | --- |
| Generar Claves RSA | Par de claves RSA privada y pública en formato PEM |
| Generar Clave AES | Clave AES aleatoria en Base64 y Hex |
| Cifrar AES-GCM | Cifra un texto con AES en modo GCM usando una clave Base64 |
| Descifrar AES-GCM | Descifra un texto cifrado con AES-GCM |
| Cifrar RSA | Cifra un texto con una clave pública RSA (OAEP-SHA256) |
| Descifrar RSA | Descifra un texto con una clave privada RSA (OAEP-SHA256) |
| Generar HMAC | Calcula el HMAC de un texto con una clave secreta |
| JWT Inspector | Decodifica un JWT y valida su firma si se aporta la clave o secreto |
| Generador de Frases BIP39 | De 1 a 10 frases de 12 a 24 palabras en inglés o español, con entropía adicional, puntos, semilla, contraseña y clave |
| Lector de Puntos BIP39 | Rellena los puntos de cada palabra y obtiene la frase y su validez; incluye el diccionario con sus puntos |
| Generar Certificado Autofirmado | Certificado X.509 autofirmado junto a su clave privada |
| Decodificar Certificado / CSR | Campos, caducidad, nombres alternativos, clave y huellas de uno o varios PEM (también cadenas completas y CSR) |
| TOTP (2FA) | Genera secretos con su URI `otpauth://` y QR, calcula el código actual y verifica códigos (RFC 6238) |
| Identificar Tipo de Hash | Más de 30 formatos con su modo de hashcat y formato de John the Ripper; admite líneas `usuario:hash` |
| Hash de Contrasena (Argon2 / bcrypt) | Genera hashes Argon2id o bcrypt y verifica contraseñas contra un hash, con topes de coste |
| Claves SSH | Pares Ed25519 o RSA 4096 en formato OpenSSH, con frase opcional, y huella de una clave pública |
| Claves Poscuanticas (ML-KEM / ML-DSA) | Pares ML-KEM-768/1024 y ML-DSA-44/65/87 en PEM compatible con OpenSSL 3.5; encapsula y desencapsula secretos, firma y verifica |
| Cifrados Clasicos (CTF) | César, ROT13, ROT47, Atbash, Vigenère y XOR, con fuerza bruta para César y XOR de un byte |

### OSINT (27)

| Herramienta | Descripción |
| --- | --- |
| WHOIS | Datos de registro público de un dominio |
| DNS Lookup | Consulta los registros DNS de un dominio |
| Reverse DNS | Nombre de host asociado a una IP |
| DNS Propagation | Consulta un registro contra varios resolvers públicos |
| Geolocalizacion IP | Ubicación aproximada de una dirección IP |
| ASN Lookup | Sistema autónomo (ASN) al que pertenece una IP |
| Comprobar SPF | Comprueba si un dominio tiene un registro SPF publicado |
| Comprobar DKIM | Comprueba el registro DKIM de un dominio para un selector |
| Comprobar DMARC | Comprueba si un dominio tiene un registro DMARC publicado |
| Comprobar IP Cloudflare | Verifica si una IP está en los rangos publicados por Cloudflare |
| Buscar Subdominios | Subdominios vía Certificate Transparency (crt.sh) |
| Buscar Usuario (Sherlock) | Busca un nombre de usuario en más de 400 redes y sitios, con las reglas del proyecto Sherlock |
| Comprobar Email (Holehe) | En qué servicios está registrado un email, con los módulos de holehe y sin avisar al dueño |
| Analizar Cabeceras HTTP | Cabeceras, redirecciones, cookies, tecnologías detectadas y cabeceras de seguridad que faltan |
| Escaner de Puertos | Puertos TCP abiertos de un host: los habituales o los que indiques (hasta 1024) |
| Transferencia de Zona DNS (AXFR) | Pide la zona completa a cada servidor de nombres y muestra los registros si alguno la entrega |
| Wayback Machine | Primera captura, últimas capturas y enlaces al histórico de una URL en archive.org |
| Extraer Datos de una Pagina | Emails, teléfonos, perfiles en redes sociales, dominios enlazados, scripts externos y comentarios HTML |
| robots.txt y Sitemap | Rutas que el sitio pide no indexar y URLs que publica en su sitemap |
| Analizar Cabeceras de Correo | Camino de servidores, IP de origen, SPF/DKIM/DMARC y avisos de suplantación de un `.eml` o de las cabeceras pegadas |
| Certificado TLS de un Host | Validez para un navegador, caducidad, nombres, huellas y versiones de TLS aceptadas (avisa de 1.0 y 1.1) |
| Contrasena Filtrada (Pwned Passwords) | Cuántas veces aparece en filtraciones, por k-anonimato: solo sale el prefijo del SHA-1 |
| Listas Negras (DNSBL) | Una IPv4 o un dominio (y sus IPs) en Spamhaus, SpamCop, Barracuda, SURBL y otras, con el motivo |
| Detector de Typosquatting | Variantes de un dominio (omisiones, teclas vecinas, homoglifos, otras extensiones) que están registradas y si tienen MX |
| Politicas de Seguridad del Dominio | CAA, DNSSEC, MTA-STS, TLS-RPT, BIMI y `security.txt`, con puntuación |
| Buscador de CVE | Ficha de la NVD con CVSS, versiones afectadas, probabilidad de explotación (EPSS) y si ya se explota (KEV de la CISA); también busca por producto |
| Reputacion de Hash, IP o Dominio | VirusTotal y AbuseIPDB con tu clave de API o la del servidor; solo sale el dato consultado, nunca un archivo |

### Redes (20)

| Herramienta | Descripción |
| --- | --- |
| Conversor CIDR | Dirección de red, máscara y broadcast a partir de un CIDR |
| Calculadora de Subredes | Rango de hosts utilizables de una subred |
| Calculadora Wildcard | Máscara wildcard inversa de un CIDR |
| Validar IPv4/IPv6 | Comprueba validez y versión de una IP |
| Conversor IP <-> Decimal | IPv4 a su representación decimal y viceversa |
| Conversor IPv4 <-> IPv6 | IPv4 a IPv6 mapeada (`::ffff:a.b.c.d`) y viceversa |
| Generador de MAC Aleatorias | Dirección MAC unicast administrada localmente |
| Wake-on-LAN | Enciende un equipo de la LAN con el paquete mágico (solo con `install.sh`; en Docker el broadcast no sale del contenedor) |
| Fabricante por MAC | Fabricante de una o varias MAC con la base OUI del IEEE embebida, sin conexión |
| Calculadora VLSM | Reparte una red IPv4 en subredes de tamaño variable según los hosts de cada una |
| Agregar CIDRs | Une IPs, CIDRs y rangos `inicio-fin` en el menor número de bloques (IPv4 e IPv6) |
| IP en Lista de Rangos | En qué rangos de una lista está cada IP |
| Ping | Si un host responde desde el servidor, pérdida y latencias. IPs internas: con sesión de Ajustes |
| Traceroute | Saltos desde el servidor hasta un destino con su latencia. IPs internas: con sesión de Ajustes |
| Barrido de la LAN | Equipos activos de una red privada (hasta una /24) con nombre, puertos y, con `install.sh`, MAC y fabricante. Solo con sesión de Ajustes |
| Banner de Servicios | Saludo de hasta 20 puertos TCP (con sonda HTTP si el servicio calla) y el software y versión que anuncia: SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL, Redis, VNC. IPs internas: con sesión de Ajustes |
| Huella de SO por TTL | Familia de sistema probable (Linux/macOS, Windows, equipo de red) y saltos a partir del TTL del ping. Orientativo. IPs internas: con sesión de Ajustes |
| Escaner nmap | nmap con perfiles fijos de escaneo TCP connect: 100 o 1000 puertos habituales, con o sin detección de versión, o los puertos indicados. IPs internas: con sesión de Ajustes |
| Descubrir Servicios de la LAN | Dispositivos que se anuncian por SSDP (UPnP) y mDNS: routers, impresoras, Chromecast, NAS. Solo con sesión de Ajustes y con `install.sh` |
| Nombres NetBIOS | Nombre de equipo, grupo de trabajo, usuario y MAC de equipos Windows/Samba de una IP o una /24 privada. Solo con sesión de Ajustes |

### Texto (11)

| Herramienta | Descripción |
| --- | --- |
| Codificar Texto | Codifica a Base64, URL Encode, HTML Encode, Hex, Binario o ASCII |
| Decodificar Texto | Decodifica desde Base64, URL Encode, HTML Encode, Hex, Binario o ASCII |
| JWT Decoder | Cabecera y cuerpo de un JWT sin verificar la firma |
| Generador de UUID | UUID versión 1 o versión 4 |
| Generador de Contrasenas | Longitud y conjuntos de caracteres configurables |
| Generador de Passphrase | Estilo diceware, a partir de una wordlist embebida |
| Comprobar Fortaleza de Contrasena | Análisis con la biblioteca zxcvbn |
| Comparador de Textos (Diff) | Compara dos textos y muestra las diferencias línea a línea |
| Extractor de IoCs | IPs, dominios, URLs, emails, hashes y CVEs de un texto, y conversión defang/refang (`hxxp`, `[.]`) |
| Probador de Regex | Coincidencias, grupos, reemplazo y división, en un proceso aparte que corta las expresiones con retroceso catastrófico |
| Texto a ASCII Art | Dibuja un texto con letras grandes en más de 500 fuentes FIGlet (ANSI Shadow, Doom, Slant...), con ancho y alineación |

### Utilidades (17)

| Herramienta | Descripción |
| --- | --- |
| Probador de API | Comprueba si una clave API es válida contra un endpoint, con envío en lote y motivo del rechazo |
| QR Generator | Genera un código QR desde un texto o URL y lo descarga como PNG |
| QR Reader | Lee el contenido de uno o varios códigos QR en una imagen |
| Conversor Timestamp <-> Fecha | Timestamp Unix a ISO 8601 y viceversa |
| Conversor Unix Time | Entre segundos y milisegundos Unix |
| Conversor de Unidades | Longitud, peso, datos y temperatura |
| Generador de Claves API | Clave aleatoria criptográficamente segura |
| Generador de Lorem Ipsum | Párrafos de texto de relleno |
| Generador de Nombres Aleatorios | Nombres y apellidos aleatorios |
| Generador de User-Agent | User-Agent real de una lista curada por navegador |
| Explicador de Cron | Explica una línea de cron (o `@daily`...) y calcula sus próximas ejecuciones |
| Calculadora chmod | Permisos entre octal y simbólico, con setuid, setgid y sticky y el comando `chmod` |
| docker run a Compose | Convierte un `docker run` en un servicio de `docker-compose.yml` y lista lo que no se pudo traducir |
| Generador de .htpasswd | Línea `usuario:hash` bcrypt con ejemplos para Apache, nginx y Caddy |
| Analizador de auth.log | Fallos de SSH por IP y usuario, accesos, sudo e IPs que fallaron y luego entraron |
| Analizador de Logs Web | Tráfico, ataques (SQLi, XSS, Log4Shell, rutas sensibles), escáneres y fuerza bruta en un log de nginx, Apache o Caddy, y qué ataques recibieron un 200 |
| Auditor de Configuraciones | Fallos de seguridad por gravedad en `sshd_config`, Dockerfile, docker-compose y nginx, con la línea y cómo arreglarlos |

### Descargas (5)

| Herramienta | Descripción |
| --- | --- |
| Descargador de Video/Audio | MP4 o MP3 desde YouTube, Twitter/X, TikTok y otras webs |
| URL Directa de Video (VLC) | Una URL de WebsTools que emite el vídeo con audio para pegarla en VLC (*Medio > Abrir ubicación de red*), con panel de streams activos para finalizarlos |
| Internet Downloader | Descarga desde una URL pública (solo http/https, IPs privadas bloqueadas) |
| Descargador de Paginas Web | Baja una página (con sus recursos) o un sitio limitado en profundidad con `wget` y lo entrega en un ZIP |
| Compartir por QR | Pasa un archivo a otro aparato con un QR que lleva la clave: se cifra en el navegador (AES-256-GCM) y el servidor solo guarda el cifrado hasta que caduca o se agotan sus descargas |

### JSON y programación (12)

| Herramienta | Descripción |
| --- | --- |
| Formatear JSON | Indenta y da formato legible a un JSON |
| Validar JSON | Comprueba si un texto es JSON válido |
| Minificar JSON | Elimina espacios y saltos de línea innecesarios de un JSON |
| Beautify XML | Indenta y da formato legible a un XML |
| Beautify HTML | Indenta y da formato legible a un HTML |
| Beautify CSS | Indenta y da formato legible a un CSS |
| Beautify JavaScript | Indenta y da formato legible a un JavaScript |
| Ofuscar JavaScript | Ofusca código JavaScript para dificultar su lectura manteniéndolo ejecutable |
| Conversor JSON / YAML / TOML / CSV | Convierte datos entre los cuatro formatos (YAML en modo seguro y con tope de alias) |
| Consulta JSONPath | Valores y rutas de un JSON con claves, índices, comodines, `..`, rangos y filtros `[?(@.campo op valor)]` |
| Diff de JSON | Claves añadidas, eliminadas y valores cambiados entre dos JSON, con su ruta |
| Formatear SQL | Indenta una consulta con palabras clave en mayúsculas, o la minifica |

Las direcciones antiguas bajo `/utilidades/` de las herramientas que se movieron a Descargas, y `/utilidades/vlc`, redirigen a `/descargas/`.

## Uso de la interfaz

- **Formulario y resultado:** el formulario queda a la izquierda y el resultado a la derecha, con el estado y el tiempo de la petición. Los campos obligatorios llevan asterisco y se validan antes de enviar. Los vacíos no se envían, así que la herramienta aplica su valor por defecto.
- **Archivos generados:** se descargan solos. El panel muestra su nombre, su tamaño, una vista previa si es una imagen y un enlace para repetir la descarga.
- **Valores recordados:** **Autocompletar** recupera la última ejecución y los campos de una línea sugieren los últimos valores. **Datos guardados** guarda varios juegos de valores con nombre. Todo queda en el `localStorage` del navegador. Las contraseñas, claves privadas, secretos, tokens y frases BIP39 nunca se guardan.
- **Recientes:** la portada muestra las seis últimas herramientas abiertas en ese navegador.
- **Filtro:** la portada busca por nombre, descripción o categoría, y cada categoría tiene su propio filtro.

### Estado del servidor en la cabecera

La cabecera muestra CPU, RAM, disco, tiempo encendido, IP pública del servidor y latencia desde el navegador. Los recursos pasan a amarillo desde el 80 % y a rojo desde el 95 %. El punto de la IP se pone rojo si la aplicación deja de responder. La CPU, la RAM y el tiempo encendido del equipo se leen de `/proc`, así que solo aparecen en Linux.

El botón de velocidad mide bajada, subida y ping de la conexión **del servidor** contra `speed.cloudflare.com`. Usa unos 35 MB, solo admite una prueba a la vez y espera un minuto entre dos. Se recuerda el último resultado.

## Herramientas con particularidades

### Vídeo en VLC

1. En **Descargas > URL Directa de Video (VLC)** pega la URL del vídeo, elige la calidad y pulsa **Ejecutar**.
2. Pulsa **Copiar URL para VLC**.
3. En VLC, abre *Medio > Abrir ubicación de red*, pega la URL y pulsa Reproducir.

YouTube sirve el vídeo y el audio por separado. WebsTools los une con `ffmpeg`, sin recodificar, y los emite como Matroska. El vídeo pasa por el servidor y no se puede avanzar ni retroceder.

**Streams activos** muestra el título, la calidad, la IP del reproductor y los MB enviados, y permite finalizar cada uno. Al cerrar VLC, el stream se libera solo. Si se llega a `maxStreamsVlc`, el siguiente recibe un 503.

### Compartir por QR

1. En **Descargas > Compartir por QR** elige el archivo, la caducidad (10 minutos, 1 hora o 24 horas) y las descargas permitidas (1, 5 o ilimitadas), y pulsa **Ejecutar**.
2. Escanea el QR con el móvil y pulsa **Descargar y descifrar**.

El navegador cifra el archivo y su nombre con AES-256-GCM antes de subirlo. La clave va detrás de `#k=` en la dirección, una parte que el navegador nunca envía. El servidor solo guarda bytes cifrados.

- Hace falta [HTTPS](#https), con la CA instalada en el móvil. En el propio servidor también vale `http://localhost` para cifrar. Con el HTTPS activo, el QR apunta siempre a su puerto.
- Abrir la página no gasta descargas; las gasta **Descargar y descifrar**. Con la última, el archivo se borra. **Dejar de compartir** lo retira antes.
- Quien tenga el QR o el enlace completo puede descargar el archivo.
- El archivo se cifra en la memoria del navegador. En móviles conviene no pasar de unos cientos de MB.

### Cifrar y descifrar archivos

| Formato | Se abre con | Detecta cambios | Nombre original |
| --- | --- | --- | --- |
| WebsTools (`.cifrado`) | WebsTools o el código de **Ver codigo** | Sí | Cifrado dentro |
| OpenPGP (`.gpg`) | GnuPG, Kleopatra, GPG Suite | Sí | Cifrado dentro |
| age (`.age`) | age, rage | Sí | No se guarda |
| ZIP AES-256 (`.zip`) | 7-Zip, WinRAR, WinZip, Keka | Sí | A la vista |
| OpenSSL AES-CBC (`.enc`) | `openssl` y la mayoría de lenguajes | No | No se guarda |

Al descifrar, el formato se reconoce solo, salvo en OpenSSL, que necesita el mismo tamaño de clave y las mismas iteraciones. **Ver codigo** da un programa para descifrar cada formato; los lenguajes disponibles dependen del formato. Los formatos distintos del propio están en el código actual y se publicarán en la próxima versión.

### Diagnóstico y reconocimiento de red

Los programas se ejecutan con una lista fija de argumentos, sin shell y con la IP ya resuelta y validada.

| Herramienta | IP públicas | IP internas |
| --- | --- | --- |
| Ping, Traceroute, Banner de Servicios, Huella de SO por TTL, Escaner nmap | Sin restricciones | Con sesión de Ajustes |
| Barrido de la LAN, Descubrir Servicios de la LAN, Nombres NetBIOS | No se aplica | Siempre con sesión de Ajustes |

- Sin sesión responden 403. También vale la contraseña de Ajustes por HTTP Basic.
- El barrido y NetBIOS abarcan como mucho una `/24` privada. En modo `icmp+tcp`, el barrido prueba también los puertos 22, 80, 443, 445, 3389 y 8080.
- nmap usa perfiles fijos (`-sT -Pn -n -T4`) y no necesita root. No hay escaneo SYN ni detección de sistema con `-O`. El usuario solo elige el perfil y, en `puertos-indicados`, hasta 1024 puertos.
- En Docker el servidor ve la red del contenedor. El barrido no muestra MAC ni fabricante, y ni Wake-on-LAN ni el descubrimiento SSDP/mDNS llegan a la LAN. Con `install.sh` funcionan.

### Frases BIP39

**No las uses para carteras con fondos reales.** La frase pasa por el servidor y, sin HTTPS, viaja sin cifrar. Para una cartera, usa un dispositivo dedicado y sin conexión.

- **Generador:** crea de 1 a 10 frases de 12, 15, 18, 21 o 24 palabras, en inglés o español. Parte siempre de `os.urandom` y puede sumar texto, dados, movimientos del ratón o el instante de las pulsaciones. Todo se mezcla con SHA-256, así que un aporte malo no debilita el resultado.
- **Datos derivados:** cada frase incluye sus puntos, la entropía, la semilla BIP39, una contraseña de 24 caracteres y una clave de 256 bits. La contraseña y la clave se derivan con HKDF y no son estándar BIP39: una cartera no las reproduce. La passphrase cambia la semilla y todo lo derivado.
- **Lector:** convierte los puntos o números en palabras y comprueba el checksum. Incluye el diccionario completo.
- **Puntos:** cada palabra se representa por su número (de 1 a 2048) con 12 puntos que valen 1, 2, 4… 2048, de izquierda a derecha. `abandon` es 1 (primer punto) y `actual` es 24 (puntos 8 y 16).

### Claves poscuánticas

- **ML-KEM** (FIPS 203) sustituye al intercambio de claves RSA o ECDH. Encapsular con la clave pública da un secreto de 32 bytes y un texto cifrado; desencapsularlo con la privada devuelve el mismo secreto, que sirve como clave de Cifrar AES-GCM. Si el texto cifrado es de otra clave o está alterado, no hay error: sale un secreto distinto, como indica el estándar.
- **ML-DSA** (FIPS 204) sustituye a las firmas RSA o ECDSA. Admite un contexto opcional de hasta 255 bytes, que debe ser idéntico al verificar.

Las claves salen en PEM PKCS#8 y SubjectPublicKeyInfo, compatibles con OpenSSL 3.5, y la privada se puede cifrar con una frase. Al usar una clave, el algoritmo se deduce de ella. Los valores por defecto son ML-KEM-768 y ML-DSA-65. ML-KEM-512 no está disponible.

## Análisis en un proceso aislado

Las 20 herramientas de Análisis de Archivos, QR Reader, el Analizador de Logs Web y el Probador de Regex leen los datos del usuario en un proceso de un solo uso. Tiene plazo, topes de memoria, CPU y disco, y un entorno sin los secretos de la aplicación.

- **Barreras de Linux:** Landlock solo le deja leer las bibliotecas del sistema y escribir en su directorio temporal; seccomp le quita la red y la creación de procesos. Solo las tres herramientas de metadatos pueden lanzar otro programa, `exiftool`. No hacen falta root ni privilegios extra en el contenedor.
- **Requisitos:** Linux 5.13 o superior con Landlock, en x86-64 o ARM64. Si faltan y `exigirAislamiento` está activo, las herramientas responden 503 y el motivo queda en el log. En Windows no hay equivalente y solo queda el proceso con plazo.
- **Servidor de fork:** precarga las bibliotecas y crea cada proceso con `fork`, en unos 20 ms en lugar de unos 300 ms. Si falla, se usa un proceso nuevo y se reintenta al minuto. Los hijos comparten la disposición de memoria (ASLR) del servidor y mueren con él.
- **Turnos:** hay como mucho `maxSimultaneos` análisis a la vez. Los demás esperan por orden de llegada o reciben un 503.

## Seguridad y accesos

### Contraseña de Ajustes

Ajustes puede cambiar el código que ejecuta el servidor, así que pide contraseña. `docker-up.sh`, `webstools.sh` e `install.sh` generan una si no existe, la guardan en `.env` y la muestran una vez. En una actualización no la muestran: consúltala en `.env`.

La contraseña vigente es la primera que exista en este orden:

1. La elegida en **Ajustes > Seguridad**, guardada como hash en `data/ajustes/password.json`. Borra ese archivo para volver a la siguiente.
2. `AJUSTES_PASSWORD`, en `.env`.
3. `[app] ajustesPassword`, en `config.ini`.

Sin ninguna, Ajustes solo se abre desde el propio servidor. Desde otro equipo hay que crearla con un código de un solo uso que la aplicación escribe en su log. La contraseña tiene entre 8 y 256 caracteres.

El formulario está en `/ajustes/acceso`, con el usuario `root` y 10 intentos por minuto. También valen `admin` y `webstools`, los nombres anteriores. La sesión dura 30 días y se renueva con cada visita, o acaba al cerrar el navegador si se desmarca **Mantener la sesion iniciada**. Cambiar la contraseña cierra las demás sesiones. Los scripts pueden usar HTTP Basic con cualquier usuario.

La consulta de versión (`/api/ajustes/version`) queda abierta a propósito: la usa el aviso de la cabecera.

### Cuentas de usuario

**Ajustes > Cuentas** crea cuentas que solo pueden usar las herramientas. Cada una tiene su límite de subida, que nunca supera el global. Cambiar su contraseña o borrarla cierra sus sesiones al momento.

El interruptor **Exigir inicio de sesion** decide quién usa la web:

- **Apagado** (por defecto): cualquiera usa las herramientas con el límite global.
- **Encendido:** sin sesión solo responden la página de acceso, `/healthz` y la recogida de archivos compartidos por QR. Las páginas redirigen al acceso y las API responden 401. Los enlaces de VLC llevan una firma, así que hay que volver a generar los anteriores.

Borrar `data/cuentas/cuentas.json` elimina todas las cuentas y vuelve a abrir la web.

### Administrador sin cuotas

Con la sesión de `root` iniciada no hay límite de subida, caracteres por campo, megapíxeles ni peticiones a las herramientas, y los análisis no tienen tope de memoria ni plazo, salvo un corte a las 24 horas. Se mantienen el aislamiento, los turnos y los topes propios de cada herramienta. HTTP Basic no quita los límites.

### Límite de peticiones

Solo cuentan las llamadas a las herramientas; navegar no gasta cupo. Al agotarlo, la respuesta es un 429 en JSON con los segundos que faltan, repetidos en `Retry-After`.

| Grupo | Límite por IP y minuto |
| --- | --- |
| General | 20 |
| OSINT | 15 |
| Descargador de vídeo, descargador de páginas web y stream de VLC | 6 |
| Pesadas: Buscar Usuario, Comprobar Email, Escaner de Puertos, Detector de Typosquatting, Traceroute, Barrido de la LAN, Banner de Servicios, Escaner nmap, Descubrir Servicios, Nombres NetBIOS y Analizar Macros | 3 |
| Actualizar la aplicación | 2 |

### Protección frente a otras webs

- Política de seguridad de contenido (CSP), `nosniff` y prohibición de incrustar la aplicación en otra web.
- Rechazo de las peticiones de otras webs que cambian algo (CSRF).
- Rechazo de nombres de host desconocidos (DNS rebinding). Las IP, `localhost` y los nombres del certificado valen siempre; los demás se añaden en `hostsPermitidos`.
- Las herramientas que visitan direcciones rechazan IP privadas, de loopback y de enlace local.

## HTTPS

Solo está disponible en Docker, con el contenedor Caddy que incluye el proyecto. Con `install.sh` hay que poner delante un proxy inverso propio.

| Puerto | Por defecto | Qué sirve |
| --- | --- | --- |
| HTTP | `8580` | La aplicación sin cifrar, también con el HTTPS activo. Es el acceso de rescate |
| HTTPS | `8543` | Nada hasta emitir el certificado, después una página de prueba y, al activarlo, la aplicación |

Se activa en **Ajustes > Conexion**, sin reiniciar:

1. Revisa los **nombres** por los que se entra. Se propone la IP de la LAN; `localhost` y `127.0.0.1` van siempre. Solo valida una IP; para las demás, usa un nombre.
2. Pulsa **Emitir el certificado**. Caddy lo emite con su propia autoridad de certificación (CA).
3. Pulsa **Descargar la CA** e instálala en cada dispositivo. El panel explica cómo en Windows, macOS, iOS, Android y Firefox.
4. Pulsa **Comprobar en este aparato**. **Probar desde el servidor** valida cada nombre y muestra cuándo caduca.
5. Pulsa **Activar HTTPS**. Se rechaza si el certificado no cubre la dirección por la que has entrado.

El estado queda en `data/tls/estado.json` y la CA en el volumen `caddy_data`, así que recrear los contenedores no obliga a reinstalarla. La API de administración de Caddy solo es accesible dentro de la red de Compose. No compartas este Caddy con otros proyectos: WebsTools carga su configuración entera y borraría los demás sitios.

### Certificados de cliente

El puerto HTTPS puede exigir un certificado propio a cada usuario (TLS mutuo):

1. En **Usuarios y certificados de cliente**, escribe un nombre y crea el usuario. Se descarga un `.p12` y su contraseña se muestra una sola vez. El servidor no guarda la clave privada: si se pierde, hay que revocarlo y crear otro.
2. Instala el `.p12` en el dispositivo, además de la CA.
3. Pulsa **Exigir certificado en el HTTPS**. Hace falta al menos un usuario vigente.

Revocar corta el acceso al momento. No se puede revocar al último usuario vigente mientras se exige el certificado. Los certificados valen 365 días y el panel avisa cuando quedan menos de 30. El puerto HTTP no pide certificado.

Desde el servidor:

```bash
docker exec webtools python -m clientes_tls desactivar   # deja de exigirlo
docker exec webtools python -m clientes_tls estado       # usuarios y si se exige
```

### Cambiar los puertos

En **Ajustes > Conexion > HTTPS**. Docker solo publica puertos al crear los contenedores, así que el cambio queda pendiente hasta pulsar **Aplicar ahora**, que necesita el vigilante, o ejecutar el script de arranque en el servidor. Con el HTTPS activo no se puede cambiar su puerto.

Tiene prioridad lo elegido en Ajustes, después `config.ini` y por último `8580` y `8543`. Los puertos van de 1024 a 65535. No definas `PORT` ni `CADDY_HTTPS_PORT` a mano: los calcula `tools/puertos.py`. Con `install.sh`, cambia `[server] port` y vuelve a ejecutarlo.

## Configuración

Los valores por defecto están en `config.ini` y se leen al arrancar. **Ajustes > Limites** cambia los marcados con «Sí» sin reiniciar, los guarda en `data/ajustes/limites.json` y ganan a `config.ini`. Solo se guardan los que difieren; **Restablecer** borra ese archivo.

| Clave | Por defecto | En la web | Qué hace |
| --- | --- | --- | --- |
| `[server] host` | `0.0.0.0` | No | Interfaz en la que escucha |
| `[server] port` | `8580` | Conexion | Puerto HTTP |
| `[server] debug` | `false` | No | Modo de depuración de Flask |
| `[server] hostsPermitidos` | Vacío | No | Nombres de host admitidos, separados por comas |
| `[https] puerto` | `8543` | Conexion | Puerto HTTPS, solo en Docker |
| `[app] secretKey` | De ejemplo | No | Clave que firma las sesiones. Usa `SECRET_KEY` en `.env` |
| `[app] maxUploadMb` | `256` | Sí | Tamaño máximo de subida, hasta 1 TB. Conviene que no pase de la mitad de `memoriaMb` |
| `[app] ajustesPassword` | Vacía | No | Contraseña de Ajustes |
| `[app] ajustesSesionDias` | `30` | No | Duración de la sesión |
| `[app] rateLimitStorageUri` | `memory://` | No | Dónde se cuentan las peticiones. Con varios procesos hace falta Redis |
| `[dev] maxErrores` | `100` | No | Errores distintos del panel Dev |
| `[dev] maxLineasLog` | `2000` | No | Líneas de log del panel Dev |
| `[dev] nivelLogs` | `INFO` | No | Nivel mínimo de esas líneas. La consola sigue en WARNING |
| `[osint] timeoutSegundos` | `5` | Sí | Espera de cada consulta OSINT |
| `[osint] geolocalizacionUrl` | `http://ip-api.com/json/` | No | Servicio de geolocalización |
| `[osint] sherlockSitiosUrl` | Repositorio de Sherlock | No | Lista de sitios de Buscar Usuario, renovada una vez al día. Vacía, usa la copia incluida |
| `[osint] permitirRedesInternas` | `false` | No | Permite que OSINT visite IP internas |
| `[osint] virusTotalClave`, `abuseIpdbClave` | Vacías | No | Claves de Reputación para quien no escriba la suya. Gastan tu cuota; mejor en `.env` |
| `[limites] maxCaracteresCampo` | `1000000` | Sí | Caracteres por campo |
| `[limites] maxPuertos` | `1024` | Sí | Puertos por escaneo. Se aplica al recargar las herramientas |
| `[limites] maxCantidadBip39` | `10` | No | Frases BIP39 por petición |
| `[limites] rateLimitDefecto` | `20 per minute` | Sí | Límite general por IP |
| `[limites] rateLimitOsint` | `15 per minute` | Sí | Límite de OSINT |
| `[limites] rateLimitPesadas` | `3 per minute` | Sí | Límite de las herramientas pesadas |
| `[limites] maxStreamsVlc` | `4` | Sí | Streams de VLC a la vez. Cada uno ocupa un hilo |
| `[compartir] maxTotalMb` | `1024` | No | MB que ocupan todos los archivos compartidos |
| `[compartir] maxActivos` | `50` | No | Archivos compartidos a la vez |
| `[sandbox] plazoSegundos` | `60` | Sí | Plazo de cada análisis. Analizar Macros tiene 30 s |
| `[sandbox] memoriaMb` | `1536` | Sí | Memoria de cada análisis, solo en Linux |
| `[sandbox] maxMegapixeles` | `100` | Sí | Megapíxeles por imagen. Ocultar archivos en imágenes de más de 40 puede necesitar más memoria |
| `[sandbox] exigirAislamiento` | `true` | Sí | Responde 503 si el kernel no puede aislar el análisis. Desactivarlo baja la seguridad |
| `[sandbox] maxSimultaneos` | `3` | Sí | Análisis a la vez. Cada uno puede llegar a `memoriaMb` |
| `[sandbox] esperaSegundos` | `10` | Sí | Espera de turno antes del 503 |
| `[sandbox] maxEnEspera` | `3` | Sí | Peticiones que pueden esperar turno. Cada una ocupa un hilo |
| `[sandbox] servidorFork` | `true` | Sí | Usa el servidor de fork, solo en Linux |
| `[proxy] confiarXForwardedFor` | `false` | No | Lee la IP del cliente de `X-Forwarded-For`. Actívalo solo detrás de un proxy inverso |
| `[actualizaciones] canal` | `release` | No | Avisa de la última release, o de la rama con `rama` |
| `[actualizaciones] repoGithub` | `FranciscoFdez05/WebsTools` | No | Repositorio con el que se compara |
| `[actualizaciones] rama` | `main` | No | Rama que se consulta. Debe ser la que sigue el servidor |
| `[actualizaciones] cacheSegundos` | `3600` | No | Cuánto se recuerda la respuesta de GitHub |
| `[actualizaciones] timeoutSegundos` | `5` | No | Espera de la consulta a GitHub |
| `[actualizaciones] permitirAplicar` | `true` | No | Permite **Traer cambios ahora**. En Docker está siempre desactivado |
| `[estado] timeoutSegundos` | `10` | No | Espera de las peticiones de la cabecera |
| `[estado] ipPublicaUrl` | Cloudflare | No | Servicio que devuelve la IP pública |
| `[estado] ipPublicaCacheSegundos` | `600` | No | Cuánto se recuerda la IP pública |
| `[estado] velocidadUrl` | `https://speed.cloudflare.com` | No | Servicio de la prueba de velocidad |
| `[estado] velocidadMbBajada`, `velocidadMbSubida` | `25`, `10` | No | MB máximos de cada fase |
| `[estado] velocidadSegundosMax` | `10` | No | Duración máxima de cada fase |
| `[estado] velocidadEsperaSegundos` | `60` | No | Espera entre dos pruebas |

### Variables de entorno

Tienen prioridad sobre `config.ini`. En Docker, las cuatro primeras y la memoria se definen en `.env`; las demás las fijan los scripts y Compose.

| Variable | Qué hace |
| --- | --- |
| `SECRET_KEY` | Clave que firma las sesiones. La generan los scripts |
| `AJUSTES_PASSWORD` | Contraseña de Ajustes |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Claves de Reputación |
| `FLASK_DEBUG` | Modo de depuración |
| `WEBTOOLS_MEM_LIMIT` | Memoria del contenedor, `2g` por defecto |
| `WEBTOOLS_THREADS` | Hilos de gunicorn en la imagen, 8 por defecto |
| `WEBTOOLS_HOST`, `WEBTOOLS_PORT` | Interfaz y puerto de la aplicación |
| `WEBTOOLS_CONFIAR_X_FORWARDED_FOR` | Equivale a `confiarXForwardedFor`. Compose la activa porque siempre está Caddy delante |
| `WEBTOOLS_PERMITIR_APLICAR` | Equivale a `permitirAplicar`. Compose la desactiva |
| `WEBTOOLS_LAN_IP` | IP del servidor que se propone para el certificado |
| `CADDY_ADMIN_URL`, `CADDY_HTTPS_PORT` | Conexión con Caddy y puerto HTTPS publicado |

### Archivos de varios GB

Un análisis ocupa varias veces el tamaño del archivo. En Docker, sube `WEBTOOLS_MEM_LIMIT` en `.env` (por ejemplo, `WEBTOOLS_MEM_LIMIT=16g`), sin pasar de la RAM libre, y vuelve a ejecutar el script de arranque. Para las cuentas, sube también **Memoria (MB)** en Ajustes > Limites. Si la memoria se agota, el kernel corta el análisis y puede reiniciar la web.

## Instalación en detalle

### Paquetes nativos

La imagen Docker los incluye e `install.sh` los instala con `apt`.

| Paquete | Lo usan |
| --- | --- |
| `libmagic1` | Detectar Tipo Real |
| `libzbar0` | QR Reader |
| `libimage-exiftool-perl` | Ver, editar y eliminar metadatos |
| `ffmpeg` | Descargador de vídeo y streams de VLC |
| `wget` | Descargador de Paginas Web |
| `iputils-ping` | Ping y Barrido de la LAN |
| `traceroute` | Traceroute |
| `nmap` | Escaner nmap |

### Imagen publicada

`webstools.sh` crea el `.env` con una `SECRET_KEY`, genera la contraseña de Ajustes, calcula los puertos y arranca los contenedores. Espera hasta 180 segundos a que respondan. La configuración queda en `config.ini` y los datos en `data/`; ninguna actualización los toca.

### `docker-up.sh`

1. Crea el `.env` con una `SECRET_KEY` aleatoria, o la cambia si sigue la de ejemplo.
2. Genera la contraseña de Ajustes si falta.
3. Calcula los puertos y la IP de la LAN.
4. Construye la imagen, la etiqueta con la versión y arranca los contenedores.

### `install.sh`

1. Instala los paquetes nativos, `git`, `python3-venv` y `python3-pip`.
2. Busca Python 3.11 o superior y crea `.venv`. En Ubuntu 22.04, que trae 3.10, se detiene y explica cómo instalar uno más nuevo desde el PPA deadsnakes.
3. Genera el `.env`, legible solo por tu usuario.
4. Registra el servicio `webstools` con tu usuario y lo arranca.
5. Abre el puerto si `ufw` está activo.
6. Espera hasta 60 segundos a que responda `/healthz` y, si no lo hace, muestra el log.
7. Instala el vigilante de actualizaciones.

Se puede repetir las veces que haga falta. Hay que hacerlo tras cambiar el puerto.

### Contenedor sin privilegios

`docker-entrypoint.sh` arranca como root solo para dejar `data/` a nombre del dueño del proyecto y después lanza la aplicación con ese usuario. El código se monta en solo lectura y solo `data/` es escribible. El contenedor usa `no-new-privileges`, 2 GB de memoria y 512 procesos como máximo, y se reinicia solo si se cae.

## Actualizaciones

| Instalación | Comando | Espera |
| --- | --- | --- |
| Imagen publicada | `./webstools.sh --actualizar` | 180 s |
| Docker desde el repositorio | `./docker-update.sh` | 90 s |
| Sin Docker | `./install.sh --actualizar` | 60 s |

Los tres comprueban `/healthz` y vuelven a la versión anterior si la nueva no responde en ese plazo.

- `webstools.sh --actualizar 2.6.0` instala una versión concreta, también anterior.
- `docker-update.sh --sin-pull` reconstruye y comprueba sin descargar nada. Cada versión queda como `webstools:<versión>`, así que volver atrás es inmediato.
- `docker-update.sh` e `install.sh` apartan los cambios de `config.ini` y los reponen después. Si hay otros archivos modificados o la rama ha divergido, se detienen sin tocar nada.

### Desde la web

El número de versión de la cabecera abre un menú con la versión instalada y la publicada. La ventana de actualización muestra las novedades del CHANGELOG y el progreso por pasos; se puede cerrar y retomar con **Ver como va**. En Ajustes hay dos opciones:

- **Actualizacion completa:** hace lo mismo que el comando de tu instalación. La aplicación no puede reiniciarse a sí misma, así que deja una señal en `data/tmp/` que el vigilante recoge cada 30 segundos.
- **Traer cambios ahora:** hace un `git pull` rápido, sin instalar dependencias ni reiniciar. Solo funciona sin Docker, desde un clon de git con el remoto `origin` y sin cambios locales.

Las dos exigen la sesión de Ajustes. Para que nadie pueda actualizar desde la web, pon `permitirAplicar = false` y no instales el vigilante.

### El vigilante

`install.sh` lo instala solo. Con Docker se instala una vez:

```bash
sudo ./tools/actualizador/instalar-vigilante.sh
```

- Si lleva más de 5 minutos sin dar señales, el panel lo avisa. Mira `sudo journalctl -u webstools-actualizador -n 20`. Lo habitual es que `data/tmp` sea de root: se arregla con `sudo chown -R "$USER": data/tmp` o repitiendo la instalación.
- Con `install.sh`, si tu usuario necesita contraseña para `sudo`, el vigilante solo actualiza el código y las dependencias de Python. Si hay que cambiar paquetes del sistema o el servicio, lo dice y hay que ejecutar `./install.sh --actualizar` por SSH.

## Administración

### Contenedores

```bash
docker compose logs -f webtools    # logs de la aplicación
docker compose logs -f caddy       # logs del proxy
docker compose restart webtools    # reiniciar
docker compose ps                  # estado y salud
docker compose down                # parar y eliminar los contenedores
```

### Servicio de systemd

```bash
sudo systemctl status webstools    # estado
sudo journalctl -u webstools -f    # logs
sudo systemctl restart webstools   # reiniciar
sudo systemctl stop webstools      # parar hasta el próximo arranque del servidor
```

### Recargar las herramientas

**Actualizar herramientas**, en Ajustes > Sistema, vuelve a leer el catálogo sin reiniciar y muestra las añadidas o eliminadas. Sirve tras editar nombres, descripciones o campos. Una herramienta con una ruta nueva necesita reiniciar la aplicación.

### Modo mantenimiento

En **Ajustes > Sistema** se cierra la web a todos menos al administrador. Los demás ven el aviso que elijas y las API responden 503 con `Retry-After`. Siguen abiertos Ajustes, el panel Dev, la página de acceso, `/healthz` y los archivos estáticos. Se conserva tras un reinicio.

### Panel Dev

El botón **Dev** de la cabecera solo aparece con acceso a Ajustes. Todo vive en memoria y se pierde al reiniciar.

| Pestaña | Qué muestra |
| --- | --- |
| Errores | Fallos de arranque, catálogo, recarga, ejecución y navegador, con su traza y las veces que se repiten |
| Logs | Últimas líneas del log, con filtros, pausa y seguimiento. Pueden incluir IP de clientes |
| Procesos | Programas en marcha y streams de VLC. Permite cortar los streams, los `git` y los análisis creados por el servidor de fork |
| Sandbox | Análisis en curso y en espera, aislamiento y estado del servidor de fork |
| Entorno | Si `.venv` funciona y con qué Python. Permite rehacerlo, salvo en Docker |

Si la aplicación no arranca porque `.venv` está roto, rehazlo desde la terminal con `python3 tools/recrear_venv.py` (`py -3.13 tools/recrear_venv.py` en Windows). Si algo falla, se queda el anterior.

Los errores de JavaScript solo se recogen en el navegador del administrador, hasta 20 distintos por página.

## API

Cada herramienta se ejecuta con `POST /<categoria>/api/<herramienta>`. El cuerpo es un objeto JSON, o un formulario `multipart/form-data` si lleva un archivo. Los nombres de los campos son los que declara `TOOLS` en el `routes.py` de su categoría.

```bash
curl -X POST http://localhost:8580/redes/api/cidr \
  -H "Content-Type: application/json" \
  -d '{"cidr": "192.168.1.0/24"}'
```

Los errores tienen siempre la forma `{"error": "mensaje", "codigo": 400}`.

| Código | Motivo |
| --- | --- |
| 400 | Datos no válidos o nombre de host no permitido |
| 401 | Falta iniciar sesión |
| 403 | Petición de otra web, o IP interna sin sesión de Ajustes |
| 413 | Archivo demasiado grande |
| 429 | Límite de peticiones alcanzado |
| 500 | Error interno de la herramienta |
| 503 | Servidor ocupado, sin aislamiento o en mantenimiento |

`GET /healthz` devuelve el estado, la versión y el número de herramientas. Responde 200 con `"estado": "ok"`, y 503 con `"degradado"` si alguna categoría no cargó (en `categoriasNoCargadas`) o con `"error"` si no hay herramientas.

### Rutas de administración

Piden acceso a Ajustes, salvo las de estado y la consulta de versión.

| Ruta | Función |
| --- | --- |
| `GET /api/estado/sistema` | Métricas de la cabecera |
| `GET`, `POST /api/estado/velocidad` | Última prueba de velocidad o una nueva |
| `GET /api/ajustes/version` | Versión instalada y publicada. `?forzar=1` ignora la caché |
| `POST /api/ajustes/password` | Cambiar la contraseña |
| `POST /api/ajustes/limites`, `/limites/restablecer` | Guardar o restablecer los límites |
| `POST /api/ajustes/modos` | Modo mantenimiento: `{"mantenimiento": {"activo": true, "mensaje": "..."}}` |
| `POST /api/ajustes/actualizar-herramientas` | Recargar el catálogo |
| `POST /api/ajustes/actualizar-app` | Traer cambios con `git pull` |
| `POST /api/ajustes/actualizar-app-completa` | Pedir la actualización completa |
| `GET /api/ajustes/actualizacion-estado` | Progreso de la actualización |
| `GET`, `POST /api/ajustes/cuentas` | Listar o crear cuentas |
| `POST /api/ajustes/cuentas/exigir` | Exigir inicio de sesión |
| `POST /api/ajustes/cuentas/<nombre>/limite`, `/password`, `/borrar` | Cambiar o borrar una cuenta |
| `/api/tls`, `/api/tls/*` | HTTPS, puertos, CA y certificados de cliente |
| `GET /api/dev/errores`, `POST /api/dev/errores/limpiar` | Errores del panel Dev |
| `POST /api/dev/errores/navegador` | Errores de JavaScript, hasta 30 por minuto |
| `GET /api/dev/logs?desde=&nivel=&texto=`, `POST /api/dev/logs/limpiar` | Logs |
| `GET /api/dev/procesos`, `POST /api/dev/procesos/<id>/matar` | Procesos |
| `POST /api/dev/streams/<id>/finalizar` | Cortar un stream de VLC |
| `GET /api/dev/sandbox` | Estado del proceso aislado |
| `GET /api/dev/entorno`, `/api/dev/entorno/progreso` | Estado de `.venv` y de su reconstrucción |
| `POST /api/dev/entorno/recrear` | Rehacer `.venv`: `{"version": "3.13.9"}` |

## Datos guardados

Todo está en `data/`, que no se versiona. En Docker es la única carpeta escribible.

| Ruta | Contenido |
| --- | --- |
| `data/ajustes/password.json` | Hash de la contraseña de Ajustes |
| `data/ajustes/limites.json` | Límites cambiados desde la web |
| `data/ajustes/modos.json` | Modo mantenimiento |
| `data/cuentas/cuentas.json` | Cuentas, con la contraseña como hash |
| `data/tls/estado.json` | Puertos, nombres y estado del HTTPS |
| `data/tls/clientes/` | CA y certificados de cliente |
| `data/compartidos/` | Archivos compartidos por QR: `<id>.bin` cifrado y `<id>.json` con sus metadatos |
| `data/estado/velocidad.json` | Última prueba de velocidad |
| `data/tmp/` | Señales del vigilante y caché de la versión publicada |

Los archivos de Compartir por QR contienen 12 bytes de IV y, cifrados con AES-256-GCM, la longitud de la cabecera (entero de 32 bits, big endian), la cabecera JSON y el archivo.

## Desarrollo

La instalación manual está en el [README](README.md#desde-el-código-para-desarrollo). En Windows la aplicación arranca con un aviso: fallan las herramientas que usan los paquetes nativos y no hay aislamiento del kernel.

### Pruebas

```bash
pytest
```

En Windows se saltan las pruebas que dependen de Linux, `libmagic` o `exiftool`. La CI ejecuta la suite completa en Linux y comprueba:

- Python 3.11, 3.12 y 3.13 en x86-64, y Python 3.11 en ARM64.
- La construcción de la imagen en las dos arquitecturas, su arranque y la instalación desde el paquete de la release.
- `install.sh` en un Ubuntu limpio, el servicio, el vigilante y una segunda ejecución.

### Añadir una herramienta

1. Escribe la lógica en `logic.py`, o en otro módulo de la categoría.
2. Añade la entrada a `TOOLS` en `routes.py` y crea su ruta `POST /api/<herramienta>`. Cada campo lleva `nombre`, `tipo` y `etiqueta`, y admite estas claves:

   | Clave | Qué hace |
   | --- | --- |
   | `placeholder` | Ejemplo dentro del campo. Si falta, se saca de una etiqueta acabada en `(ej. ...)` |
   | `ayuda` | Aclaración bajo el campo. Si falta, se saca de otro paréntesis final, como `(4-128)` |
   | `requerido` | Campo obligatorio. Lo son por defecto los archivos y el campo único |
   | `defecto` | Valor inicial |
   | `sensible` | Evita que el navegador recuerde el valor |

3. Dibuja el `icono` como trazo SVG en una rejilla de 24x24 y genera los archivos. Solo usa la biblioteca estándar:

   ```bash
   python tools/generar_iconos_herramientas.py
   ```

4. Documenta la herramienta en `docs/DOCUMENTACION.md`, en la misma posición que en `TOOLS`, con el ancla `<categoria>-<herramienta>` y la captura en `static/img/documentacion/<categoria>/<herramienta>.webp`. La captura no debe mostrar tu IP pública ni datos de tu red.
5. Añade pruebas en `tests/`. `test_iconos_herramientas.py` y `test_documentacion.py` fallan si falta el icono o la documentación.

La base de fabricantes por MAC se renueva con `python tools/generar_oui.py`.

## Publicación

La versión está solo en `version.py` y sigue el [versionado semántico](https://semver.org/lang/es/): parche para correcciones, menor para funciones compatibles y mayor para cambios que rompen una instalación.

1. Cambia `VERSION` en `version.py`.
2. Actualiza el número en `README.md` y `README.en.md`: la insignia y la descarga. La CI comprueba la insignia.
3. Añade la sección `## [X.Y.Z] - fecha` a `CHANGELOG.md`. Será el texto de la release y las novedades de la ventana de actualización.
4. Sube los cambios a `main` y espera a que pase la CI.
5. Sube la etiqueta:

   ```bash
   git tag -a vX.Y.Z -m "WebsTools X.Y.Z"
   git push origin vX.Y.Z
   ```

6. Cuando termine el flujo, revisa el borrador en **Releases** y publícalo, o usa `gh release edit vX.Y.Z --draft=false --latest`.

`release.yml` repite la CI, comprueba que coinciden la etiqueta, `version.py` y el README, y genera:

| Resultado | Contenido |
| --- | --- |
| `ghcr.io/franciscofdez05/webstools:X.Y.Z` | Imagen para amd64 y arm64 |
| `webstools-docker-X.Y.Z.tar.gz` | Paquete para instalar sin clonar |
| `SHA256SUMS` | Hash de los paquetes |

Publica además el paquete y la imagen con una «v» delante (`webstools-docker-vX.Y.Z.tar.gz` y `:vX.Y.Z`): son los nombres que busca el actualizador de la 2.5.0. Al publicar el borrador, `latest.yml` mueve `:latest` a la versión nueva.

Una versión publicada no se sustituye: se corrige con otra nueva. Los servidores avisan cuando la release deja de ser un borrador, como mucho tras `cacheSegundos`. Las instalaciones clonadas se actualizan con lo que haya en `main`, así que no subas ahí trabajo a medias. Si el proyecto se publica desde otra cuenta, GitHub crea la imagen como privada: hay que hacerla pública una vez en los ajustes del paquete.
