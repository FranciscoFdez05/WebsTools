# WebsTools

---

[![CI](https://github.com/FranciscoFdez05/WebsTools/actions/workflows/ci.yml/badge.svg)](https://github.com/FranciscoFdez05/WebsTools/actions/workflows/ci.yml)
[![versión](https://img.shields.io/badge/versi%C3%B3n-v2.5.0-blue)](https://github.com/FranciscoFdez05/WebsTools/releases)
[![python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)](https://www.python.org/)
[![licencia](https://img.shields.io/badge/licencia-MIT-green)](LICENSE)

Navaja suiza web para ciberseguridad y administracion de sistemas: **130 herramientas** de
analisis de archivos, criptografia, OSINT, redes, texto, utilidades y descargas, reunidas en una sola
interfaz. Se despliega con un unico comando en un servidor de la red local —con Docker o como
servicio de systemd en Ubuntu Server— y queda accesible desde el navegador de cualquier
dispositivo de la LAN, sin instalar nada en los clientes.

[Novedades de cada version →](CHANGELOG.md) · [Documentacion de las herramientas →](docs/DOCUMENTACION.md)

![Menu principal de WebsTools](img/mainMenu.png)

## ✨ Características ✨

---

### 📁 Analisis de Archivos (20)

| Herramienta | Descripcion |
| --- | --- |
| Generar Hashes | Calcula MD5, SHA1, SHA256 y SHA512 de un archivo |
| Verificar Hash | Comprueba si el hash de un archivo coincide con el esperado |
| Detectar Tipo Real | Detecta el tipo real de un archivo por su contenido, no por la extension |
| Calcular Entropia | Entropia de Shannon, para detectar cifrado o empaquetado |
| Ver Metadatos | Muestra los metadatos EXIF de una imagen o de un PDF |
| Eliminar Metadatos | Limpia los metadatos y descarga el archivo saneado |
| Editar Metadatos | Edita etiquetas EXIF de una imagen y descarga el resultado |
| Extraer Strings | Extrae cadenas imprimibles de un binario (equivalente a `strings`) |
| Visor de Base de Datos | Explora una SQLite: tablas, vistas, esquema y filas |
| Analizar Firma Digital | Comprueba la firma Authenticode de un ejecutable PE de Windows |
| Ocultar Archivo en Imagen | Esteganografia LSB: esconde una imagen o cualquier archivo dentro de otra imagen, con contrasena opcional |
| Extraer Archivo de Imagen | Recupera el archivo oculto con su nombre original |
| Cifrar / Descifrar Archivo | Protege cualquier archivo con contrasena (AES-256-GCM y scrypt) y lo recupera con su nombre original |
| Inspeccionar ZIP / TAR | Lista el contenido sin extraerlo y avisa de Zip Slip, enlaces, bombas de descompresion, cifrado, ejecutables y setuid |
| Analizar PDF Sospechoso | Cuenta JavaScript, OpenAction, Launch, archivos incrustados (tambien ofuscados con `#xx`) y extrae URLs, sin abrir el PDF |
| Visor Hexadecimal | Volcado al estilo `hexdump -C` desde cualquier desplazamiento, por paginas |
| Analizar Ejecutable (PE / ELF) | Secciones con entropia, imports, APIs sospechosas, empaquetadores, imphash y protecciones (ASLR, DEP/NX, CFG, PIE, RELRO) |
| Analizar Macros de Office | Extrae con olevba las macros VBA y XLM y senala autoejecucion, shell, descargas, ofuscacion e IoCs (en un proceso aparte con plazo) |
| Analizar Captura de Red (PCAP) | Conversaciones, consultas DNS, servidores TLS (SNI), peticiones HTTP y credenciales en claro de un pcap o pcapng, con aviso de barridos de puertos y suplantacion ARP |
| Escaner YARA | Busca patrones de malware y claves expuestas con las reglas incluidas o con las tuyas, pegadas o en un `.yar` |

### 🔐 Criptografia (18)

| Herramienta | Descripcion |
| --- | --- |
| Generar Claves RSA | Par de claves RSA privada y publica en formato PEM |
| Generar Clave AES | Clave AES aleatoria en Base64 y Hex |
| Cifrar AES-GCM | Cifra un texto con AES en modo GCM usando una clave Base64 |
| Descifrar AES-GCM | Descifra un texto cifrado con AES-GCM |
| Cifrar RSA | Cifra un texto con una clave publica RSA (OAEP-SHA256) |
| Descifrar RSA | Descifra un texto con una clave privada RSA (OAEP-SHA256) |
| Generar HMAC | Calcula el HMAC de un texto con una clave secreta |
| JWT Inspector | Decodifica un JWT y valida su firma si se aporta la clave o secreto |
| Generador de Frases BIP39 | De 1 a 10 frases de 12 a 24 palabras en ingles o espanol, con entropia adicional, puntos, semilla, contrasena y clave |
| Lector de Puntos BIP39 | Rellena los puntos de cada palabra y obtiene la frase y su validez; incluye el diccionario con sus puntos |
| Generar Certificado Autofirmado | Certificado X.509 autofirmado junto a su clave privada |
| Decodificar Certificado / CSR | Campos, caducidad, nombres alternativos, clave y huellas de uno o varios PEM (tambien cadenas completas y CSR) |
| TOTP (2FA) | Genera secretos con su URI `otpauth://` y QR, calcula el codigo actual y verifica codigos (RFC 6238) |
| Identificar Tipo de Hash | Mas de 30 formatos con su modo de hashcat y formato de John the Ripper; admite lineas `usuario:hash` |
| Hash de Contrasena (Argon2 / bcrypt) | Genera hashes Argon2id o bcrypt y verifica contrasenas contra un hash, con topes de coste |
| Claves SSH | Pares Ed25519 o RSA 4096 en formato OpenSSH, con frase opcional, y huella de una clave publica |
| Claves Poscuanticas (ML-KEM / ML-DSA) | Pares ML-KEM-768/1024 y ML-DSA-44/65/87 en PEM compatible con OpenSSL 3.5; encapsula y desencapsula secretos, firma y verifica |
| Cifrados Clasicos (CTF) | Cesar, ROT13, ROT47, Atbash, Vigenere y XOR, con fuerza bruta para Cesar y XOR de un byte |

### 🔎 OSINT (27)

| Herramienta | Descripcion |
| --- | --- |
| WHOIS | Datos de registro publico de un dominio |
| DNS Lookup | Consulta los registros DNS de un dominio |
| Reverse DNS | Nombre de host asociado a una IP |
| DNS Propagation | Consulta un registro contra varios resolvers publicos |
| Geolocalizacion IP | Ubicacion aproximada de una direccion IP |
| ASN Lookup | Sistema autonomo (ASN) al que pertenece una IP |
| Comprobar SPF | Comprueba si un dominio tiene un registro SPF publicado |
| Comprobar DKIM | Comprueba el registro DKIM de un dominio para un selector |
| Comprobar DMARC | Comprueba si un dominio tiene un registro DMARC publicado |
| Comprobar IP Cloudflare | Verifica si una IP esta en los rangos publicados por Cloudflare |
| Buscar Subdominios | Subdominios via Certificate Transparency (crt.sh) |
| Buscar Usuario (Sherlock) | Busca un nombre de usuario en mas de 400 redes y sitios, con las reglas del proyecto Sherlock |
| Comprobar Email (Holehe) | En que servicios esta registrado un email, con los modulos de holehe y sin avisar al dueno |
| Analizar Cabeceras HTTP | Cabeceras, redirecciones, cookies, tecnologias detectadas y cabeceras de seguridad que faltan |
| Escaner de Puertos | Puertos TCP abiertos de un host: los habituales o los que indiques (hasta 1024) |
| Transferencia de Zona DNS (AXFR) | Pide la zona completa a cada servidor de nombres y muestra los registros si alguno la entrega |
| Wayback Machine | Primera captura, ultimas capturas y enlaces al historico de una URL en archive.org |
| Extraer Datos de una Pagina | Emails, telefonos, perfiles en redes sociales, dominios enlazados, scripts externos y comentarios HTML |
| robots.txt y Sitemap | Rutas que el sitio pide no indexar y URLs que publica en su sitemap |
| Analizar Cabeceras de Correo | Camino de servidores, IP de origen, SPF/DKIM/DMARC y avisos de suplantacion de un `.eml` o de las cabeceras pegadas |
| Certificado TLS de un Host | Validez para un navegador, caducidad, nombres, huellas y versiones de TLS aceptadas (avisa de 1.0 y 1.1) |
| Contrasena Filtrada (Pwned Passwords) | Cuantas veces aparece en filtraciones, por k-anonimato: solo sale el prefijo del SHA-1 |
| Listas Negras (DNSBL) | Una IPv4 o un dominio (y sus IPs) en Spamhaus, SpamCop, Barracuda, SURBL y otras, con el motivo |
| Detector de Typosquatting | Variantes de un dominio (omisiones, teclas vecinas, homoglifos, otras extensiones) que estan registradas y si tienen MX |
| Politicas de Seguridad del Dominio | CAA, DNSSEC, MTA-STS, TLS-RPT, BIMI y `security.txt`, con puntuacion |
| Buscador de CVE | Ficha de la NVD con CVSS, versiones afectadas, probabilidad de explotacion (EPSS) y si ya se explota (KEV de la CISA); tambien busca por producto |
| Reputacion de Hash, IP o Dominio | VirusTotal y AbuseIPDB con tu clave de API o la del servidor; solo sale el dato consultado, nunca un archivo |

### 🌐 Redes (20)

| Herramienta | Descripcion |
| --- | --- |
| Conversor CIDR | Direccion de red, mascara y broadcast a partir de un CIDR |
| Calculadora de Subredes | Rango de hosts utilizables de una subred |
| Calculadora Wildcard | Mascara wildcard inversa de un CIDR |
| Validar IPv4/IPv6 | Comprueba validez y version de una IP |
| Conversor IP ↔ Decimal | IPv4 a su representacion decimal y viceversa |
| Conversor IPv4 ↔ IPv6 | IPv4 a IPv6 mapeada (`::ffff:a.b.c.d`) y viceversa |
| Generador de MAC Aleatorias | Direccion MAC unicast administrada localmente |
| Wake-on-LAN | Enciende un equipo de la LAN con el paquete magico (solo con `install.sh`; en Docker el broadcast no sale del contenedor) |
| Fabricante por MAC | Fabricante de una o varias MAC con la base OUI del IEEE embebida, sin conexion |
| Calculadora VLSM | Reparte una red IPv4 en subredes de tamano variable segun los hosts de cada una |
| Agregar CIDRs | Une IPs, CIDRs y rangos `inicio-fin` en el menor numero de bloques (IPv4 e IPv6) |
| IP en Lista de Rangos | En que rangos de una lista esta cada IP |
| Ping | Si un host responde desde el servidor, perdida y latencias. IPs internas: con sesion de Ajustes |
| Traceroute | Saltos desde el servidor hasta un destino con su latencia. IPs internas: con sesion de Ajustes |
| Barrido de la LAN | Equipos activos de una red privada (hasta una /24) con nombre, puertos y, con `install.sh`, MAC y fabricante. Solo con sesion de Ajustes |
| Banner de Servicios | Saludo de hasta 20 puertos TCP (con sonda HTTP si el servicio calla) y el software y version que anuncia: SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL, Redis, VNC. IPs internas: con sesion de Ajustes |
| Huella de SO por TTL | Familia de sistema probable (Linux/macOS, Windows, equipo de red) y saltos a partir del TTL del ping. Orientativo. IPs internas: con sesion de Ajustes |
| Escaner nmap | nmap con perfiles fijos de escaneo TCP connect: 100 o 1000 puertos habituales, con o sin deteccion de version, o los puertos indicados. IPs internas: con sesion de Ajustes |
| Descubrir Servicios de la LAN | Dispositivos que se anuncian por SSDP (UPnP) y mDNS: routers, impresoras, Chromecast, NAS. Solo con sesion de Ajustes y con `install.sh` |
| Nombres NetBIOS | Nombre de equipo, grupo de trabajo, usuario y MAC de equipos Windows/Samba de una IP o una /24 privada. Solo con sesion de Ajustes |

### 📝 Texto (11)

| Herramienta | Descripcion |
| --- | --- |
| Codificar Texto | Codifica a Base64, URL Encode, HTML Encode, Hex, Binario o ASCII |
| Decodificar Texto | Decodifica desde Base64, URL Encode, HTML Encode, Hex, Binario o ASCII |
| JWT Decoder | Cabecera y cuerpo de un JWT sin verificar la firma |
| Generador de UUID | UUID version 1 o version 4 |
| Generador de Contrasenas | Longitud y conjuntos de caracteres configurables |
| Generador de Passphrase | Estilo diceware, a partir de una wordlist embebida |
| Comprobar Fortaleza de Contrasena | Analisis con la libreria zxcvbn |
| Comparador de Textos (Diff) | Compara dos textos y muestra las diferencias linea a linea |
| Extractor de IoCs | IPs, dominios, URLs, emails, hashes y CVEs de un texto, y conversion defang/refang (`hxxp`, `[.]`) |
| Probador de Regex | Coincidencias, grupos, reemplazo y division, en un proceso aparte que corta las expresiones con retroceso catastrofico |
| Texto a ASCII Art | Dibuja un texto con letras grandes en mas de 500 fuentes FIGlet (ANSI Shadow, Doom, Slant...), con ancho y alineacion |

### 🛠️ Utilidades (17)

| Herramienta | Descripcion |
| --- | --- |
| Probador de API | Comprueba si una clave API es valida contra un endpoint, con envio en lote y motivo del rechazo |
| QR Generator | Genera un codigo QR desde un texto o URL y lo descarga como PNG |
| QR Reader | Lee el contenido de uno o varios codigos QR en una imagen |
| Conversor Timestamp ↔ Fecha | Timestamp Unix a ISO 8601 y viceversa |
| Conversor Unix Time | Entre segundos y milisegundos Unix |
| Conversor de Unidades | Longitud, peso, datos y temperatura |
| Generador de Claves API | Clave aleatoria criptograficamente segura |
| Generador de Lorem Ipsum | Parrafos de texto de relleno |
| Generador de Nombres Aleatorios | Nombres y apellidos aleatorios |
| Generador de User-Agent | User-Agent real de una lista curada por navegador |
| Explicador de Cron | Explica una linea de cron (o `@daily`...) y calcula sus proximas ejecuciones |
| Calculadora chmod | Permisos entre octal y simbolico, con setuid, setgid y sticky y el comando `chmod` |
| docker run a Compose | Convierte un `docker run` en un servicio de `docker-compose.yml` y lista lo que no se pudo traducir |
| Generador de .htpasswd | Linea `usuario:hash` bcrypt con ejemplos para Apache, nginx y Caddy |
| Analizador de auth.log | Fallos de SSH por IP y usuario, accesos, sudo e IPs que fallaron y luego entraron |
| Analizador de Logs Web | Trafico, ataques (SQLi, XSS, Log4Shell, rutas sensibles), escaneres y fuerza bruta en un log de nginx, Apache o Caddy, y que ataques recibieron un 200 |
| Auditor de Configuraciones | Fallos de seguridad por gravedad en `sshd_config`, Dockerfile, docker-compose y nginx, con la linea y como arreglarlos |

### Descargas (5)

| Herramienta | Descripcion |
| --- | --- |
| Descargador de Video/Audio | MP4 o MP3 desde YouTube, Twitter/X, TikTok y otras webs |
| URL Directa de Video (VLC) | Una URL de WebsTools que emite el video con audio para pegarla en VLC (*Medio > Abrir ubicacion de red*), con panel de streams activos para finalizarlos |
| Internet Downloader | Descarga desde una URL publica (solo http/https, IPs privadas bloqueadas) |
| Descargador de Paginas Web | Baja una pagina (con sus recursos) o un sitio limitado en profundidad con `wget` y lo entrega en un ZIP |
| Compartir por QR | Pasa un archivo a otro aparato con un QR que lleva la clave: se cifra en el navegador (AES-256-GCM) y el servidor solo guarda el cifrado hasta que caduca o se agotan sus descargas |

Las URLs antiguas bajo `/utilidades/` de estas cuatro herramientas y `/utilidades/vlc`
redirigen a `/descargas/`.

### 💻 JSON y Programacion (12)

| Herramienta | Descripcion |
| --- | --- |
| Formatear JSON | Indenta y da formato legible a un JSON |
| Validar JSON | Comprueba si un texto es JSON valido |
| Minificar JSON | Elimina espacios y saltos de linea innecesarios de un JSON |
| Beautify XML | Indenta y da formato legible a un XML |
| Beautify HTML | Indenta y da formato legible a un HTML |
| Beautify CSS | Indenta y da formato legible a un CSS |
| Beautify JavaScript | Indenta y da formato legible a un JavaScript |
| Ofuscar JavaScript | Ofusca codigo JavaScript para dificultar su lectura manteniendolo ejecutable |
| Conversor JSON / YAML / TOML / CSV | Convierte datos entre los cuatro formatos (YAML en modo seguro y con tope de alias) |
| Consulta JSONPath | Valores y rutas de un JSON con claves, indices, comodines, `..`, rangos y filtros `[?(@.campo op valor)]` |
| Diff de JSON | Claves anadidas, eliminadas y valores cambiados entre dos JSON, con su ruta |
| Formatear SQL | Indenta una consulta con palabras clave en mayusculas, o la minifica |

### Ademas

- 🔎 **Buscador global** — desde la pantalla principal se filtran todas las herramientas por
  nombre, descripcion o categoria: pulsa `/` para escribir, `Enter` para abrir la primera
  coincidencia y `Esc` para limpiar. Cada categoria tiene ademas su propio filtro.
- 📊 **Resultados legibles** — cada respuesta se presenta como fichas de campo, tablas e
  insignias en lugar de un volcado de JSON, con el estado y el tiempo de la peticion, copia de
  un valor con un clic y botones para copiar o guardar el resultado entero. El JSON crudo sigue
  a un clic con **Ver JSON**.
- ⚠️ **Errores explicados** — un fallo de la herramienta, el limite de peticiones o un archivo
  demasiado grande se explican en el panel en vez de aparecer como un JSON de error o una
  pagina HTML del servidor.
- ⌨️ **Formularios con ayudas** — ejemplos dentro del campo, campos obligatorios marcados y
  validados antes de enviar, `Ctrl + Enter` para ejecutar y `Limpiar` para empezar de cero.
- 🔒 **Rate limiting por IP** — 20 ejecuciones/minuto de forma global, 15 en OSINT, 6 en el
  descargador de video, 3 en Buscar Usuario, Comprobar Email, el Escaner de Puertos, el
  Detector de Typosquatting, el Barrido de la LAN, Banner de Servicios, Descubrir Servicios de la LAN, Nombres NetBIOS (cada ejecucion abre cientos de conexiones o escucha la red durante segundos)
  y el Escaner nmap,
  y en Traceroute y Analizar Macros (lanzan un proceso de hasta un minuto), y 2 al actualizar la aplicacion, para evitar abusos desde la red. Solo cuentan las llamadas a las
  herramientas: navegar por el catalogo no gasta cupo. Al alcanzarlo, la respuesta dice en JSON
  cuantos segundos faltan y lo repite en la cabecera `Retry-After`.
- 📦 **Archivos en un proceso aislado** — las 20 herramientas de Analisis de Archivos leen lo que
  subes en un proceso de un solo uso, con plazo, topes de memoria, CPU y disco, y un entorno sin
  los secretos de la app. En Linux el kernel le impide ademas usar la red, leer el `.env` o
  `data/` y escribir fuera de su directorio temporal (Landlock y seccomp), sin root ni
  privilegios extra para el contenedor. Solo las tres herramientas de metadatos pueden lanzar
  otro programa (exiftool). Leer QR y el Analizador de Logs Web (Utilidades) y el Probador de regex (Texto) usan el mismo
  proceso aislado. En Linux un proceso auxiliar con las bibliotecas ya cargadas crea cada analisis
  con `fork` en vez de arrancar Python (de ~300 ms a pocos ms por peticion), y como mucho
  `[sandbox] maxSimultaneos` corren a la vez: el resto espera su turno por orden de llegada o recibe un 503.
- 🐳 **Despliegue en un comando** — `./docker-up.sh` genera el `.env`, crea la `SECRET_KEY` y
  levanta el contenedor con todas las dependencias nativas ya incluidas.
- 🐧 **Instalacion nativa en Ubuntu Server** — `./install.sh` instala los paquetes del sistema
  de los que dependen las herramientas, crea el entorno virtual y deja la app como servicio de
  systemd que arranca con el servidor, sin Docker por medio.
- ⚙️ **Configuracion centralizada** — puerto, limites de subida y timeouts en un unico `config.ini`.
- 🔄 **Ajustes con recarga de herramientas** — desde `/ajustes` (icono ⚙️ de la cabecera) se
  relee el catalogo de herramientas desde disco sin reiniciar el servidor.
- ⬆️ **Actualizacion desde la propia web** — la version de la cabecera abre un menu que compara
  la instalada con la publicada en la rama de GitHub; "Comprobar versiones" abre una ventana con
  lo que trae la version nueva (sacado del CHANGELOG) y el boton de actualizar, que ensena el
  progreso paso a paso, con porcentaje y tiempos, sin entrar por SSH al servidor. Se puede cerrar
  o recargar la pagina a mitad: "Ver como va" la retoma. Si falla, muestra la salida del script
  y deja reintentar. `/ajustes` permite lo mismo y guarda la salida.
- 🕘 **Herramientas recientes** — la pantalla principal recuerda las ultimas seis que has
  abierto y las deja a un clic. Se guardan en tu navegador, no en el servidor, asi que cada
  dispositivo tiene las suyas.
- 📈 **Estado del servidor en la cabecera** — uso de CPU, RAM y disco del servidor (en
  amarillo o rojo si alguno va justo), tiempo encendido, la IP publica con la que el servidor
  sale a Internet y la latencia de tu navegador hasta WebTools; el punto de la IP se pone rojo
  si la app deja de responder. Un clic en la IP la emborrona, otro la oculta y otro la vuelve a
  mostrar (para capturas o compartir pantalla); se recuerda en tu navegador. El boton de velocidad mide la bajada, la subida y el ping de la
  conexion **del servidor** contra `speed.cloudflare.com` (unos 35 MB por prueba, una a la vez
  y como mucho una por minuto) y recuerda el ultimo resultado. CPU, RAM y tiempo encendido del
  host se leen de `/proc`, asi que solo aparecen en Linux (Docker o `install.sh`).
- 🔔 **Aviso de version nueva** — si hay una version publicada mas reciente aparece un
  indicador en la cabecera de cualquier pagina, sin tener que entrar a mirar en ajustes.
- 🔑 **Ajustes con contrasena** — `AJUSTES_PASSWORD` (o `ajustesPassword`) protege la pantalla
  de ajustes y sus acciones, que son las que pueden cambiar el codigo que ejecuta el servidor.
  Sin contrasena, Ajustes solo se abre desde el propio servidor; `docker-up.sh` e `install.sh`
  generan una si falta.
- 🛡️ **Endurecida frente a ataques desde el navegador** — cabeceras de seguridad (CSP,
  `nosniff`, sin incrustar en otras webs), rechazo de peticiones de otras webs a las
  herramientas (CSRF) y de nombres de host desconocidos (DNS rebinding).
- 🔁 **Reinicio automatico y healthcheck** — el contenedor usa `restart: unless-stopped` y
  publica `/healthz`, asi que sobrevive a reinicios del servidor y deja ver si esta sano.

## 🖥️ Requisitos

---

Un servidor Linux en la LAN, con los puertos elegidos (por defecto `8580` para HTTP y `8543` para HTTPS)
libres y abiertos en el firewall, y una de estas dos cosas:

- **Con Docker:** Docker y el plugin Docker Compose v2, mas **Python 3** en el host, unicamente
  para que `docker-up.sh` lea `config.ini` y genere la clave.
- **Sin Docker:** Ubuntu Server 24.04 (o 22.04, o Debian 12) con `sudo`; `install.sh` instala
  lo demas.

Varias herramientas dependen de ocho paquetes nativos, que la imagen Docker ya incluye y que
`install.sh` instala con `apt`:

| Paquete | Herramientas que lo necesitan |
| --- | --- |
| `libmagic1` | Deteccion de tipo real de archivo |
| `libzbar0` | Lectura de codigos QR |
| `libimage-exiftool-perl` | Ver, editar y eliminar metadatos de imagenes |
| `ffmpeg` | Conversion de video/audio del descargador multimedia y streams para VLC |
| `wget` | Descargador de Paginas Web |
| `iputils-ping` | Ping y Barrido de la LAN |
| `traceroute` | Traceroute |
| `nmap` | Escaner nmap |

Para una instalacion a mano (desarrollo) hacen falta Python 3.11+ y esos ocho paquetes:

```bash
sudo apt-get install libmagic1 libzbar0 libimage-exiftool-perl ffmpeg wget iputils-ping traceroute nmap
```

> ⚠️ En **Windows** la app arranca pero muestra un aviso: esas dependencias no vienen de
> serie y las herramientas que las usan fallaran. Para funcionalidad completa, usa Linux o Docker.

## 📦 Guía de instalación ⚙️

---

### Opcion A — Docker (recomendada)

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./docker-up.sh
```

`docker-up.sh` es el **unico punto de entrada**. En cada arranque:

1. Crea el `.env` a partir de `.env.example` con una `SECRET_KEY` aleatoria de 32 bytes (y la
   regenera si detecta que aun tiene el valor de ejemplo).
2. Lee el puerto de `config.ini` y lo exporta para que `docker-compose.yml` publique el mismo
   valor dentro y fuera del contenedor.
3. Construye la imagen y levanta el servicio en segundo plano.
4. Imprime la URL con la IP LAN del servidor.

> ❌ No ejecutes `docker compose up` directamente: sin las variables que exporta el script el
> arranque falla a proposito, para no levantar el servicio con una clave insegura o un puerto
> descoordinado.

#### Con la imagen ya construida, sin clonar el repositorio

Cada [release](https://github.com/FranciscoFdez05/WebsTools/releases) publica la imagen con todo
el codigo y sus dependencias dentro. Funciona en servidores x86-64 (amd64) y ARM de
64 bits (arm64, como una Raspberry Pi con sistema de 64 bits) con Docker Compose 2.24.4 o superior:

```bash
curl -fsSLO https://github.com/FranciscoFdez05/WebsTools/releases/download/v2.5.0/webstools-docker-v2.5.0.tar.gz
tar -xzf webstools-docker-v2.5.0.tar.gz
cd webstools
./webstools.sh
```

El primer arranque crea el `.env` con su `SECRET_KEY`, genera la contrasena de Ajustes y la
muestra. La configuracion queda en `config.ini` y los datos en `data/`; tras editar `config.ini`
o `.env`, vuelve a ejecutar `./webstools.sh`.

```bash
./webstools.sh --actualizar          # pasa a la ultima release
./webstools.sh --actualizar v2.5.0   # pasa a una version concreta
```

Al actualizar no se tocan `config.ini`, `.env` ni `data/`, y si la version nueva no responde se
vuelve sola a la anterior.

> ⚠️ Los paquetes 2.3.0 y 2.4.0 no encuentran las versiones nuevas con `--actualizar`, porque desde
> la v2.5.0 los nombres llevan una `v`. Hay que pasar a mano una sola vez, desde la carpeta que
> contiene `webstools/`. Conserva la configuracion y los datos:
>
> ```bash
> curl -fsSLO https://github.com/FranciscoFdez05/WebsTools/releases/download/v2.5.0/webstools-docker-v2.5.0.tar.gz
> tar -xzf webstools-docker-v2.5.0.tar.gz --exclude=webstools/config.ini
> cd webstools && ./webstools.sh
> ```

Para actualizar tambien desde la web, instala el vigilante una vez:
`sudo ./tools/actualizador/instalar-vigilante.sh`.

### Opcion B — Ubuntu Server sin Docker (servicio de systemd)

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./install.sh
```

Se ejecuta como tu usuario normal (pide `sudo` cuando lo necesita) y deja **todas** las
herramientas funcionando, no solo las que no dependen de nada:

1. Instala con `apt` los ocho paquetes nativos de la tabla de requisitos, mas `git`,
   `python3-venv` y `python3-pip`.
2. Crea el entorno virtual `.venv` con Python 3.11+ e instala `requirements.txt`. En Ubuntu
   22.04, que trae 3.10, se para y explica como traer un Python mas nuevo del PPA deadsnakes.
3. Genera el `.env` con una `SECRET_KEY` aleatoria, igual que `docker-up.sh`, y lo deja
   legible solo por tu usuario.
4. Registra el servicio `webstools` en systemd —con los mismos parametros de gunicorn que la
   imagen Docker, el puerto de `config.ini` y arranque automatico con el servidor— y lo
   levanta. Corre con tu usuario, que es el dueno del clon, asi que el boton de actualizar de
   la web puede seguir haciendo su `git pull`.
5. Si `ufw` esta activo, abre el puerto.
6. Espera a que `/healthz` responda de verdad y, si no lo hace en 60 segundos, imprime el log
   del servicio.

Se puede relanzar las veces que haga falta: reinstala lo que falte, vuelve a generar el
servicio y reinicia la app. Es lo que hay que hacer tras cambiar el puerto en `config.ini`.

### Opcion C — A mano, para desarrollo

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

## 📋 Guía de uso 🕹️

---

### Acceder desde otro dispositivo de la LAN

Abre en el navegador de cualquier movil, portatil o tablet de la misma red:

```
http://<ip-del-servidor>:<puerto>
```

Por ejemplo `http://192.168.1.50:8580`. La IP exacta te la imprime `docker-up.sh` al terminar.
No hay que instalar nada en el dispositivo cliente.

Si desde el servidor funciona pero desde otro equipo no, casi siempre es el firewall:

```bash
sudo ufw allow 8580/tcp
sudo ufw allow 8543/tcp    # HTTPS, si lo vas a activar
```

### La pantalla de una herramienta

A la izquierda queda el formulario y a la derecha el panel de resultados. Los campos
obligatorios llevan un asterisco y se validan antes de enviar nada, los campos vacios no se
envian (asi la herramienta aplica su valor por defecto) y `Ctrl + Enter` ejecuta sin soltar el
teclado.

Cada herramienta recuerda lo que ejecutaste: **Autocompletar** vuelve a poner los valores de la
ultima ejecucion y los campos de una linea sugieren al escribir los ultimos valores usados en
ellos. Bajo los botones, **Datos guardados** permite guardar los valores actuales con un nombre
(por ejemplo, la red de casa o un dominio que revisas a menudo), cargarlos desde la lista y
borrarlos. Todo se guarda en el navegador (`localStorage`), por dispositivo: el servidor no
almacena nada. Las contrasenas, claves privadas, secretos, tokens y frases BIP39 nunca se
guardan; una herramienta puede marcar otro campo como secreto con `"sensible": True` en su
definicion.

En el panel, la cabecera indica si la ejecucion fue bien y cuanto tardo. Un clic sobre
cualquier valor lo copia al portapapeles -util para hashes, claves y tokens-, **Copiar** y
**Guardar .json** se llevan el resultado completo y **Ver JSON** alterna entre la vista legible
y la respuesta cruda de la API. Las herramientas que generan un archivo lo descargan solas y
dejan en el panel su nombre, tamano, una previsualizacion si es una imagen y un enlace para
volver a descargarlo.

### Ver un video en VLC sin descargarlo

1. En **Descargas > URL Directa de Video (VLC)** pega la URL del video, elige la calidad y
   pulsa Ejecutar.
2. Pulsa **Copiar URL para VLC**.
3. En VLC, *Medio > Abrir ubicacion de red*, pega la URL y pulsa Reproducir.

YouTube sirve el video y el audio por separado y VLC no sabe juntarlos, asi que la URL apunta
a WebsTools: al abrirla, el servidor lanza un `ffmpeg` que une las dos pistas sin recodificar
y las emite como Matroska. El video pasa por el servidor y no se puede avanzar ni retroceder.

El panel **Streams activos**, debajo, lista lo que se esta emitiendo (titulo, calidad, IP del
reproductor y MB enviados) y tiene **Finalizar** para cortar uno. Al cerrar VLC el stream se
libera solo. Caben `[limites] maxStreamsVlc` a la vez (4 por defecto); el siguiente recibe un
error 503 hasta que se libere uno.

### Pasar un archivo al movil con un QR cifrado

1. En **Descargas > Compartir por QR** elige el archivo, la caducidad (10 minutos, 1 hora o
   24 horas) y las descargas permitidas (1, 5 o ilimitadas mientras no caduque), y pulsa
   Ejecutar.
2. Escanea el QR con la camara del movil y pulsa **Descargar y descifrar** en la pagina que se
   abre.

El navegador cifra el archivo y su nombre con AES-256-GCM antes de subirlo. La clave va en la
URL del QR detras de `#k=`, y esa parte de la URL nunca sale del navegador: el servidor solo
guarda bytes cifrados en `data/compartidos/` y no puede leerlos. El movil descarga el cifrado y
lo descifra el mismo; GCM detecta cualquier cambio en el cifrado o una clave equivocada.

- **Hace falta HTTPS.** Los navegadores solo cifran (WebCrypto) en paginas seguras: activa
  [HTTPS](#https-solo-docker) e instala su CA en el movil. Con el HTTPS activo, el QR apunta al
  puerto HTTPS aunque compartas desde el HTTP. En el propio servidor, `http://localhost` tambien
  vale para cifrar, pero el movil necesitara igualmente el HTTPS.
- Abrir la pagina del QR no gasta descargas (asi una vista previa de una app de mensajeria no
  se lo lleva); las gasta **Descargar y descifrar**. Con la ultima, el cifrado se borra.
- **Dejar de compartir**, en el resultado, lo retira antes de tiempo.
- Quien tenga el QR o el enlace completo puede descargar el archivo: tratalo como el archivo
  mismo.
- Cada archivo esta limitado por `[app] maxUploadMb`, y el conjunto por `[compartir]
  maxTotalMb` y `maxActivos`. El archivo se cifra y descifra en memoria del navegador: en
  moviles, mejor no pasar de unos cientos de MB.

### Sondear la red local: ping, traceroute, barrido y reconocimiento

Ping, Traceroute y Barrido de la LAN ejecutan `ping` y `traceroute` en el servidor, siempre
con una lista fija de argumentos (sin shell) y pasandoles la IP ya resuelta y validada:

- Las **IPs publicas** se pueden sondear sin mas, como con el Escaner de Puertos.
- Las **IPs internas** (privadas, loopback, enlace local) y el **barrido** de una red solo
  funcionan con la **sesion de Ajustes iniciada** (o con la contrasena por HTTP Basic). Sin
  ella responden `403`. Si Ajustes aun no tiene contrasena, hay que crearla primero. Asi,
  cualquiera que llegue a la web no puede usar el servidor para explorar la red interna.
- El barrido abarca como mucho una `/24` (254 equipos) de una red privada. En modo `icmp+tcp`
  tambien prueba los puertos 22, 80, 443, 445, 3389 y 8080, para encontrar equipos que no
  contestan al ping.
- La MAC y el fabricante de cada equipo solo aparecen con la instalacion de `install.sh` en la
  propia LAN: en Docker el servidor ve la red del contenedor, no la tabla ARP de la LAN.

Las herramientas de reconocimiento siguen las mismas reglas:

- **Banner de Servicios**, **Huella de SO por TTL** y **Escaner nmap** sondean IPs publicas
  libremente y las internas solo con sesion de Ajustes. nmap se ejecuta con perfiles fijos
  (`-sT -Pn -n -T4`, sin root): no hay escaneo SYN ni deteccion de sistema operativo (`-O`),
  que necesitan privilegios; las pistas de sistema salen de la deteccion de version (`-sV`).
  El usuario solo elige el perfil y, en `puertos-indicados`, la lista de puertos (hasta 1024).
- **Descubrir Servicios de la LAN** y **Nombres NetBIOS** solo funcionan con sesion de Ajustes,
  porque no tienen sentido fuera de la red local. NetBIOS acepta una IP o una red privada de
  como mucho una `/24`. El descubrimiento SSDP/mDNS envia el multicast por la interfaz de la
  ruta por defecto y en Docker no recibe respuestas: el multicast no sale de la red del
  contenedor.

Por lo mismo, **Wake-on-LAN** solo funciona con `install.sh`: en Docker el broadcast se queda
en la red del contenedor (la herramienta lo avisa en su respuesta).

### Frases BIP39

**No uses estas herramientas para carteras con fondos reales**: la frase pasa por el servidor y,
sin HTTPS, viaja sin cifrar por la red. Para una cartera, genera la semilla en un dispositivo
dedicado y sin conexion.

**Generador de Frases BIP39** (Criptografia) crea de 1 a 10 frases de 12, 15, 18, 21 o 24
palabras, en ingles (por defecto) o espanol. Siempre usa `os.urandom` del servidor, y se le puede
sumar entropia con el campo de texto (tiradas de dados, monedas o texto libre) y con la zona de
captura (movimiento del raton e instante de las pulsaciones, nunca la tecla). Todo se mezcla con
SHA-256, de modo que un aporte malo no debilita el resultado. El resultado dice que fuentes se han
usado, pero no estima sus bits, porque no se pueden medir de forma fiable.

Cada frase incluye sus puntos, la entropia, la semilla BIP39 y, derivadas de la semilla con HKDF,
una contrasena de 24 caracteres y una clave de 256 bits en Hex y Base64 (valida para Cifrar
AES-GCM). La contrasena y la clave **no son estandar BIP39**: se regeneran con esta herramienta,
la misma frase y la misma passphrase, pero una cartera no las reproduce. La passphrase cambia la
semilla y todo lo derivado de ella.

**Lector de Puntos BIP39** hace el camino inverso: al marcar los puntos se ve cada palabra al
momento y, al ejecutar, la frase y si su checksum es valido. Tambien admite escribir los numeros a
mano e incluye el diccionario completo con sus puntos y un filtro por palabra o numero.

Cada palabra se codifica con su numero en el diccionario (de 1 a 2048) sobre 12 puntos que valen
1, 2, 4, 8... 2048 de izquierda a derecha: `abandon` es 1 (primer punto) y `actual` es 24
(puntos 8 y 16).

### Claves poscuanticas

**Claves Poscuanticas** (Criptografia) usa los dos estandares del NIST de 2024 que resisten a un
ordenador cuantico, implementados en `cryptography` (OpenSSL 3.5 incluido en sus ruedas):

- **ML-KEM** (FIPS 203, antes Kyber) sustituye al intercambio de claves RSA o ECDH. *Encapsular*
  con la clave publica del destinatario da un secreto de 32 bytes y un texto cifrado;
  *desencapsular* ese texto con la clave privada devuelve el mismo secreto. El secreto sirve
  directamente como clave de Cifrar AES-GCM. ML-KEM no avisa si el texto cifrado es de otra
  clave o esta alterado: devuelve un secreto distinto (rechazo implicito del estandar).
- **ML-DSA** (FIPS 204, antes Dilithium) sustituye a las firmas RSA o ECDSA. Admite la cadena
  de contexto opcional del estandar (hasta 255 bytes), que debe ser identica al verificar.

Las claves salen en PEM PKCS#8 / SubjectPublicKeyInfo con los OID del NIST, las mismas que genera
`openssl genpkey -algorithm ML-KEM-768`, y la privada se puede cifrar con frase de paso. Al usar
una clave no hace falta elegir el algoritmo: se deduce de ella. Por defecto se ofrece el nivel 3
del NIST (ML-KEM-768, ML-DSA-65). ML-KEM-512 no esta disponible en `cryptography`.

### Actualizar WebsTools a una version nueva

En el servidor, un solo comando:

```bash
./docker-update.sh            # instalacion con Docker
./install.sh --actualizar     # instalacion con install.sh (systemd)
```

`install.sh --actualizar` hace el `git pull` apartando los cambios de `config.ini`, reinstala
las dependencias que hayan cambiado, vuelve a generar el servicio, lo reinicia y espera a que
`/healthz` responda. Si no responde, imprime el log del servicio y el comando para volver a la
version anterior (`git checkout v<anterior> && ./install.sh`). El resto de esta seccion describe
`docker-update.sh`:

Trae la version nueva, reconstruye la imagen, levanta el contenedor y **espera a comprobar que
la aplicacion responde de verdad** antes de dar la actualizacion por buena. Si no responde en
90 segundos, imprime el log y **vuelve solo a la version anterior**, que sigue en el disco
etiquetada con su numero.

Por el camino resuelve lo que hacia incomoda la actualizacion a mano:

| | |
| --- | --- |
| `config.ini` editado | Es donde el README manda cambiar el puerto, asi que casi toda instalacion lo tiene tocado y el `git pull` chocaba. El script aparta el cambio, hace el pull y lo vuelve a aplicar. Si hay mas ficheros modificados, se planta y te dice cuales |
| Arranques rotos | `restart: unless-stopped` dejaba el contenedor reiniciandose en bucle y te enterabas al abrir la web. Ahora se comprueba `/healthz`, que ademas de responder cuenta las herramientas del catalogo: distingue "el contenedor esta arriba" de "la aplicacion sirve" |
| Vuelta atras lenta | Cada version queda etiquetada como `webstools:<version>`, asi que volver es inmediato en vez de reconstruir desde el codigo anterior |
| El propio script | El `git pull` reemplaza el fichero que `sh` esta leyendo a mitad de ejecucion. Se reejecuta desde una copia en `/tmp` para que eso no lo parta |

Con `--sin-pull` reconstruye y comprueba sin descargar nada, util para aplicar un cambio local.

**Desde la web** hay ademas dos atajos en `/ajustes` (icono ⚙️), que compara la version
instalada con la ultima release de GitHub y, si hay una nueva, muestra:

- **Traer cambios ahora**: hace el `git pull` sin entrar por SSH. Rapido, pero solo trae
  codigo — no reconstruye la imagen ni reinicia nada, asi que si la version nueva trae una
  dependencia distinta o una ruta API nueva hay que reiniciar (o pasar por
  `./docker-update.sh` / `./install.sh --actualizar`) a mano despues.
- **Actualizacion completa**: pide la actualizacion de verdad — build, `/healthz` y vuelta
  atras si algo falla —, la misma que hacen `docker-update.sh` e `install.sh --actualizar`.
  La propia app no puede reconstruirse ni reiniciarse a si misma sin matarse a mitad de la
  operacion, asi que este boton no hace nada por su cuenta: solo deja una senial en
  `data/tmp/` (no versionado) que recoge el **vigilante** —un temporizador de systemd en el
  host, fuera del contenedor, que comprueba esa senial cada 30 segundos— y es quien ejecuta
  el script que corresponda. Mientras tanto el panel hace polling del estado y muestra "en
  marcha", y al terminar el resultado con las ultimas lineas de la salida.

  `install.sh` instala el vigilante solo, al final de la instalacion. Con Docker,
  `docker-up.sh` no lo instala a proposito (no pide sudo ni toca systemd): para que el boton
  de "Actualizacion completa" funcione hace falta un paso mas, una sola vez:

  ```bash
  sudo ./tools/actualizador/instalar-vigilante.sh
  ```

  Si el vigilante no esta instalado (o lleva mas de 5 minutos sin dar senales), el panel lo
  avisa en vez de dejar el boton esperando para siempre.

  Si el timer esta activo y aun asi el panel dice que no da senales de vida, mira el journal
  (`sudo journalctl -u webstools-actualizador -n 20`). Lo habitual es que `data/tmp` sea de
  root porque la creo el contenedor; se arregla con `sudo chown -R "$USER": data/tmp` o
  volviendo a ejecutar `instalar-vigilante.sh`, que ya la deja a nombre del usuario.

  Con `install.sh`, si tu usuario necesita contrasena para `sudo`, el vigilante actualiza solo el
  codigo y las dependencias de Python, sin root. Si faltan paquetes del sistema o hay que cambiar
  el servicio (por ejemplo, otro puerto), no actualiza, lo dice y hay que lanzar
  `./install.sh --actualizar` por SSH. Si la version nueva no arranca, vuelve sola a la anterior.

Para que cualquiera de los dos botones funcione, el despliegue tiene que cumplir tres cosas,
que la propia pantalla comprueba y explica si fallan:

- El codigo se ejecuta desde un **clon de git** con el remoto `origin` configurado (es lo que
  deja `git clone` de la guia de instalacion).
- **git** esta instalado donde corre la app. La imagen Docker ya lo trae, y
  `docker-compose.yml` monta el clon del host en `/app` para que el pull actualice los dos a la
  vez, no solo el contenedor. `install.sh` lo instala y ejecuta el servicio desde el propio clon.
- **No hay cambios locales sin confirmar**: un `pull` sobre un arbol sucio se quedaria a medias
  en un conflicto, asi que se rechaza antes de empezar.

Tambien se niega a fusionar: si la rama local ha divergido del remoto, el pull se aborta y lo
dice, en vez de dejar conflictos en un servidor donde nadie los va a resolver.

> 🔒 Cualquiera que llegue a la web puede pulsar estos botones, y lo que traen es codigo que el
> servidor ejecutara (la actualizacion completa, ademas, con lo que `docker-update.sh` o
> `install.sh --actualizar` puedan hacer en el host). En una red en la que no confies del
> todo, pon `permitirAplicar = false` en `config.ini` para quitar "Traer cambios ahora" (el
> `git pull` dentro del proceso). La actualizacion completa no depende de esa opcion: la piden
> Ajustes y la ventana "Actualizar WebsTools" de la cabecera, y solo con sesion en Ajustes; si no
> quieres que se pueda pedir desde la web, no instales el vigilante. Y pon una
> `ajustesPassword`: sin ella, `/ajustes` y estos botones quedan abiertos a quien llegue a la web.

### Proteger los ajustes con contrasena

La pantalla de ajustes es la unica que puede cambiar lo que el servidor ejecuta, asi que pide
una contrasena. Sin ninguna configurada, Ajustes solo se abre sin mas desde el propio servidor
(`127.0.0.1`); desde otro equipo lleva a un formulario para crearla, que pide un codigo de un
solo uso que la app escribe en su log al arrancar (en Docker, `docker logs webtools`): asi no
se la puede quedar el primero de la red que llegue. `./docker-up.sh` e `install.sh` generan una al
instalar si no existe, la guardan en `.env` (`AJUSTES_PASSWORD`) y la muestran una vez; en una
actualizacion tambien la generan, pero no la imprimen (esa salida se ve en Ajustes): consultala
en el `.env` del servidor. Para elegirla tu:

```ini
[app]
ajustesPassword = la-que-quieras
```

En Docker se puede pasar tambien por entorno, que tiene prioridad: `AJUSTES_PASSWORD` en el
`.env`. Tambien se puede crear o cambiar desde Ajustes > Contrasena (pide la actual): se guarda
como hash en `data/ajustes/password.json` y gana a la de `.env` y `config.ini`. Para volver a
la del `.env`, borra ese archivo.

Se pide en un formulario (`/ajustes/acceso`, usuario `root`, 10 intentos por minuto) y cubre `/ajustes`,
recargar herramientas, actualizar la aplicacion y el HTTPS. Al entrar, el navegador recibe una
cookie de sesion que dura `[app] ajustesSesionDias` dias (30 por defecto, renovados con cada
visita), o hasta cerrar el navegador si se desmarca "Mantener la sesion iniciada"; el boton de
cerrar sesion de la cabecera la quita, y cambiar la contrasena saca a todos los demas
navegadores. Los scripts pueden seguir mandandola por HTTP Basic (el usuario da igual).

Queda fuera a proposito la consulta de version (`/api/ajustes/version`): solo devuelve un
numero y la usa el aviso de la cabecera en todas las paginas.

### Recargar el catalogo de herramientas

La segunda seccion de `/ajustes` tiene el boton **Actualizar herramientas**, que vuelve a leer
desde disco el catalogo de cada categoria y muestra las herramientas anadidas o eliminadas sin
reiniciar el contenedor: util despues de editar nombres, descripciones o campos de una
herramienta, y lo que la app hace sola tras traer una actualizacion.

Una herramienta **nueva con su propia ruta API** si necesita reiniciar la aplicacion, porque
Flask no admite registrar rutas nuevas con el servidor ya arrancado:

```bash
docker compose restart webtools     # Docker
sudo systemctl restart webstools    # install.sh
```

### Errores de la aplicacion: el panel Dev

Una categoria que no se puede importar (error de sintaxis, dependencia que falta...) ya no
impide arrancar: la app sirve el resto de categorias y la rota desaparece de la portada. Lo
mismo con un modulo que falla al pulsar **Actualizar herramientas** y con una herramienta que
lanza una excepcion, que responde con un 500 generico en JSON.

Todos esos errores quedan en el boton **Dev** de la cabecera, con un contador en rojo. Al
pulsarlo se abre la lista, del mas reciente al mas antiguo, con el origen (arranque, catalogo,
recarga, ejecucion o navegador), donde ocurrio, cuantas veces se ha repetido y la traza completa.
**Limpiar** vacia la lista. Las categorias que no cargaron al arrancar se avisan aparte, porque
necesitan corregir el error y reiniciar.

Los errores de **JavaScript** tambien entran, con origen *Navegador*: excepciones no capturadas
y promesas rechazadas sin `catch`, con la pagina, el archivo, la linea y la pila. Solo se recogen
en el navegador del administrador (el script solo se incluye con el panel Dev), no en el de los
demas visitantes. Cada error distinto se envia una vez por pagina, hasta 20, y el contador de la
cabecera se actualiza sin recargar. Los recibe `POST /api/dev/errores/navegador`, protegida como
el resto del panel y limitada a 30 por minuto.

- Solo lo ve quien entraria en Ajustes (sesion de administrador, o la propia maquina si Ajustes
  aun no tiene contrasena): las trazas ensenan rutas y codigo del servidor. Su API es
  `GET /api/dev/errores` y `POST /api/dev/errores/limpiar`, con la misma proteccion.
- La lista vive en la memoria del proceso y se pierde al reiniciar. Guarda hasta
  `[dev] maxErrores` errores distintos (100); el mismo error repetido suma una vez en vez de
  duplicarse.
- Con una categoria sin cargar, `/healthz` responde **503** con `"estado": "degradado"` y la lista
  en `categoriasNoCargadas`. Asi una actualizacion que rompe una categoria vuelve a la version
  anterior en vez de darse por buena.

El panel tiene ademas tres pestanas mas, con la misma proteccion de administrador:

- **Logs**: las ultimas `[dev] maxLineasLog` lineas del log de la aplicacion (2000), desde el
  nivel `[dev] nivelLogs` (INFO). Se refresca cada 2 s pidiendo solo las lineas nuevas, con
  filtro por nivel y por texto u origen, pausa, seguimiento automatico y **Limpiar**. Viven en
  memoria. La consola (`docker compose logs`) sigue mostrando solo WARNING o mas. Pueden llevar
  IPs de clientes y el codigo de un solo uso de Ajustes, por eso son solo del administrador.
- **Procesos**: lo que la app tiene lanzado ahora mismo, con herramienta, PID, IP del cliente,
  hora de inicio y tiempo que lleva, y los streams de VLC en curso. Se puede **matar** un
  analisis del sandbox cuando lo crea el servidor de fork (lo normal en Linux) y un `git` del
  actualizador, y **cortar** un stream de VLC. Ping, traceroute, wget y los analisis del sandbox
  en proceso nuevo (Windows, o si el servidor de fork falla) se ven pero no se pueden matar desde
  aqui; los corta su propio plazo.
- **Sandbox**: procesos de analisis en uso y en espera, ajustes vigentes, si se exige el
  aislamiento y el estado del servidor de fork (PID, herramientas precargadas, memoria base).
  Los ajustes se cambian en **Ajustes > Limites**.

API (todas protegidas): `GET /api/dev/logs?desde=&nivel=&texto=`, `POST /api/dev/logs/limpiar`,
`GET /api/dev/procesos`, `POST /api/dev/procesos/<id>/matar`,
`POST /api/dev/streams/<id>/finalizar` y `GET /api/dev/sandbox`.

### Modo mantenimiento

**Ajustes > Sistema > Modo mantenimiento** cierra la web a todos menos al administrador: los
demas ven una pagina con el aviso que elijas (las APIs responden 503 en JSON con
`Retry-After`). Ajustes, el panel Dev, la pagina de acceso, `/healthz` y los estaticos siguen
abiertos, y el administrador usa la web con normalidad, con una pastilla **Mantenimiento** en la
cabecera como recordatorio. Se guarda en `data/ajustes/modos.json` y sobrevive a un reinicio
hasta que se desactiva. API: `POST /api/ajustes/modos` con
`{"mantenimiento": {"activo": true, "mensaje": "..."}}`.

### HTTPS (solo Docker)

El stack de Docker trae un contenedor **Caddy** (`webtools-caddy`) delante de la aplicacion. Es
quien publica los puertos y quien termina el TLS con su propia autoridad de certificacion (CA):

| Puerto | Por defecto | Que sirve |
| --- | --- | --- |
| HTTP | `8580` | La aplicacion en claro. Sigue asi tambien con el HTTPS activo: es el acceso de rescate si el certificado deja de valer |
| HTTPS | `8543` | Nada hasta emitir el certificado; despues, una pagina de prueba; y al activarlo, la aplicacion |

Se gestiona entero desde **Ajustes > HTTPS**, sin reiniciar nada, en este orden:

1. **Nombres**: las direcciones por las que se entra (la IP de la LAN viene propuesta).
   `localhost` y `127.0.0.1` van siempre. Al entrar por IP solo valida una (la de la LAN):
   para las demas usa un nombre.
2. **Emitir el certificado**: Caddy lo emite y crea la CA. El puerto HTTP no cambia.
3. **Descargar la CA** e instalarla en cada aparato (el panel explica como en Windows, macOS,
   iOS, Android y Firefox).
4. **Comprobar en este aparato**: abre la pagina de prueba del puerto HTTPS y dice si el
   navegador se fia del certificado. **Probar desde el servidor** valida cada nombre contra la
   CA y muestra cuando caduca.
5. **Activar HTTPS**: el puerto HTTPS pasa a servir la aplicacion en
   `https://<ip-del-servidor>:8543`. Se rechaza si el certificado no cubre la direccion por la
   que estas entrando.

El estado se guarda en `data/tls/estado.json` (no versionado) y la CA en el volumen
`caddy_data`: recrear los contenedores no obliga a reinstalarla. La API de admin de Caddy
(`:2019`) solo es accesible dentro de la red de Compose. Todas las rutas `/api/tls/*` y la
descarga de la CA quedan detras de la contrasena de Ajustes si la has puesto.

El Caddy es propio de WebsTools y no se comparte con otros stacks: la app carga la
configuracion entera con `POST /load`, y en un Caddy compartido borraria los sitios de los
demas. Por eso cada stack tiene su propia CA que instalar en los aparatos.

Con `install.sh` (sin Docker) no hay Caddy: el panel solo lo indica, y si quieres HTTPS tienes
que poner delante tu propio proxy inverso.

#### Usuarios con certificado de cliente

En **Ajustes > HTTPS > Usuarios y certificados de cliente** se puede hacer que el puerto HTTPS
solo deje entrar a quien presente un certificado propio (TLS mutuo):

1. **Crear usuario**: escribe un nombre (el de la persona o el aparato). Se descarga un `.p12`
   con su certificado y se muestra una contrasena **una sola vez**. El servidor no guarda la
   clave privada del usuario: si se pierde el `.p12`, se revoca y se crea otro.
2. **Instalar el `.p12`** en ese aparato (el panel explica como en Windows, macOS, iOS, Android
   y Firefox), ademas de la CA del HTTPS.
3. **Exigir certificado en el HTTPS**: Caddy pasa a pedirlo con el HTTPS activo. No se puede
   exigir sin al menos un usuario vigente.
4. **Revocar** corta el acceso de ese usuario al momento: Caddy no consulta CRL ni OCSP, asi que
   la app le carga una lista blanca con los certificados vigentes y la recarga en cada cambio.
   No se puede revocar al ultimo usuario vigente mientras se exige el certificado.

El puerto HTTP **no** pide certificado (en claro no hay forma de presentarlo) y sigue siendo el
acceso de rescate. Desde el servidor tambien se puede dejar de exigir:

```bash
docker exec webtools python -m clientes_tls desactivar   # deja de exigir y recarga Caddy
docker exec webtools python -m clientes_tls estado       # usuarios y si se exige
```

La CA de usuarios (distinta de la de Caddy, cuya API no emite certificados de cliente), su clave
y la lista de usuarios viven en `data/tls/clientes/`, que no esta versionado. Los certificados
de usuario valen 365 dias; el panel avisa cuando quedan menos de 30.

### Cambiar los puertos

Desde **Ajustes > HTTPS > Puertos**. Lo elegido se guarda en `data/tls/estado.json` y gana a
`config.ini`, pero Docker solo publica puertos al crear los contenedores, asi que queda
*pendiente* hasta que se recrean: con **Aplicar ahora** (lanza la actualizacion completa, que
necesita el vigilante instalado) o ejecutando `./docker-up.sh` o `./docker-update.sh` en el
servidor. Con el HTTPS activo, su puerto no se puede cambiar (los aparatos ya apuntan a el);
el HTTP si.

Los valores por defecto estan en `config.ini`:

```ini
[server]
port = 8580

[https]
puerto = 8543
```

La regla de prioridad (Ajustes > `config.ini` > 8580/8543) vive en `tools/puertos.py`, que es
lo que usan `docker-up.sh` y `docker-update.sh` para exportar `PORT` y `CADDY_HTTPS_PORT`. No
los definas a mano en `.env` ni en `docker-compose.yml`. Con `install.sh` el puerto sale de
`[server] port` y se aplica volviendo a ejecutar `./install.sh`.

### Limites desde Ajustes

**Ajustes > Limites** cambia sin reiniciar la subida maxima, los caracteres por campo, los
puertos por escaneo, los streams de VLC, el timeout OSINT, el plazo, la memoria, los megapixeles
por imagen, los procesos a la vez, la espera de turno, las peticiones en espera, **Exigir aislamiento** y **Servidor de fork**
del sandbox (desactivar este ultimo para el servidor sin cortar los analisis en curso) y
los limites de peticiones por IP (general, OSINT y pesadas). Desactivar **Exigir aislamiento**
pide confirmacion: es lo unico de la pantalla que baja la seguridad. Lo elegido se guarda en
`data/ajustes/limites.json` y gana a `config.ini`; solo se guardan los valores que difieren de
`config.ini`, y **Restablecer** borra el archivo y vuelve a los de `config.ini`. Los puertos
por escaneo se aplican al pulsar Actualizar herramientas (Sistema) o al reiniciar.

La subida maxima admite hasta 1 TB (1048576 MB), tanto la global como la de cada cuenta.

**El administrador (`root`) no tiene cuotas** mientras su sesion este iniciada: ni tamano de
subida, ni caracteres por campo, ni megapixeles, ni peticiones por minuto en las herramientas, ni
memoria o plazo en el analisis de archivos (un analisis olvidado se corta a las 24 horas). Si
conserva el aislamiento del sandbox, los procesos a la vez y los topes propios de cada herramienta
(puertos por escaneo, plazo de Analizar Macros y del Probador de regex, etc.). La contrasena por
HTTP Basic no quita los limites: hace falta la sesion.

Cuando una herramienta falla, el administrador ve en el error un acceso directo a este panel.

#### Archivos de varios GB

Los archivos se analizan en memoria y un analisis ocupa varias veces el tamano del archivo. En
Docker el contenedor tiene 2 GB: para subir archivos grandes, aumenta `WEBTOOLS_MEM_LIMIT` en
`.env` (por ejemplo `WEBTOOLS_MEM_LIMIT=16g`), sin pasar de la RAM libre del servidor, y ejecuta
`./docker-up.sh`. Si la memoria se agota, el kernel mata el analisis y, en el peor caso, reinicia la
web. Para las cuentas sube tambien **Memoria (MB)** en Ajustes > Limites.

### Cuentas de usuario

**Ajustes > Cuentas** crea cuentas para que otras personas usen WebsTools con permisos
limitados: solo las herramientas, nunca Ajustes ni sus APIs. Cada cuenta tiene su propio
**limite de subida** en MB por archivo, que fija el administrador al crearla y puede cambiar
despues; nunca pasa del limite global de Ajustes > Limites (si es mayor, se aplica el global y
el panel lo indica). Desde el mismo panel se le pone una contrasena nueva o se borra; las dos
cosas cierran al momento sus sesiones abiertas.

Todos entran por el mismo formulario (`/ajustes/acceso`): el administrador con el usuario
`root` y la contrasena de Ajustes (`admin` y `webstools`, los nombres anteriores, siguen
valiendo), y cada cuenta con su nombre y contrasena. La cabecera muestra la sesion con el nombre
y el rol: *Admin*, que enlaza a Ajustes > Cuentas, o *Usuario*, con la subida maxima de esa
cuenta al pasar el raton. A su lado esta el boton de cerrar sesion.

El interruptor **Exigir inicio de sesion** decide quien puede usar la web:

- **Apagado** (por defecto): todo sigue abierto como antes; quien no inicia sesion usa las
  herramientas con el limite global.
- **Encendido**: sin sesion de administrador o de cuenta solo responden la pagina de acceso,
  `/healthz` y la recogida de archivos compartidos por QR (la hace otro aparato con la clave
  en el enlace). Las paginas redirigen al acceso y las APIs responden 401. El enlace de VLC
  de "URL Directa de Video" lleva entonces una firma, porque VLC no tiene la cookie del
  navegador; los enlaces generados antes de encenderlo hay que volver a generarlos.

Las cuentas se guardan en `data/cuentas/cuentas.json` (contrasenas como hash). Borrar ese
archivo elimina todas las cuentas y vuelve a abrir la web.

### Otros ajustes de `config.ini`

| Clave | Que hace |
| --- | --- |
| `[app] maxUploadMb` | Tamano maximo de los archivos que se pueden subir (256 MB por defecto). Los archivos se analizan en memoria: conviene que no pase de la mitad de `[sandbox] memoriaMb` |
| `[server] hostsPermitidos` | Nombres (no IPs) con los que se puede abrir la app, separados por comas. Las IPs, `localhost` y los nombres del certificado de Ajustes > HTTPS valen siempre; cualquier otro nombre recibe 400 (protege de DNS rebinding) |
| `[app] ajustesPassword` | Contrasena de `/ajustes` y de sus acciones. Vacia = Ajustes solo desde el propio servidor, o crearla desde la web con el codigo del log |
| `[app] ajustesSesionDias` | Dias que un navegador sigue dentro de Ajustes sin volver a pedir la contrasena (30) |
| `[app] rateLimitStorageUri` | Donde se cuentan las peticiones por IP. `memory://` sirve con un solo proceso |
| `[limites] maxStreamsVlc` | Streams de video para VLC emitidos a la vez (4 por defecto). Cada uno ocupa un hilo de gunicorn mientras se reproduce |
| `[dev] maxErrores` | Errores distintos que guarda el panel Dev de la cabecera (100). Se guardan en memoria y se pierden al reiniciar |
| `[dev] maxLineasLog` | Lineas de log que guarda en memoria la pestana Logs del panel Dev (2000). Al llenarse se descartan las mas antiguas |
| `[dev] nivelLogs` | Nivel minimo de esas lineas: `DEBUG`, `INFO` (por defecto), `WARNING` o `ERROR`. No cambia lo que sale por consola, que sigue siendo WARNING o mas |
| `[compartir] maxTotalMb` | MB que pueden ocupar a la vez todos los archivos de Compartir por QR en `data/compartidos/` (1024) |
| `[compartir] maxActivos` | Archivos compartidos por QR vigentes a la vez (50). Al llegar al tope, compartir otro responde 503 hasta que caduque alguno |
| `[sandbox] plazoSegundos` | Segundos que puede tardar el analisis de un archivo antes de matar su proceso (60). Analizar Macros tiene su propio plazo de 30 s |
| `[sandbox] memoriaMb` | Memoria maxima de ese proceso, solo en Linux (1536). |
| `[sandbox] maxMegapixeles` | Megapixeles maximos de las imagenes que se analizan (100). Protege de imagenes de pocos KB que declaran un tamano enorme. Ocultar archivos en imagenes de mas de 40 megapixeles puede necesitar mas `memoriaMb` |
| `[sandbox] exigirAislamiento` | Con `true` (por defecto), si el kernel no puede cortar la red y el disco a ese proceso, las herramientas de archivos responden 503 en vez de analizar sin proteccion; el motivo queda en el log. Hace falta Linux 5.13 o superior con Landlock, en x86_64 o aarch64 (lo cumplen Ubuntu 22.04 y 24.04 y Debian 12). Con `false` analizan con lo que haya disponible. Sin efecto en Windows |
| `[sandbox] maxSimultaneos` | Procesos de analisis a la vez, contando Leer QR y el Probador de regex (3). Cada uno puede llegar a `memoriaMb`: el producto de ambos es la memoria que puede pedir el sandbox en el peor caso |
| `[sandbox] esperaSegundos` | Segundos que una peticion espera a que quede un proceso libre antes de responder 503 (10). Se atienden por orden de llegada |
| `[sandbox] maxEnEspera` | Peticiones que pueden esperar turno a la vez (3); las demas reciben 503 al momento. Cada una ocupa un hilo de gunicorn, asi que con `maxSimultaneos` + `maxEnEspera` por debajo de los hilos (8) la web sigue respondiendo aunque el sandbox este lleno |
| `[sandbox] servidorFork` | Solo Linux. Con `true` (por defecto) un proceso auxiliar precarga las bibliotecas y crea cada analisis con `fork`; si no arranca o muere, se usa un proceso nuevo y se reintenta al minuto. Los hijos comparten la disposicion de memoria (ASLR) del auxiliar. Cada hijo hereda la memoria de las bibliotecas precargadas; se le suma a `memoriaMb`, que sigue siendo lo disponible para el analisis. Una herramienta que no se pueda precargar va a un proceso nuevo. Si el auxiliar muere, sus hijos mueren con el; al recargar herramientas termina los analisis en curso antes de salir. Con `false`, siempre proceso nuevo |
| `[osint] timeoutSegundos` | Timeout de las consultas WHOIS/DNS |
| `[osint] geolocalizacionUrl` | Servicio de geolocalizacion por IP |
| `[osint] sherlockSitiosUrl` | De donde refresca Buscar Usuario la lista de sitios de Sherlock (una vez al dia). Vacia = usar solo la copia del repositorio |
| `[osint] virusTotalClave` / `abuseIpdbClave` | Claves de API de Reputacion para quien no escriba la suya: quien use la app consulta con tu cuota, sin ver la clave. Vacias por defecto. Mejor en el `.env`, con `VIRUSTOTAL_API_KEY` y `ABUSEIPDB_API_KEY`, que tienen prioridad |
| `[proxy] confiarXForwardedFor` | Usar `X-Forwarded-For` como IP real del cliente. Ponlo en `true` **solo** si hay un proxy inverso delante; si no, cualquiera puede falsear la cabecera y saltarse el rate limit. Por eso viene en `false` |
| `[actualizaciones] repoGithub` | Repositorio con el que se compara la version instalada |
| `[actualizaciones] rama` | Rama de la que se lee `version.py` (y el CHANGELOG para "Que trae"). Debe ser la misma que sigue el servidor con `git pull`. Por defecto `main` |
| `[actualizaciones] cacheSegundos` | Cuanto se recuerda la respuesta de GitHub. La API sin token admite 60 consultas por hora; "Comprobar versiones" salta la cache |
| `[actualizaciones] timeoutSegundos` | Timeout de la consulta a la API de GitHub |
| `[estado] ipPublicaUrl` | De donde saca la cabecera la IP publica del servidor (formato `clave=valor` de `/cdn-cgi/trace`). Se recuerda `ipPublicaCacheSegundos` (600) |
| `[estado] velocidadUrl` | Servicio de la prueba de velocidad (`/__down` y `/__up` de Cloudflare) |
| `[estado] velocidadMbBajada` / `velocidadMbSubida` | MB que mueve como mucho cada fase de la prueba (25 y 10). En lineas muy rapidas, subirlos da cifras mas fieles a costa de mas datos |
| `[estado] velocidadSegundosMax` | Tope de tiempo de cada fase (10 s): en lineas lentas corta antes de llegar a los MB |
| `[estado] velocidadEsperaSegundos` | Espera minima entre dos pruebas (60 s); cualquiera que abra la web puede lanzarlas |
| `[estado] timeoutSegundos` | Timeout de las peticiones de red de la IP publica y la prueba de velocidad |
| `[actualizaciones] permitirAplicar` | Deja que el boton de Ajustes traiga la version nueva con `git pull`. En `false` ese boton desaparece, pero la actualizacion completa (vigilante) sigue disponible con sesion en Ajustes. En Docker siempre esta desactivado (`WEBTOOLS_PERMITIR_APLICAR=false`): el codigo va montado en solo lectura y se actualiza con la actualizacion completa |

### Gestion del contenedor

```bash
docker compose logs -f webtools    # ver los logs en vivo
docker compose logs -f caddy       # logs del proxy (emisiones, POST /load)
docker compose restart webtools    # reiniciar
docker compose down                # parar y eliminar el contenedor
docker compose ps                  # estado, incluida la salud del healthcheck
./docker-up.sh                     # reconstruir y levantar tras cambiar codigo o config
./docker-update.sh                 # actualizar a la version nueva, con vuelta atras
```

La app no corre como root: al arrancar, `docker-entrypoint.sh` toma el UID/GID del dueno del
clon, le devuelve `data/` (versiones anteriores corrian como root y dejaron archivos suyos ahi)
y lanza gunicorn con ese usuario. El codigo va montado en solo lectura y solo `data/` es
escribible, asi que un fallo en una herramienta no puede modificar los scripts que el
vigilante ejecuta en el host. Lleva ademas `no-new-privileges`, 2 GB de memoria como maximo
(`WEBTOOLS_MEM_LIMIT` en `.env`) y 512 procesos.

### Gestion del servicio (instalacion con `install.sh`)

```bash
sudo systemctl status webstools    # estado
sudo journalctl -u webstools -f    # ver los logs en vivo
sudo systemctl restart webstools   # reiniciar
sudo systemctl stop webstools      # parar (arranca solo al reiniciar el servidor; disable para evitarlo)
./install.sh                       # reinstalar y reiniciar tras cambiar codigo o config
./install.sh --actualizar          # actualizar a la version nueva
```

### Tests

```bash
pytest
```

En Windows se saltan solos los tests que necesitan `libmagic` o `exiftool`, que no estan
disponibles ahi. Esos se ejecutan de verdad en la CI de GitHub Actions, que instala las cuatro
dependencias nativas en Linux, corre la suite completa y ademas construye la imagen Docker y
comprueba que la aplicacion levanta y responde en `/healthz`. Tambien ejecuta `install.sh` en
un Ubuntu limpio y comprueba que el servicio queda activo y las dependencias nativas cargan.

## 🏷️ Publicar una version 🏷️

---

La version vive en un unico sitio, [`version.py`](version.py), y de ahi la leen el pie de
pagina, la pantalla de ajustes y la comparacion con GitHub. El numero sigue
[versionado semantico](https://semver.org/lang/es/): parche para correcciones, menor para
herramientas o funciones nuevas compatibles, mayor para cambios que rompen un despliegue
existente.

Para publicar:

1. Sube `VERSION` en [`version.py`](version.py).
2. Actualiza el badge de version de la cabecera de este README y el numero de la descarga en la
   guia de instalacion.
3. Anade la seccion `## [vX.Y.Z] - fecha` al [CHANGELOG](CHANGELOG.md): sera el texto de la release
   y el "Que trae" de la ventana de actualizacion.
4. Confirma los cambios, subelos y espera a que la CI de `main` pase.
5. Sube la etiqueta con el **mismo numero** precedido de `v`:

   ```bash
   git tag -a v2.5.0 -m "WebsTools v2.5.0"
   git push origin v2.5.0
   ```

6. Cuando termine el workflow, abre el borrador en **Releases**, comprueba el texto y los archivos y
   pulsa **Publish release** (o `gh release edit v2.5.0 --draft=false --latest`).

No hay que adjuntar nada a mano. La etiqueta lanza
[`release.yml`](.github/workflows/release.yml), que repite la CI, comprueba que la etiqueta,
`version.py` y el badge coinciden y, si todo pasa, sube la imagen y deja la release en
borrador. Una version ya publicada no se sustituye: se corrige con otra nueva.

| | |
| --- | --- |
| `ghcr.io/franciscofdez05/webstools:v<version>` y `:latest` | La imagen para amd64 y arm64 |
| `webstools-docker-v<version>.tar.gz` | El paquete para instalarla sin clonar |
| `SHA256SUMS` | El hash del paquete |
| Codigo fuente (zip y tar.gz) | Lo anade GitHub solo |

> ⚠️ La primera vez, GitHub crea el paquete de la imagen como **privado** y nadie podria
> descargarlo. Hazlo publico una sola vez en tu perfil de GitHub > Packages > webstools >
> Package settings > Change visibility.

> ℹ️ Los servidores avisan de la version nueva cuando la release esta publicada (como mucho tras
> `cacheSegundos`, o al pulsar "Comprobar versiones"). Las instalaciones con clon de git se
> actualizan con lo que haya en `main`, asi que no subas ahi trabajo a medias. Con
> `[actualizaciones] canal = rama` el aviso sale del `version.py` de la rama, sin mirar releases.

## 🤝 Contribuciones 🤝

---

Las contribuciones son bienvenidas. Para proponer un cambio:

1. Haz un fork del repositorio y crea una rama descriptiva (`git checkout -b feature/mi-herramienta`).
2. Sigue las convenciones del proyecto: nombres en `camelCase`, codigo y comentarios en espanol
   sin tildes, y la logica de cada herramienta separada en `logic.py` (o en otro modulo de la
   categoria, como `osint/recon.py`) de su ruta en `routes.py`.
3. Anade una herramienta nueva registrandola en el diccionario `TOOLS` de la categoria que le
   corresponda, dentro de [categories/](categories/). Cada campo se declara con `nombre`,
   `tipo` y `etiqueta`, y admite ademas estas claves opcionales:

   | Clave | Que hace |
   | --- | --- |
   | `placeholder` | Ejemplo dentro del campo. Si no se indica, se saca de la etiqueta cuando acaba en `(ej. ...)` |
   | `ayuda` | Aclaracion bajo el campo. Si no se indica, se saca de la etiqueta cuando acaba en otro parentesis, como `(4-128)` |
   | `requerido` | Marca el campo como obligatorio y lo valida antes de enviar. Ya lo son por defecto los archivos y el campo unico de una herramienta |
   | `defecto` | Valor con el que aparece relleno el campo |

   El `icono` de la herramienta es un dibujo de trazo SVG en una rejilla de 24x24. La app no lo
   pinta directamente: muestra el archivo generado a partir de el en
   `static/img/herramientas/<categoria>/<herramienta>.svg`, una baldosa con el mismo degradado
   que las ilustraciones de categoria. Tras anadir o cambiar un icono, regeneralos (solo
   biblioteca estandar; no reescribe los que no cambian):

   ```bash
   python tools/generar_iconos_herramientas.py
   ```

   Mientras no se genere, la herramienta usa `static/img/herramientas/_defecto.svg`, y el test
   `tests/test_iconos_herramientas.py` falla para avisar de que el archivo no esta al dia.
4. Documenta la herramienta en [docs/DOCUMENTACION.md](docs/DOCUMENTACION.md), dentro de su
   categoria y en la misma posicion que ocupa en `TOOLS`: copia el apartado de otra, cambia el
   ancla a `<categoria>-<herramienta>` y guarda la captura en
   `static/img/documentacion/<categoria>/<herramienta>.webp`. La app lee ese archivo para la
   pagina **Documentacion** y para el apartado de cada herramienta, y
   `tests/test_documentacion.py` falla si falta alguno. Que en la captura no salgan tu IP
   publica ni datos de tu red.
5. Acompana el cambio con tests en [tests/](tests/) y comprueba que `pytest` pasa en verde.
6. Abre un Pull Request explicando que aporta el cambio.

Si encuentras un fallo o se te ocurre una herramienta util, abre un issue.

## 📜 Licencia

---

📄 Este proyecto está licenciado bajo la Licencia MIT. Consulta el archivo `LICENSE` para más detalles..

---

**Developed with ❤️ by [Francisco](https://github.com/FranciscoFdez05)**
