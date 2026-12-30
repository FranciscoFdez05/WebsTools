# Documentacion de WebsTools

Que hace cada herramienta, que datos pide, un ejemplo con su captura y cuando usarla. Las
herramientas estan agrupadas por categoria y en el mismo orden en que aparecen en la aplicacion.

En WebsTools, esta misma guia se abre con el boton **Documentacion** del pie de pagina, y cada
herramienta abre su apartado con el boton **Documentacion** de su cabecera.

## Indice

### [Analisis Archivos](#archivos)

- [Verificar Hash](#archivos-verificar-hash)
- [Generar Hashes](#archivos-generar-hashes)
- [Detectar Tipo Real](#archivos-detectar-tipo)
- [Calcular Entropia](#archivos-calcular-entropia)
- [Ver Metadatos](#archivos-ver-metadatos)
- [Eliminar Metadatos](#archivos-eliminar-metadatos)
- [Editar Metadatos](#archivos-editar-metadatos)
- [Extraer Strings](#archivos-extraer-strings)
- [Visor de Base de Datos](#archivos-visor-bd)
- [Analizar Firma Digital](#archivos-analizar-firma)
- [Ocultar Archivo en Imagen](#archivos-ocultar-en-imagen)
- [Extraer Archivo de Imagen](#archivos-extraer-de-imagen)
- [Cifrar / Descifrar Archivo](#archivos-cifrar-archivo)
- [Inspeccionar ZIP / TAR](#archivos-inspeccionar-comprimido)
- [Analizar PDF Sospechoso](#archivos-analizar-pdf)
- [Visor Hexadecimal](#archivos-visor-hexadecimal)
- [Analizar Ejecutable (PE / ELF)](#archivos-analizar-ejecutable)
- [Analizar Macros de Office](#archivos-analizar-macros)
- [Analizar Captura de Red (PCAP)](#archivos-analizar-pcap)
- [Escaner YARA](#archivos-escaner-yara)

### [Criptografia](#criptografia)

- [Generar Claves RSA](#criptografia-generar-rsa)
- [Generar Clave AES](#criptografia-generar-aes)
- [Cifrar AES-GCM](#criptografia-aes-cifrar)
- [Descifrar AES-GCM](#criptografia-aes-descifrar)
- [Cifrar RSA](#criptografia-rsa-cifrar)
- [Descifrar RSA](#criptografia-rsa-descifrar)
- [Generar HMAC](#criptografia-generar-hmac)
- [JWT Inspector](#criptografia-jwt-inspector)
- [Generador de Frases BIP39](#criptografia-generar-bip39)
- [Lector de Puntos BIP39](#criptografia-leer-puntos-bip39)
- [Generar Certificado Autofirmado](#criptografia-generar-certificado)
- [Decodificar Certificado / CSR](#criptografia-decodificar-certificado)
- [TOTP (2FA)](#criptografia-totp)
- [Identificar Tipo de Hash](#criptografia-identificar-hash)
- [Hash de Contrasena (Argon2 / bcrypt)](#criptografia-hash-contrasena)
- [Claves SSH](#criptografia-clave-ssh)
- [Claves Poscuanticas (ML-KEM / ML-DSA)](#criptografia-claves-poscuanticas)
- [Cifrados Clasicos (CTF)](#criptografia-cifrados-clasicos)

### [OSINT](#osint)

- [WHOIS](#osint-whois)
- [DNS Lookup](#osint-dns-lookup)
- [Reverse DNS](#osint-reverse-dns)
- [Geolocalizacion IP](#osint-geolocalizacion)
- [Comprobar SPF](#osint-spf)
- [Comprobar DKIM](#osint-dkim)
- [Comprobar DMARC](#osint-dmarc)
- [ASN Lookup](#osint-asn-lookup)
- [Comprobar IP Cloudflare](#osint-cloudflare-ip)
- [Buscar Subdominios](#osint-subdominios)
- [DNS Propagation](#osint-dns-propagation)
- [Buscar Usuario (Sherlock)](#osint-buscar-usuario)
- [Comprobar Email (Holehe)](#osint-comprobar-email)
- [Analizar Cabeceras HTTP](#osint-cabeceras-http)
- [Escaner de Puertos](#osint-escaner-puertos)
- [Transferencia de Zona DNS (AXFR)](#osint-transferencia-zona)
- [Wayback Machine](#osint-wayback)
- [Extraer Datos de una Pagina](#osint-extraer-datos-web)
- [robots.txt y Sitemap](#osint-robots-sitemap)
- [Analizar Cabeceras de Correo](#osint-cabeceras-correo)
- [Certificado TLS de un Host](#osint-certificado-tls)
- [Contrasena Filtrada (Pwned Passwords)](#osint-contrasena-filtrada)
- [Listas Negras (DNSBL)](#osint-listas-negras)
- [Detector de Typosquatting](#osint-typosquatting)
- [Politicas de Seguridad del Dominio](#osint-politicas-dominio)
- [Buscador de CVE](#osint-buscar-cve)
- [Reputacion de Hash, IP o Dominio](#osint-reputacion)

### [Redes](#redes)

- [Conversor IP ↔ Decimal](#redes-ip-decimal)
- [Conversor CIDR](#redes-cidr)
- [Calculadora de Subredes](#redes-subredes)
- [Validar IPv4/IPv6](#redes-validar-ip)
- [Calculadora Wildcard](#redes-wildcard)
- [Generador de MAC Aleatorias](#redes-mac-aleatoria)
- [Conversor IPv4 ↔ IPv6](#redes-ipv4-ipv6)
- [Wake-on-LAN](#redes-wake-on-lan)
- [Fabricante por MAC](#redes-fabricante-mac)
- [Calculadora VLSM](#redes-vlsm)
- [Agregar CIDRs](#redes-agregar-cidr)
- [IP en Lista de Rangos](#redes-ip-en-rangos)
- [Ping](#redes-ping)
- [Traceroute](#redes-traceroute)
- [Barrido de la LAN](#redes-barrido-lan)
- [Banner de Servicios](#redes-banner-servicios)
- [Huella de SO por TTL](#redes-huella-ttl)
- [Escaner nmap](#redes-nmap)
- [Descubrir Servicios de la LAN](#redes-descubrir-servicios)
- [Nombres NetBIOS](#redes-nombre-netbios)

### [Utilidades](#utilidades)

- [Conversor Timestamp ↔ Fecha](#utilidades-timestamp-fecha)
- [Conversor Unix Time](#utilidades-unix-time)
- [Conversor de Unidades](#utilidades-conversor-unidades)
- [Generador de Claves API](#utilidades-generador-clave-api)
- [QR Generator](#utilidades-qr-generator)
- [QR Reader](#utilidades-qr-reader)
- [Generador de Lorem Ipsum](#utilidades-lorem-ipsum)
- [Generador de Nombres Aleatorios](#utilidades-nombres-aleatorios)
- [Generador de User-Agent](#utilidades-generador-user-agent)
- [Probador de API](#utilidades-probador-api)
- [Explicador de Cron](#utilidades-cron)
- [Calculadora chmod](#utilidades-chmod)
- [docker run a Compose](#utilidades-docker-run-compose)
- [Generador de .htpasswd](#utilidades-htpasswd)
- [Analizador de auth.log](#utilidades-analizar-auth-log)
- [Analizador de Logs Web](#utilidades-analizar-log-web)
- [Auditor de Configuraciones](#utilidades-auditar-configuracion)

### [Descargas](#descargas)

- [Descargador de Video/Audio](#descargas-descargador-video)
- [URL Directa de Video (VLC)](#descargas-url-directa-video)
- [Internet Downloader](#descargas-internet-downloader)
- [Descargador de Paginas Web](#descargas-descargador-paginas-web)
- [Compartir por QR](#descargas-compartir-qr)

### [Texto](#texto)

- [Codificar Texto](#texto-codificar)
- [Decodificar Texto](#texto-decodificar)
- [JWT Decoder](#texto-jwt-decoder)
- [Generador de UUID](#texto-generar-uuid)
- [Generador de Contrasenas](#texto-generar-contrasena)
- [Generador de Passphrase](#texto-generar-passphrase)
- [Comprobar Fortaleza de Contrasena](#texto-comprobar-fortaleza)
- [Comparador de Textos (Diff)](#texto-comparar-textos)
- [Extractor de IoCs](#texto-extraer-iocs)
- [Probador de Regex](#texto-probador-regex)
- [Texto a ASCII Art](#texto-texto-ascii)

### [JSON y Programacion](#json-prog)

- [Formatear JSON](#json-prog-formatear)
- [Validar JSON](#json-prog-validar)
- [Minificar JSON](#json-prog-minificar)
- [Beautify XML](#json-prog-beautify-xml)
- [Beautify HTML](#json-prog-beautify-html)
- [Beautify CSS](#json-prog-beautify-css)
- [Beautify JavaScript](#json-prog-beautify-js)
- [Ofuscar JavaScript](#json-prog-ofuscar-js)
- [Conversor JSON / YAML / TOML / CSV](#json-prog-convertir-formato)
- [Consulta JSONPath](#json-prog-jsonpath)
- [Diff de JSON](#json-prog-diff-json)
- [Formatear SQL](#json-prog-formatear-sql)

<a id="archivos"></a>

## Analisis Archivos

Hashes, metadatos, entropia y tipo real de archivo.

<a id="archivos-verificar-hash"></a>

### Verificar Hash

Calcula el hash del archivo con el algoritmo elegido y lo compara con el valor que indicas. Si coinciden, el archivo es identico bit a bit al original; si no, se ha corrompido o alterado.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |
| Hash esperado | - |
| Algoritmo | Opciones: `md5`, `sha1`, `sha256`, `sha512` |

#### Ejemplo

Se comprueba informe.txt contra el SHA256 publicado junto a la descarga. Coincide aparece en verde porque el hash calculado y el esperado son iguales.

![Verificar Hash en funcionamiento](../static/img/documentacion/archivos/verificar-hash.webp)

#### Casos de uso

- Comprobar una ISO o un instalador contra el hash publicado por el fabricante
- Confirmar que una copia o transferencia no ha danado el archivo
- Detectar si un binario de un repositorio ha sido manipulado

> **Ten en cuenta:** Consigue el hash esperado por un canal distinto al del archivo: si alguien altera la descarga, tambien puede alterar el hash que aparece a su lado.

<a id="archivos-generar-hashes"></a>

### Generar Hashes

Lee el archivo una sola vez y devuelve a la vez sus huellas MD5, SHA1, SHA256 y SHA512, listas para copiar.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |

#### Ejemplo

Con un solo envio de informe.txt se obtienen las cuatro huellas. Pulsa cualquiera de ellas para copiarla.

![Generar Hashes en funcionamiento](../static/img/documentacion/archivos/generar-hashes.webp)

#### Casos de uso

- Publicar los hashes de un archivo que vas a distribuir
- Buscar una muestra en VirusTotal u otras bases de datos por su SHA256
- Inventariar evidencias en un analisis forense

> **Ten en cuenta:** Para comprobar integridad usa SHA256 o SHA512. MD5 y SHA1 solo sirven para buscar muestras o por compatibilidad: se pueden fabricar colisiones.

<a id="archivos-detectar-tipo"></a>

### Detectar Tipo Real

Identifica el formato real del archivo leyendo sus bytes iniciales (magic numbers) en lugar de fiarse de la extension, que se puede cambiar a mano.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |

#### Ejemplo

El archivo se llama foto-vacaciones.jpg, pero su contenido es un ejecutable de Windows.

![Detectar Tipo Real en funcionamiento](../static/img/documentacion/archivos/detectar-tipo.webp)

#### Casos de uso

- Descubrir un ejecutable disfrazado de PDF o de imagen
- Abrir archivos recuperados o descargados sin extension
- Validar que un archivo subido es realmente del tipo esperado

<a id="archivos-calcular-entropia"></a>

### Calcular Entropia

Mide la entropia de Shannon de los bytes del archivo, de 0 a 8 bits por byte. Valores cercanos a 8 indican datos cifrados, comprimidos o empaquetados; valores bajos, texto o datos estructurados.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |

#### Ejemplo

copia-cifrada.bin contiene datos aleatorios, como los de un archivo cifrado, y su entropia roza el maximo de 8 bits por byte.

![Calcular Entropia en funcionamiento](../static/img/documentacion/archivos/calcular-entropia.webp)

#### Casos de uso

- Detectar malware empaquetado o ofuscado
- Saber si un archivo desconocido esta cifrado o comprimido
- Encontrar contenedores cifrados ocultos entre archivos normales

> **Ten en cuenta:** Una entropia alta no significa malware: los ZIP, JPG y videos tambien se acercan a 8 porque ya estan comprimidos.

<a id="archivos-ver-metadatos"></a>

### Ver Metadatos

Muestra la informacion incrustada en una imagen (EXIF: camara, fecha, coordenadas GPS, software) o en un PDF (autor, aplicacion creadora, fechas).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio. Imagen o PDF |

#### Ejemplo

La foto conserva la camara, el programa de edicion, la fecha y el autor. La captura usa datos de ejemplo.

![Ver Metadatos en funcionamiento](../static/img/documentacion/archivos/ver-metadatos.webp)

#### Casos de uso

- Ver donde y cuando se hizo una foto
- Averiguar quien creo un documento y con que programa
- Revisar que datos personales expones antes de publicar un archivo

> **Ten en cuenta:** Necesita exiftool en el servidor. La imagen Docker e install.sh ya lo incluyen.

<a id="archivos-eliminar-metadatos"></a>

### Eliminar Metadatos

Quita los metadatos de una imagen o de un PDF y te devuelve una copia limpia, sin GPS, nombre de autor ni datos del dispositivo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio. Imagen o PDF |

#### Ejemplo

Se envia la misma foto y el navegador descarga una copia limpia, sin-metadatos.jpeg. Puedes confirmarlo pasandola por Ver Metadatos. La captura usa datos de ejemplo.

![Eliminar Metadatos en funcionamiento](../static/img/documentacion/archivos/eliminar-metadatos.webp)

#### Casos de uso

- Compartir fotos sin revelar tu ubicacion
- Anonimizar documentos antes de enviarlos o publicarlos
- Cumplir requisitos de privacidad al subir archivos

> **Ten en cuenta:** Necesita exiftool en el servidor. El archivo original no se modifica: la copia limpia es la que se descarga.

<a id="archivos-editar-metadatos"></a>

### Editar Metadatos

Cambia o anade etiquetas EXIF de una imagen a partir de un JSON etiqueta:valor y descarga el archivo modificado, sin tocar los pixeles.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Imagen | Obligatorio |
| Metadatos a establecer, JSON etiqueta:valor | Ejemplo: `{"Artist": "nombre"}` |

#### Ejemplo

El JSON cambia el autor y anade el copyright. El resultado se descarga como metadatos-editados.jpeg. La captura usa datos de ejemplo.

![Editar Metadatos en funcionamiento](../static/img/documentacion/archivos/editar-metadatos.webp)

#### Casos de uso

- Poner tu nombre y copyright en las fotos
- Corregir la fecha o la descripcion de una imagen
- Preparar imagenes de prueba con metadatos concretos

> **Ten en cuenta:** Necesita exiftool en el servidor. Los nombres de etiqueta son los de exiftool: Artist, Copyright, ImageDescription, DateTimeOriginal...

<a id="archivos-extraer-strings"></a>

### Extraer Strings

Recorre el archivo y lista las cadenas de texto legibles a partir de la longitud minima indicada, igual que el comando strings de Unix.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |
| Longitud minima | Por defecto 4 |

#### Ejemplo

Cadenas de al menos 12 caracteres dentro de un ejecutable. Subir la longitud minima quita ruido.

![Extraer Strings en funcionamiento](../static/img/documentacion/archivos/extraer-strings.webp)

#### Casos de uso

- Buscar URLs, IPs o rutas dentro de un ejecutable sospechoso
- Encontrar mensajes de error o versiones en un binario
- Recuperar texto de un archivo danado o de formato desconocido

<a id="archivos-visor-bd"></a>

### Visor de Base de Datos

Abre una base de datos SQLite en solo lectura y muestra sus tablas y vistas, el esquema de cada una y sus filas paginadas.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Base de datos | Obligatorio. .db, .sqlite, .sqlite3 |
| Tabla o vista a mostrar | Vacio para listar las disponibles |
| Filas a mostrar | Por defecto 50, maximo 200 |
| Desplazamiento, filas a saltar | Por defecto 0 |

#### Ejemplo

Se abre la tabla clientes de tienda.sqlite. Con el campo de la tabla vacio se listan las disponibles.

![Visor de Base de Datos en funcionamiento](../static/img/documentacion/archivos/visor-bd.webp)

#### Casos de uso

- Revisar la base de datos de una aplicacion sin instalar nada
- Inspeccionar bases SQLite de navegadores o apps moviles en un analisis
- Comprobar el resultado de una migracion

> **Ten en cuenta:** La base se abre en solo lectura. Para pasar de pagina, aumenta el desplazamiento.

<a id="archivos-analizar-firma"></a>

### Analizar Firma Digital

Examina la tabla de seguridad de un ejecutable PE de Windows (.exe, .dll) para saber si lleva una firma Authenticode incrustada y cuanto ocupa.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Ejecutable | Obligatorio |

#### Ejemplo

Resultado sobre python.exe, el ejecutable oficial de Python para Windows.

![Analizar Firma Digital en funcionamiento](../static/img/documentacion/archivos/analizar-firma.webp)

#### Casos de uso

- Comprobar si un instalador esta firmado antes de ejecutarlo
- Detectar ejecutables sin firmar que dicen ser de un fabricante conocido
- Revisar binarios en un analisis de malware

> **Ten en cuenta:** Comprueba que existe una firma incrustada, no que sea de confianza. Para validar la cadena usa signtool verify o las propiedades del archivo en Windows.

<a id="archivos-ocultar-en-imagen"></a>

### Ocultar Archivo en Imagen

Esconde un archivo cualquiera dentro de los bits menos significativos de los pixeles de una imagen. El PNG resultante se ve igual que el original.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Imagen portadora | Obligatorio. PNG, JPG, BMP...; se entrega en PNG |
| Archivo a ocultar | Imagen o cualquier otro |
| O texto a ocultar | Si no eliges archivo; se guarda como mensaje.txt |
| Contrasena | Opcional, cifra con AES-GCM |

#### Ejemplo

Se esconde informe.txt, cifrado con contrasena, dentro de paisaje.png. La imagen resultante se ve igual que la original.

![Ocultar Archivo en Imagen en funcionamiento](../static/img/documentacion/archivos/ocultar-en-imagen.webp)

#### Casos de uso

- Enviar un archivo de forma discreta dentro de una foto
- Marcar una imagen con datos propios invisibles
- Preparar retos de esteganografia para un CTF

> **Ten en cuenta:** Comparte el PNG como archivo. Las redes sociales y la mensajeria recomprimen las imagenes y destruyen el contenido oculto.

<a id="archivos-extraer-de-imagen"></a>

### Extraer Archivo de Imagen

Recupera el archivo escondido con Ocultar Archivo en Imagen y lo descarga con su nombre original.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Imagen con el archivo oculto | Obligatorio. PNG |
| Contrasena | Si se uso al ocultarlo |

#### Ejemplo

Se recupera informe.txt, escondido en el ejemplo de Ocultar Archivo en Imagen, con la misma contrasena.

![Extraer Archivo de Imagen en funcionamiento](../static/img/documentacion/archivos/extraer-de-imagen.webp)

#### Casos de uso

- Leer el archivo recibido dentro de una imagen
- Comprobar que la ocultacion ha funcionado
- Resolver retos de esteganografia LSB

> **Ten en cuenta:** Solo lee imagenes creadas con Ocultar Archivo en Imagen: otros programas de esteganografia usan formatos distintos.

<a id="archivos-cifrar-archivo"></a>

### Cifrar / Descifrar Archivo

Protege cualquier archivo con una contrasena. Para recuperarlo, elige Descifrar y usa la misma contrasena. El campo Formato decide con que programas se podra abrir:

| Formato | Con que se descifra | Detecta cambios | Nombre original |
| --- | --- | --- | --- |
| WebsTools (.cifrado) | WebsTools, o el codigo de Ver codigo. AES-256-GCM y scrypt | Si | Cifrado dentro |
| OpenPGP / GnuPG (.gpg) | gpg, Kleopatra (Gpg4win), GPG Suite, OpenPGP.js | Si | Cifrado dentro |
| age (.age) | age, rage | Si | No se guarda |
| ZIP AES-256 (.zip) | 7-Zip, WinRAR, WinZip, Keka. No el Explorador de Windows | Si | A la vista |
| OpenSSL AES-CBC (.enc) | openssl y la biblioteca criptografica de casi cualquier lenguaje | No | No se guarda |

Al descifrar, el formato se reconoce solo y se admiten archivos creados con esos programas. Los de OpenSSL no guardan ni el tamano de clave ni las iteraciones: elige el mismo formato (128 o 256) y escribe las mismas iteraciones.

**Ver codigo** no pide archivo: devuelve un programa listo para descifrar ese formato por tu cuenta.

| Formato | Lenguajes |
| --- | --- |
| WebsTools | Python, Node.js, Go, Ruby |
| OpenPGP | Node.js, Go, Terminal |
| age | Python, Node.js, Go, Terminal |
| ZIP | Python, PHP, Terminal |
| OpenSSL | Python, Node.js, PHP, Java, C#, Go, Ruby, Terminal |

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Operacion | Obligatorio. Opciones: `Cifrar`, `Descifrar`, `Ver codigo` |
| Formato | Por defecto, WebsTools. Al descifrar solo importa en los archivos de OpenSSL |
| Archivo | Obligatorio para cifrar y descifrar. El original para cifrar, o el cifrado para descifrar |
| Contrasena | Obligatorio para cifrar y descifrar. Si la pierdes, el archivo no se puede recuperar |
| Repite la contrasena | Obligatorio al cifrar. Al descifrar no hace falta |
| Iteraciones PBKDF2 | Solo OpenSSL. Por defecto 600000; entre 1000 y 10000000. Si se cifro sin `-iter`, son 10000 |
| Lenguaje | Solo para Ver codigo |

#### Ejemplo

Se cifra informe.txt en formato ZIP AES-256. El resultado, informe.txt.zip, se descarga solo y se abre con 7-Zip y la misma contrasena.

![Cifrar / Descifrar Archivo en funcionamiento](../static/img/documentacion/archivos/cifrar-archivo.webp)

#### Casos de uso

- Proteger un documento antes de enviarlo por correo o subirlo a la nube
- Guardar copias de seguridad con datos sensibles
- Enviar un archivo cifrado a alguien que usa GnuPG, age, 7-Zip u OpenSSL
- Recuperar un archivo cifrado recibido de otra persona
- Descifrar archivos desde tu propio programa

> **Ten en cuenta:** Solo descifra archivos protegidos con contrasena, no los cifrados para una clave publica. En los ZIP con varios archivos devuelve otro ZIP sin cifrar. Fuera de WebsTools, una contrasena con tildes o enes puede no coincidir segun el programa: usa solo letras sin acentos, numeros y simbolos. El archivo y la contrasena pasan por el servidor: usa HTTPS y envia la contrasena por un canal distinto al del archivo. El original no se borra de tu equipo.

<a id="archivos-inspeccionar-comprimido"></a>

### Inspeccionar ZIP / TAR

Muestra cada entrada con su tamano, ratio de compresion y fecha sin descomprimir nada en el servidor, y detecta lo que haria danino extraerlo: rutas que salen del destino (Zip Slip), enlaces simbolicos, bombas de descompresion, entradas cifradas, ejecutables o dobles extensiones y bits setuid. Admite ZIP, TAR, .tar.gz, .tar.bz2 y .tar.xz.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo ZIP o TAR | Obligatorio |

#### Ejemplo

adjunto.zip lleva un ejecutable y una entrada con ../../ que intentaria escribir fuera de la carpeta de destino (Zip Slip).

![Inspeccionar ZIP / TAR en funcionamiento](../static/img/documentacion/archivos/inspeccionar-comprimido.webp)

#### Casos de uso

- Revisar un adjunto comprimido antes de abrirlo
- Comprobar un paquete o backup antes de extraerlo en un servidor
- Detectar archivos manipulados en un reto CTF

<a id="archivos-analizar-pdf"></a>

### Analizar PDF Sospechoso

Cuenta en los bytes del PDF, sin abrirlo ni renderizarlo, las palabras clave que dan capacidades peligrosas (JavaScript, OpenAction, Launch, archivos incrustados, formularios que envian datos), incluidas las escritas con escapes para esquivar filtros. Extrae las URLs y fragmentos de JavaScript visibles y da una valoracion del riesgo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo PDF | Obligatorio |

#### Ejemplo

El PDF ejecuta JavaScript al abrirse (OpenAction) y contiene un enlace externo.

![Analizar PDF Sospechoso en funcionamiento](../static/img/documentacion/archivos/analizar-pdf.webp)

#### Casos de uso

- Revisar una factura en PDF recibida por correo antes de abrirla
- Triar documentos en un analisis de phishing
- Encontrar el JavaScript de un PDF en un reto forense

> **Ten en cuenta:** Un PDF legitimo con formularios tambien puede llevar JavaScript. Valora el conjunto de avisos y las URLs, no uno suelto.

<a id="archivos-visor-hexadecimal"></a>

### Visor Hexadecimal

Vuelca una parte del archivo en hexadecimal con su desplazamiento y su representacion ASCII, al estilo de hexdump -C. Se puede empezar en cualquier desplazamiento (decimal o 0x) y pasar de pagina con el siguiente desplazamiento que devuelve.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |
| Desplazamiento | Ejemplo: `0 o 0x200` |
| Bytes a mostrar | Maximo 16384. Por defecto: `1024` |

#### Ejemplo

Primeros 256 bytes de un ejecutable. La firma MZ (4d 5a) del principio identifica el formato PE.

![Visor Hexadecimal en funcionamiento](../static/img/documentacion/archivos/visor-hexadecimal.webp)

#### Casos de uso

- Ver la cabecera real de un archivo (magic bytes)
- Buscar datos ocultos al final de una imagen o un ejecutable
- Inspeccionar un formato binario desconocido

<a id="archivos-analizar-ejecutable"></a>

### Analizar Ejecutable (PE / ELF)

Analisis estatico de ejecutables de Windows (PE) y Linux (ELF): arquitectura, fecha de compilacion, secciones con su entropia (delata empaquetadores como UPX), bibliotecas importadas, funciones tipicas de malware (inyeccion, descarga, evasion, persistencia), imphash y protecciones (ASLR, DEP/NX, CFG, PIE, RELRO). Nunca se ejecuta el archivo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Ejecutable | Obligatorio. .exe, .dll, ELF |

#### Ejemplo

Analisis de python.exe. El resultado empieza por la arquitectura y las bibliotecas que importa; mas abajo siguen las protecciones y las secciones con su entropia.

![Analizar Ejecutable (PE / ELF) en funcionamiento](../static/img/documentacion/archivos/analizar-ejecutable.webp)

#### Casos de uso

- Triar un binario sospechoso antes de llevarlo a un sandbox
- Comprobar si tu ejecutable se compilo con las protecciones activadas
- Detectar si un programa esta empaquetado u ofuscado

> **Ten en cuenta:** El ejecutable no se ejecuta en ningun momento: solo se lee su estructura.

<a id="archivos-analizar-macros"></a>

### Analizar Macros de Office

Extrae con olevba (oletools) el codigo de las macros VBA y las macros XLM de Excel 4.0, sin abrir el documento, y senala lo peligroso: ejecucion automatica al abrir, llamadas a shell o PowerShell, descargas, cadenas ofuscadas y URLs o IPs. Admite .doc, .docm, .xls, .xlsm, .ppt, .pptm, RTF y codigo VBA suelto. Se analiza en un proceso aparte con plazo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Documento de Office | Obligatorio |

#### Ejemplo

La macro de ejemplo se ejecuta sola al abrir el documento, descarga un archivo y lo lanza: el patron clasico del malware por correo.

![Analizar Macros de Office en funcionamiento](../static/img/documentacion/archivos/analizar-macros.webp)

#### Casos de uso

- Revisar un Word o un Excel adjunto antes de habilitar las macros
- Ver que hace la macro de un documento de phishing
- Extraer los indicadores (URLs, IPs) de un documento malicioso

> **Ten en cuenta:** El documento no se abre ni se ejecuta. Un riesgo bajo no garantiza que sea inofensivo.

<a id="archivos-analizar-pcap"></a>

### Analizar Captura de Red (PCAP)

Resume una captura de Wireshark o tcpdump sin instalar nada: equipos y puertos que hablan, nombres consultados por DNS, servidores a los que se conecta por TLS (SNI) y peticiones HTTP. Saca las credenciales que viajan sin cifrar (HTTP, FTP, POP3, IMAP, SMTP) y avisa de barridos de puertos y suplantacion ARP. Admite pcap y pcapng.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Captura | Obligatorio. .pcap o .pcapng, por ejemplo de Wireshark o de `tcpdump -w red.pcap` |

#### Como leer el resultado

- **Avisos**: lo primero que conviene mirar, como credenciales en claro, barridos de puertos (100 o mas puertos de un mismo equipo) o varias MAC que dicen tener la misma IP.
- **Conversaciones**: las 50 con mas trafico. El origen es quien envia el primer paquete.
- **Servidores TLS**: el nombre que pide el cliente al conectar (SNI). El contenido cifrado no se puede leer.

#### Ejemplo

red.pcap recoge el trafico de un equipo que consulta dos dominios, se conecta por TLS y entra en un router por HTTP y en un FTP. Las dos contrasenas se leen en la captura porque viajan sin cifrar.

![Analizar Captura de Red (PCAP) en funcionamiento](../static/img/documentacion/archivos/analizar-pcap.webp)

#### Casos de uso

- Ver a donde se conecta un dispositivo de tu red
- Comprobar si una aplicacion envia contrasenas sin cifrar
- Resolver un reto forense de un CTF

> **Ten en cuenta:** Captura solo el trafico de redes y equipos tuyos o con permiso. El resultado muestra las contrasenas completas: no lo compartas sin revisarlo. De cada conexion se miran los primeros 16 KB, y como mucho un millon de paquetes.

<a id="archivos-escaner-yara"></a>

### Escaner YARA

Escanea un archivo con reglas YARA y muestra las que coinciden, con las cadenas encontradas y su posicion. Incluye reglas para tecnicas habituales: empaquetado UPX, inyeccion de procesos, PowerShell que descarga y ejecuta, webshells, shells inversas, ransomware, mineros y claves expuestas. Puedes pegar o subir las tuyas.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo a escanear | Obligatorio |
| Reglas incluidas | Opciones: `Usar`, `No usar` |
| Tus reglas | Opcional. Archivo .yar |
| O pega aqui tus reglas | Opcional. Se suman a las del archivo |

#### Reglas incluidas

| Regla | Que reconoce |
| --- | --- |
| `Prueba_Antivirus_EICAR` | El archivo de prueba de los antivirus, inofensivo |
| `Empaquetado_UPX` | Ejecutables comprimidos con UPX |
| `Inyeccion_De_Procesos_Windows` | Programas que pueden escribir y ejecutar codigo en otro proceso |
| `Ejecutable_Incrustado` | Un ejecutable de Windows dentro de otro tipo de archivo |
| `PowerShell_Descarga_Y_Ejecuta`, `PowerShell_Oculto` | PowerShell que descarga y ejecuta codigo, o que se esconde |
| `Webshell_PHP`, `Shell_Inversa` | Puertas traseras web y consolas hacia otro equipo |
| `Borrado_De_Copias_De_Seguridad` | Ordenes que borran las copias de Windows, tipicas del ransomware |
| `Minero_De_Criptomonedas` | Conexion a un grupo de mineria |
| `Persistencia_En_El_Registro` | Uso de las claves de arranque automatico de Windows |
| `Clave_Privada_Expuesta`, `Credencial_De_Nube_O_Repositorio` | Claves privadas y tokens de AWS, GitHub, GitLab o Slack |

#### Escribir una regla

Una regla propia minima, que busca un texto sin distinguir mayusculas: `rule Mi_Regla { strings: $a = "factura" nocase condition: $a }`. Se pueden usar los modulos `pe`, `elf`, `math`, `hash`, `dotnet` y `time`, y las variables `filename` y `extension`. No se admite `include`.

#### Ejemplo

instalar.ps1 descarga un script y lo ejecuta en memoria. Coincide una regla incluida, con las cadenas que la han activado y su posicion en el archivo.

![Escaner YARA en funcionamiento](../static/img/documentacion/archivos/escaner-yara.webp)

#### Casos de uso

- Triar un archivo sospechoso antes de abrirlo
- Probar una regla propia contra una muestra
- Buscar claves y tokens olvidados en un archivo

> **Ten en cuenta:** Una coincidencia es un indicio, no una prueba, y que no haya ninguna no garantiza que el archivo sea seguro. Las reglas incluidas buscan tecnicas generales: para familias concretas de malware, usa una coleccion mantenida como YARA-Forge. El escaneo se corta a los 30 segundos.

<a id="criptografia"></a>

## Criptografia

Claves RSA/AES, cifrado, JWT, certificados.

<a id="criptografia-generar-rsa"></a>

### Generar Claves RSA

Genera un par de claves RSA: la privada, que debes guardar en secreto, y la publica, que puedes compartir. Ambas en formato PEM.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Tamano de clave | Obligatorio. Opciones: `2048`, `3072`, `4096`. Bits |

#### Ejemplo

Par de claves de 2048 bits en PEM.

![Generar Claves RSA en funcionamiento](../static/img/documentacion/criptografia/generar-rsa.webp)

#### Casos de uso

- Obtener claves para Cifrar y Descifrar RSA
- Crear claves para firmar tokens o mensajes
- Montar entornos de prueba de criptografia asimetrica

> **Ten en cuenta:** Usa 3072 bits o mas para claves nuevas de larga duracion. Guarda la clave privada fuera del navegador y no la compartas.

<a id="criptografia-generar-aes"></a>

### Generar Clave AES

Genera una clave AES aleatoria con un generador criptograficamente seguro y la muestra en Base64 y en hexadecimal.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Tamano de clave | Obligatorio. Opciones: `128`, `192`, `256`. Bits |

#### Ejemplo

Clave AES de 256 bits en Base64, la que piden Cifrar y Descifrar AES-GCM, y en hexadecimal.

![Generar Clave AES en funcionamiento](../static/img/documentacion/criptografia/generar-aes.webp)

#### Casos de uso

- Obtener la clave para Cifrar AES-GCM
- Crear la clave de cifrado de una aplicacion
- Rotar claves simetricas

<a id="criptografia-aes-cifrar"></a>

### Cifrar AES-GCM

Cifra un texto con AES-GCM usando una clave en Base64. Ademas de ocultar el contenido, GCM anade una etiqueta que detecta cualquier modificacion.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | - |
| Clave AES | Base64 |

#### Ejemplo

Se cifra una frase con una clave de 256 bits. Para descifrarla hacen falta el nonce y el texto cifrado, ademas de la clave.

![Cifrar AES-GCM en funcionamiento](../static/img/documentacion/criptografia/aes-cifrar.webp)

#### Casos de uso

- Proteger un secreto antes de guardarlo o enviarlo
- Probar el cifrado simetrico de tu propia aplicacion
- Generar datos cifrados de ejemplo

> **Ten en cuenta:** El nonce no es secreto, pero sin el no se puede descifrar: guardalo junto al texto cifrado.

<a id="criptografia-aes-descifrar"></a>

### Descifrar AES-GCM

Descifra un texto cifrado con AES-GCM con la misma clave. Si la clave es incorrecta o el texto se ha alterado, la verificacion falla en lugar de devolver basura.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Clave AES | Base64 |
| Nonce | Base64 |
| Texto cifrado | Base64 |

#### Ejemplo

Con la clave, el nonce y el texto cifrado del ejemplo anterior se recupera la frase original.

![Descifrar AES-GCM en funcionamiento](../static/img/documentacion/criptografia/aes-descifrar.webp)

#### Casos de uso

- Recuperar un secreto cifrado con Cifrar AES-GCM
- Comprobar que una clave AES es la correcta
- Depurar datos cifrados por otra aplicacion compatible

<a id="criptografia-rsa-cifrar"></a>

### Cifrar RSA

Cifra un texto corto con la clave publica RSA del destinatario (OAEP-SHA256): solo quien tenga la clave privada podra leerlo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | - |
| Clave publica RSA | PEM |

#### Ejemplo

Mensaje corto cifrado con la clave publica del destinatario.

![Cifrar RSA en funcionamiento](../static/img/documentacion/criptografia/rsa-cifrar.webp)

#### Casos de uso

- Enviar una contrasena o clave a alguien de forma segura
- Probar un par de claves RSA recien generado
- Cifrar una clave simetrica para compartirla

> **Ten en cuenta:** RSA solo admite textos cortos (unos 190 bytes con una clave de 2048 bits). Para algo mayor, cifra el contenido con AES y la clave AES con RSA.

<a id="criptografia-rsa-descifrar"></a>

### Descifrar RSA

Descifra con tu clave privada RSA un texto que se cifro con tu clave publica (OAEP-SHA256).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto cifrado | Base64 |
| Clave privada RSA | PEM |

#### Ejemplo

El destinatario recupera el mensaje del ejemplo anterior con su clave privada.

![Descifrar RSA en funcionamiento](../static/img/documentacion/criptografia/rsa-descifrar.webp)

#### Casos de uso

- Leer un secreto que te han enviado cifrado
- Verificar que la clave privada corresponde a la publica
- Depurar intercambios de claves en un desarrollo

> **Ten en cuenta:** La clave privada viaja al servidor de WebsTools. Usa HTTPS y, para claves de produccion, descifra en local con openssl.

<a id="criptografia-generar-hmac"></a>

### Generar HMAC

Calcula el HMAC de un mensaje con una clave secreta: una firma que demuestra que el mensaje no se ha alterado y que lo genero quien conoce la clave.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | - |
| Clave secreta | - |
| Algoritmo | Opciones: `sha256`, `sha1`, `sha512` |

#### Ejemplo

HMAC-SHA256 del cuerpo de una peticion, como el que envian los webhooks para que compruebes su origen.

![Generar HMAC en funcionamiento](../static/img/documentacion/criptografia/generar-hmac.webp)

#### Casos de uso

- Firmar o verificar webhooks (GitHub, Stripe y similares)
- Depurar la autenticacion de una API que firma peticiones
- Comprobar la integridad de un mensaje

> **Ten en cuenta:** El texto debe ser identico byte a byte: un espacio o un salto de linea de mas cambia el resultado.

<a id="criptografia-jwt-inspector"></a>

### JWT Inspector

Decodifica la cabecera y el cuerpo de un token JWT y, si aportas el secreto (HS256/384/512) o la clave publica (RS256/384/512), verifica su firma.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Token JWT | - |
| Secreto HMAC o clave publica RSA | Opcional |

#### Ejemplo

Token HS256 con su secreto: se ven la cabecera, los datos y el resultado de validar la firma.

![JWT Inspector en funcionamiento](../static/img/documentacion/criptografia/jwt-inspector.webp)

#### Casos de uso

- Depurar la autenticacion de una API
- Comprobar si un token ha sido manipulado
- Revisar los permisos y el campo exp de un token

<a id="criptografia-generar-bip39"></a>

### Generador de Frases BIP39

Genera una frase semilla BIP39 mezclando la aleatoriedad del sistema con entropia que aportas tu, y muestra los puntos de cada palabra, la semilla, la contrasena y la clave derivadas.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Palabras por frase | Opciones: `12`, `15`, `18`, `21`, `24` |
| Cantidad de frases | Opciones: `1`, `2`, `3`, `4`, `5`, `6`, `7`, `8`, `9`, `10` |
| Idioma de las palabras | Opciones: `ingles`, `espanol`. Por defecto: `ingles` |
| Entropia adicional | Opcional: tiradas de dados, monedas o texto libre |
| Passphrase BIP39 | Opcional: cambia la semilla, la contrasena y la clave |

#### Ejemplo

Frase de 12 palabras en ingles, con los puntos de cada una.

![Generador de Frases BIP39 en funcionamiento](../static/img/documentacion/criptografia/generar-bip39.webp)

#### Casos de uso

- Crear la semilla de un monedero de criptomonedas
- Generar una frase de respaldo para una copia en papel o metal
- Estudiar como se deriva una semilla BIP39

> **Ten en cuenta:** No la uses para carteras con fondos reales: la frase pasa por el servidor. Para eso, genera la semilla en un dispositivo dedicado y sin conexion.

<a id="criptografia-leer-puntos-bip39"></a>

### Lector de Puntos BIP39

Reconstruye una frase BIP39 a partir de los puntos marcados de cada palabra y comprueba si la frase resultante es valida (checksum correcto).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Palabras por frase | Opciones: `12`, `15`, `18`, `21`, `24` |
| Idioma de las palabras | Opciones: `ingles`, `espanol`. Por defecto: `ingles` |
| Numeros de palabra | Obligatorio. Se rellena con los puntos o se escribe a mano, de 1 a 2048 |

#### Ejemplo

Los numeros escritos a mano se convierten en palabras y se comprueba el checksum de la frase.

![Lector de Puntos BIP39 en funcionamiento](../static/img/documentacion/criptografia/leer-puntos-bip39.webp)

#### Casos de uso

- Recuperar una semilla guardada en una placa de puntos
- Verificar una copia de seguridad en metal
- Comprobar que no hay errores al transcribir una frase

> **Ten en cuenta:** No introduzcas la frase de una cartera con fondos reales.

<a id="criptografia-generar-certificado"></a>

### Generar Certificado Autofirmado

Crea un certificado X.509 autofirmado y su clave privada en PEM, listos para configurar HTTPS en un entorno de pruebas o en una red interna.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Nombre comun | CN |
| Dias de validez | - |
| Tamano de clave | Opciones: `2048`, `3072`, `4096`. Bits |

#### Ejemplo

Certificado de un ano para intranet.example.com con su clave privada.

![Generar Certificado Autofirmado en funcionamiento](../static/img/documentacion/criptografia/generar-certificado.webp)

#### Casos de uso

- Activar HTTPS en un servidor de desarrollo
- Probar TLS en servicios de la red local
- Preparar certificados para laboratorios o pruebas de integracion

> **Ten en cuenta:** Los navegadores avisaran de que no es de confianza hasta que lo importes. Para un sitio publico usa Let's Encrypt.

<a id="criptografia-decodificar-certificado"></a>

### Decodificar Certificado / CSR

Lee uno o varios bloques PEM (un certificado, una cadena completa o una peticion de firma) y muestra sujeto, emisor, validez y dias restantes, nombres alternativos, tipo y tamano de clave, algoritmo de firma, usos y huellas SHA-256 y SHA-1. En una CSR comprueba ademas que su firma sea valida.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Certificado o CSR en PEM | Obligatorio. Ejemplo: `-----BEGIN CERTIFICATE-----` |

#### Ejemplo

Lectura del certificado creado en el ejemplo de Generar Certificado Autofirmado.

![Decodificar Certificado / CSR en funcionamiento](../static/img/documentacion/criptografia/decodificar-certificado.webp)

#### Casos de uso

- Ver cuando caduca un certificado antes de renovarlo
- Comprobar que la CSR lleva los nombres correctos antes de enviarla a la CA
- Revisar el orden y el contenido de un fullchain.pem

> **Ten en cuenta:** Pega solo certificados o CSR. La clave privada no hace falta para leerlos.

<a id="criptografia-totp"></a>

### TOTP (2FA)

Implementa el segundo factor TOTP (RFC 6238) que usan Google Authenticator, Aegis o 1Password: genera un secreto con su URI otpauth://, calcula el codigo vigente y los segundos que le quedan, verifica un codigo con tolerancia de un periodo y genera el QR para darlo de alta en la app.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Accion | Opciones: `generar`, `codigo-actual`, `verificar`, `qr` |
| Secreto Base32 | Vacio al generar |
| Codigo | Solo para verificar |
| Cuenta | Ejemplo: `usuario@ejemplo.com` |
| Emisor | Ejemplo: `MiServicio` |
| Digitos | Opciones: `6`, `8` |
| Algoritmo | Opciones: `SHA1`, `SHA256`, `SHA512` |

#### Ejemplo

Alta de una cuenta: secreto nuevo, URI otpauth:// y codigo QR para escanearlo con la app de autenticacion.

![TOTP (2FA) en funcionamiento](../static/img/documentacion/criptografia/totp.webp)

#### Casos de uso

- Anadir 2FA a una aplicacion propia y probarlo
- Recuperar el codigo de una cuenta si tienes el secreto de respaldo
- Comprobar si un fallo de 2FA se debe al desfase del reloj

> **Ten en cuenta:** Si los codigos no coinciden, comprueba la hora del servidor y la del movil: TOTP depende del reloj.

<a id="criptografia-identificar-hash"></a>

### Identificar Tipo de Hash

Reconoce por su forma mas de 30 tipos de hash (MD5, NTLM, SHA, bcrypt, Argon2, SHA-512 crypt de /etc/shadow, phpass, MySQL, LDAP, Django...) y da para cada candidato el modo de hashcat y el formato de John the Ripper. Admite varios a la vez y lineas usuario:hash.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Hashes, uno por linea | Obligatorio |

#### Ejemplo

Tres hashes a la vez: un MD5, un bcrypt con su usuario y un SHA1. De cada uno salen los formatos posibles.

![Identificar Tipo de Hash en funcionamiento](../static/img/documentacion/criptografia/identificar-hash.webp)

#### Casos de uso

- Saber que modo de hashcat usar en una auditoria de contrasenas
- Identificar los hashes de un volcado en un reto CTF
- Comprobar con que algoritmo guarda las contrasenas una aplicacion

> **Ten en cuenta:** Varios formatos comparten longitud (MD5 y NTLM, por ejemplo), asi que el origen del hash decide entre los candidatos.

<a id="criptografia-hash-contrasena"></a>

### Hash de Contrasena (Argon2 / bcrypt)

Calcula el hash de una contrasena con Argon2id (el recomendado hoy) o bcrypt, con sal aleatoria, listo para guardarlo en una base de datos; o verifica una contrasena contra un hash existente de cualquiera de los dos. La contrasena no se guarda ni se registra.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Accion | Opciones: `generar`, `verificar` |
| Contrasena | Obligatorio |
| Algoritmo | Opciones: `argon2id`, `bcrypt`. Al generar |
| Hash | Solo para verificar |

#### Ejemplo

Hash Argon2id de una contrasena, con sus parametros y su sal incluidos en la propia cadena.

![Hash de Contrasena (Argon2 / bcrypt) en funcionamiento](../static/img/documentacion/criptografia/hash-contrasena.webp)

#### Casos de uso

- Crear a mano el usuario administrador de una aplicacion
- Comprobar si la contrasena de una cuenta es la que crees
- Probar la integracion del hash de contrasenas de tu codigo

> **Ten en cuenta:** Cada ejecucion da un hash distinto porque cambia la sal. Para comprobar una contrasena usa la accion verificar, no compares cadenas.

<a id="criptografia-clave-ssh"></a>

### Claves SSH

Genera un par de claves en formato OpenSSH (Ed25519, o RSA 4096 para sistemas antiguos), opcionalmente protegido con frase de paso, con sus huellas SHA256 y MD5 como las muestra ssh-keygen. Tambien calcula tipo, tamano y huella de una clave publica de authorized_keys.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Accion | Opciones: `generar`, `huella` |
| Tipo de clave | Opciones: `ed25519`, `rsa-4096` |
| Comentario | Ejemplo: `usuario@equipo` |
| Frase de paso | Recomendada |
| Clave publica | Solo para huella |

#### Ejemplo

Par Ed25519 en formato OpenSSH con sus huellas. La publica es la linea que se anade a authorized_keys.

![Claves SSH en funcionamiento](../static/img/documentacion/criptografia/clave-ssh.webp)

#### Casos de uso

- Crear una clave para un despliegue o un equipo sin ssh-keygen
- Comprobar la huella que muestra el servidor al conectar
- Identificar que clave de authorized_keys es cada una

> **Ten en cuenta:** Guarda la clave privada con permisos 600, o ssh se negara a usarla.

<a id="criptografia-claves-poscuanticas"></a>

### Claves Poscuanticas (ML-KEM / ML-DSA)

Criptografia resistente a ordenadores cuanticos estandarizada por el NIST en 2024. ML-KEM (FIPS 203, antes Kyber) sustituye al intercambio de claves RSA o ECDH: con la clave publica del destinatario se encapsula un secreto de 32 bytes que solo su clave privada recupera. ML-DSA (FIPS 204, antes Dilithium) sustituye a las firmas RSA o ECDSA. Las claves salen en PEM compatible con OpenSSL 3.5, con frase de paso opcional. Al usar una clave, el algoritmo se deduce de ella.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Accion | Opciones: `generar`, `encapsular`, `desencapsular`, `firmar`, `verificar` |
| Algoritmo | Opciones: `ML-KEM-768`, `ML-KEM-1024`, `ML-DSA-65`, `ML-DSA-44`, `ML-DSA-87`. Al generar |
| Frase de paso de la clave privada | Opcional |
| Clave PEM: publica para encapsular y verificar, privada para desencapsular y firmar | - |
| Mensaje | Firmar y verificar |
| Contexto ML-DSA | Opcional, hasta 255 bytes |
| Texto cifrado (desencapsular) o firma (verificar) en Base64 | - |

#### Ejemplo

Par ML-KEM-768 en PEM.

![Claves Poscuanticas (ML-KEM / ML-DSA) en funcionamiento](../static/img/documentacion/criptografia/claves-poscuanticas.webp)

#### Casos de uso

- Probar un intercambio de claves poscuantico antes de llevarlo a una aplicacion
- Crear claves ML-KEM o ML-DSA para OpenSSL 3.5 o un laboratorio de migracion PQC
- Firmar un mensaje y verificarlo con la clave publica del firmante

> **Ten en cuenta:** ML-KEM sirve para acordar secretos y ML-DSA para firmar: no son intercambiables.

<a id="criptografia-cifrados-clasicos"></a>

### Cifrados Clasicos (CTF)

Cifra y descifra con los cifrados clasicos habituales en retos CTF. La fuerza bruta prueba los 25 desplazamientos de Cesar o las 255 claves de XOR de un byte y ordena los resultados por su parecido a un texto en castellano o ingles. XOR trabaja en hexadecimal.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | Obligatorio |
| Algoritmo | Opciones: `cesar`, `rot13`, `rot47`, `atbash`, `vigenere`, `xor` |
| Accion | Opciones: `cifrar`, `descifrar`, `fuerza-bruta` |
| Clave | Desplazamiento, palabra o hex como 0x41 |

#### Ejemplo

Fuerza bruta sobre un texto cifrado con Cesar. Las soluciones mas parecidas a un texto real salen primero.

![Cifrados Clasicos (CTF) en funcionamiento](../static/img/documentacion/criptografia/cifrados-clasicos.webp)

#### Casos de uso

- Resolver retos de criptografia en un CTF
- Desofuscar cadenas de malware cifradas con XOR de un byte
- Ensenar por que los cifrados clasicos no son seguros

> **Ten en cuenta:** Son cifrados historicos sin seguridad real: usalos solo para aprender o para retos CTF.

<a id="osint"></a>

## OSINT

WHOIS, DNS, geolocalizacion, subdominios.

<a id="osint-whois"></a>

### WHOIS

Consulta el registro publico de un dominio: registrador, fechas de alta y caducidad, servidores de nombres y estado.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Registro publico de example.com.

![WHOIS en funcionamiento](../static/img/documentacion/osint/whois.webp)

#### Casos de uso

- Saber cuando caduca un dominio
- Investigar quien esta detras de un dominio sospechoso
- Verificar los datos de tu propio dominio

> **Ten en cuenta:** Muchos registradores ocultan los datos del titular por privacidad. Es normal que falten el nombre y el email.

<a id="osint-dns-lookup"></a>

### DNS Lookup

Consulta los registros DNS de un dominio (A, AAAA, MX, TXT, NS, CNAME y otros).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | - |
| Tipo de registro | Opciones: `A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA` |

#### Ejemplo

Servidores de correo (registros MX) de github.com.

![DNS Lookup en funcionamiento](../static/img/documentacion/osint/dns-lookup.webp)

#### Casos de uso

- Comprobar a donde apunta un dominio
- Revisar los servidores de correo de un dominio
- Verificar registros TXT de validacion

<a id="osint-reverse-dns"></a>

### Reverse DNS

Busca el nombre de host asociado a una IP (registro PTR).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Direccion IP | Obligatorio |

#### Ejemplo

La IP 8.8.8.8 corresponde a un resolver publico de Google.

![Reverse DNS en funcionamiento](../static/img/documentacion/osint/reverse-dns.webp)

#### Casos de uso

- Identificar a quien pertenece una IP de tus logs
- Verificar la configuracion de un servidor de correo
- Descubrir hosts dentro de un rango

> **Ten en cuenta:** El PTR lo configura el dueno de la IP: puede faltar o no corresponder con el dominio que la usa.

<a id="osint-geolocalizacion"></a>

### Geolocalizacion IP

Consulta un servicio de geolocalizacion para obtener la ubicacion aproximada de una IP: pais, region, ciudad, coordenadas y proveedor.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Direccion IP | Obligatorio |

#### Ejemplo

Ubicacion aproximada y proveedor de 8.8.8.8.

![Geolocalizacion IP en funcionamiento](../static/img/documentacion/osint/geolocalizacion.webp)

#### Casos de uso

- Saber desde donde se conecta una IP de tus logs
- Detectar accesos desde paises inesperados
- Enriquecer informes de incidentes

> **Ten en cuenta:** La posicion es la del bloque de direcciones del operador, no la de una persona. En redes moviles o con VPN puede estar a cientos de kilometros.

<a id="osint-spf"></a>

### Comprobar SPF

Consulta el registro SPF de un dominio, que dice que servidores estan autorizados a enviar correo en su nombre.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio |

#### Ejemplo

Registro SPF publicado por github.com.

![Comprobar SPF en funcionamiento](../static/img/documentacion/osint/spf.webp)

#### Casos de uso

- Configurar el envio de correo de un dominio
- Diagnosticar correos rechazados
- Detectar dominios faciles de suplantar

> **Ten en cuenta:** El final del registro indica la politica: -all rechaza lo no autorizado y ~all solo lo marca.

<a id="osint-dkim"></a>

### Comprobar DKIM

Consulta si un dominio publica la clave DKIM de un selector, la que usan los servidores para verificar que sus correos estan firmados.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | - |
| Selector | Por defecto 'default' |

#### Ejemplo

Clave del selector google en github.com.

![Comprobar DKIM en funcionamiento](../static/img/documentacion/osint/dkim.webp)

#### Casos de uso

- Configurar correctamente el correo de un dominio
- Diagnosticar correos que acaban en spam
- Auditar la proteccion contra suplantacion

> **Ten en cuenta:** El selector no se puede adivinar siempre: miralo en la etiqueta s= de la cabecera DKIM-Signature de un correo del dominio.

<a id="osint-dmarc"></a>

### Comprobar DMARC

Consulta la politica DMARC de un dominio: que deben hacer los receptores con los correos que fallan SPF o DKIM y a quien enviar los informes.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio |

#### Ejemplo

Politica DMARC de github.com.

![Comprobar DMARC en funcionamiento](../static/img/documentacion/osint/dmarc.webp)

#### Casos de uso

- Comprobar si un dominio se puede suplantar facilmente
- Revisar la configuracion antes de endurecer la politica
- Auditorias de seguridad del correo

> **Ten en cuenta:** p=none solo vigila, p=quarantine manda a spam y p=reject rechaza.

<a id="osint-asn-lookup"></a>

### ASN Lookup

Indica a que sistema autonomo (ASN) pertenece una IP, es decir, que operador o empresa gestiona ese bloque de direcciones.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Direccion IP | Obligatorio |

#### Ejemplo

Sistema autonomo al que pertenece 1.1.1.1.

![ASN Lookup en funcionamiento](../static/img/documentacion/osint/asn-lookup.webp)

#### Casos de uso

- Identificar el proveedor detras de una IP sospechosa
- Agrupar ataques por red de origen
- Mapear la infraestructura de una organizacion

<a id="osint-cloudflare-ip"></a>

### Comprobar IP Cloudflare

Comprueba si una IP pertenece a los rangos publicados por Cloudflare, es decir, si es un proxy suyo y no el servidor real.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Direccion IP | Obligatorio |

#### Ejemplo

104.16.132.229 pertenece a un rango de Cloudflare.

![Comprobar IP Cloudflare en funcionamiento](../static/img/documentacion/osint/cloudflare-ip.webp)

#### Casos de uso

- Saber si una web se esconde detras de Cloudflare
- Interpretar logs donde aparecen IPs de Cloudflare
- Configurar listas blancas de origen

<a id="osint-subdominios"></a>

### Buscar Subdominios

Busca subdominios de un dominio en los registros publicos de Certificate Transparency (crt.sh), sin enviar trafico al objetivo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Subdominios de example.com vistos en certificados publicos.

![Buscar Subdominios en funcionamiento](../static/img/documentacion/osint/subdominios.webp)

#### Casos de uso

- Descubrir la superficie de ataque de una organizacion
- Encontrar servicios olvidados o expuestos
- Inventariar tus propios dominios

> **Ten en cuenta:** crt.sh es un servicio externo que a veces tarda o no responde: si falla, repite la consulta mas tarde.

<a id="osint-dns-propagation"></a>

### DNS Propagation

Pregunta el mismo registro DNS a varios resolvers publicos para ver si un cambio reciente ya se ha propagado.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | - |
| Tipo de registro | Opciones: `A`, `AAAA`, `MX`, `TXT`, `NS`, `CNAME`, `SOA` |

#### Ejemplo

Registro A de example.com segun varios resolvers publicos.

![DNS Propagation en funcionamiento](../static/img/documentacion/osint/dns-propagation.webp)

#### Casos de uso

- Saber si un cambio de DNS ya es visible
- Diagnosticar respuestas distintas segun el resolver
- Planificar una migracion de servidor

> **Ten en cuenta:** Los servicios con CDN devuelven IPs distintas segun la zona: una diferencia no siempre es un cambio sin propagar.

<a id="osint-buscar-usuario"></a>

### Buscar Usuario (Sherlock)

Comprueba en cientos de redes sociales y webs si existe un perfil con un nombre de usuario, usando la lista de sitios del proyecto Sherlock.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Nombre de usuario | Ejemplo: `torvalds` |
| Sitios | Opciones: `populares`, `todos`, `todos+nsfw`. Populares: unos 80, rapido; todos: mas de 400, tarda medio minuto |

#### Ejemplo

Busqueda de octocat, la mascota de GitHub, en los sitios populares.

![Buscar Usuario (Sherlock) en funcionamiento](../static/img/documentacion/osint/buscar-usuario.webp)

#### Casos de uso

- Investigar la huella digital de una persona
- Comprobar si tu usuario esta libre en otros sitios
- Detectar suplantaciones de tu marca

> **Ten en cuenta:** Que exista un perfil con ese nombre no prueba que sea de la misma persona. Limitada a pocas consultas por minuto.

<a id="osint-comprobar-email"></a>

### Comprobar Email (Holehe)

Comprueba en que servicios hay una cuenta registrada con un email, usando los modulos de holehe y sin que el titular reciba ningun aviso.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Email | Obligatorio. Ejemplo: `usuario@example.com` |

#### Ejemplo

Servicios consultados para una direccion de ejemplo.

![Comprobar Email (Holehe) en funcionamiento](../static/img/documentacion/osint/comprobar-email.webp)

#### Casos de uso

- Investigar la huella digital de una direccion
- Saber en que sitios usaste tu correo
- Verificar la identidad en una investigacion OSINT

> **Ten en cuenta:** Uso responsable: consulta solo direcciones propias o con autorizacion. Algunos servicios limitan las consultas y aparecen sin resultado.

<a id="osint-cabeceras-http"></a>

### Analizar Cabeceras HTTP

Hace una peticion a la web y muestra las cabeceras de respuesta, la cadena de redirecciones, las cookies, las tecnologias detectadas y las cabeceras de seguridad que faltan.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL | Obligatorio. Ejemplo: `https://example.com` |

#### Ejemplo

Respuesta de https://example.com con las cabeceras de seguridad que le faltan.

![Analizar Cabeceras HTTP en funcionamiento](../static/img/documentacion/osint/cabeceras-http.webp)

#### Casos de uso

- Auditar la configuracion de seguridad de una web
- Saber que servidor o framework usa un sitio
- Depurar redirecciones y cookies

<a id="osint-escaner-puertos"></a>

### Escaner de Puertos

Intenta conectar por TCP a los puertos mas habituales de un host, o a los que indiques, y muestra cuales estan abiertos.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Ejemplo: `192.168.1.1` |
| Puertos | Vacio: 48 habituales; o 22,80,8000-8100; maximo 1024 |

#### Ejemplo

Puertos abiertos en scanme.sh, un servidor de ProjectDiscovery pensado para probar escaneres.

![Escaner de Puertos en funcionamiento](../static/img/documentacion/osint/escaner-puertos.webp)

#### Casos de uso

- Comprobar que servicios expone un servidor propio
- Verificar reglas de firewall
- Detectar servicios olvidados en tu red

> **Ten en cuenta:** Escanea solo equipos propios o con permiso escrito.

<a id="osint-transferencia-zona"></a>

### Transferencia de Zona DNS (AXFR)

Pide la zona DNS completa (AXFR) a cada servidor de nombres del dominio. Si alguno la entrega, esta mal configurado y expone todos sus registros.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio. Ejemplo: `zonetransfer.me` |

#### Ejemplo

zonetransfer.me es un dominio de practicas que entrega su zona a proposito.

![Transferencia de Zona DNS (AXFR) en funcionamiento](../static/img/documentacion/osint/transferencia-zona.webp)

#### Casos de uso

- Auditar la configuracion de tus servidores DNS
- Comprobar una vulnerabilidad clasica en un pentest
- Descubrir todos los hosts de un dominio vulnerable

> **Ten en cuenta:** Lo normal en un dominio bien configurado es que todos los servidores rechacen la transferencia.

<a id="osint-wayback"></a>

### Wayback Machine

Consulta en archive.org las capturas historicas de una URL: la primera, las ultimas y los anos en los que hay copias.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Capturas historicas de example.com en archive.org.

![Wayback Machine en funcionamiento](../static/img/documentacion/osint/wayback.webp)

#### Casos de uso

- Ver como era una web en el pasado
- Recuperar contenido que ya se ha borrado
- Investigar la historia de un dominio

> **Ten en cuenta:** Depende de archive.org, que a veces responde despacio.

<a id="osint-extraer-datos-web"></a>

### Extraer Datos de una Pagina

Analiza una pagina y extrae emails, telefonos, perfiles en redes sociales, dominios enlazados, scripts externos y comentarios HTML.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL | Obligatorio. Ejemplo: `https://example.com` |

#### Ejemplo

Datos publicos encontrados en la portada de python.org, empezando por los comentarios HTML.

![Extraer Datos de una Pagina en funcionamiento](../static/img/documentacion/osint/extraer-datos-web.webp)

#### Casos de uso

- Recopilar contactos de una organizacion
- Encontrar dependencias externas de una web
- Descubrir comentarios con informacion sensible

> **Ten en cuenta:** Solo analiza el HTML que entrega el servidor: lo que la pagina carga despues con JavaScript no aparece.

<a id="osint-robots-sitemap"></a>

### robots.txt y Sitemap

Lee el robots.txt de un sitio, con las rutas que pide no indexar, y las URLs que publica en su sitemap.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Sitio | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Rutas y sitemap que publica python.org.

![robots.txt y Sitemap en funcionamiento](../static/img/documentacion/osint/robots-sitemap.webp)

#### Casos de uso

- Descubrir rutas que el sitio prefiere ocultar
- Revisar el SEO de una web
- Listar todas las paginas publicas de un sitio

> **Ten en cuenta:** robots.txt es una peticion a los buscadores, no una proteccion: las rutas que enumera siguen siendo accesibles.

<a id="osint-cabeceras-correo"></a>

### Analizar Cabeceras de Correo

Lee las cabeceras de un correo (un .eml o las copiadas desde 'ver original') y muestra el camino de servidores con sus retrasos, la IP publica de origen, los resultados de SPF, DKIM y DMARC y quien firma el mensaje. Avisa de las incoherencias tipicas del phishing: Return-Path o Reply-To de otro dominio, firma DKIM ajena o fallos de autenticacion. No hace consultas de red.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo .eml | - |
| O pega aqui las cabeceras | - |

#### Ejemplo

Un mensaje que dice venir de un banco, pero falla SPF y DMARC y pide responder a otro dominio.

![Analizar Cabeceras de Correo en funcionamiento](../static/img/documentacion/osint/cabeceras-correo.webp)

#### Casos de uso

- Decidir si un correo sospechoso es phishing
- Averiguar desde que servidor o IP se envio un mensaje
- Depurar por que tus correos llegan a spam

> **Ten en cuenta:** Las cabeceras que anade tu propio servidor son fiables. Las anteriores al primer servidor de confianza las puede falsificar quien envia.

<a id="osint-certificado-tls"></a>

### Certificado TLS de un Host

Conecta al servidor, comprueba si un navegador confiaria en el (cadena y nombre) y muestra el certificado: emisor, caducidad y dias restantes, nombres alternativos, clave y huellas. Ademas prueba que versiones de TLS acepta y avisa de las obsoletas (1.0 y 1.1). Admite otros puertos, como 8443 o 993.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host | Obligatorio. Ejemplo: `example.com o example.com:8443` |
| Puerto | Ejemplo: `443` |

#### Ejemplo

Certificado y versiones de TLS de github.com.

![Certificado TLS de un Host en funcionamiento](../static/img/documentacion/osint/certificado-tls.webp)

#### Casos de uso

- Comprobar cuando caduca el certificado de tu web
- Detectar servidores que aun aceptan TLS 1.0
- Ver que nombres cubre un certificado y quien lo emitio

<a id="osint-contrasena-filtrada"></a>

### Contrasena Filtrada (Pwned Passwords)

Consulta la base de Have I Been Pwned con k-anonimato: solo se envian los 5 primeros caracteres del SHA-1 de la contrasena y la comparacion se hace en el servidor de WebsTools, con relleno para que ni la longitud de la respuesta delate nada. Indica cuantas veces aparece en filtraciones.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Contrasena | Obligatorio |

#### Ejemplo

Una contrasena muy comun aparece en numerosas filtraciones.

![Contrasena Filtrada (Pwned Passwords) en funcionamiento](../static/img/documentacion/osint/contrasena-filtrada.webp)

#### Casos de uso

- Comprobar si una contrasena que usas ya circula en filtraciones
- Validar contrasenas antes de permitirlas en un sistema
- Concienciar a usuarios sobre contrasenas reutilizadas

> **Ten en cuenta:** Si aparece aunque sea una vez, deja de usarla: los atacantes prueban primero esas listas.

<a id="osint-listas-negras"></a>

### Listas Negras (DNSBL)

Consulta una IPv4 en listas como Spamhaus ZEN, SpamCop, Barracuda o UCEPROTECT, y un dominio en Spamhaus DBL, SURBL y URIBL ademas de sus IPs. Muestra en cuales esta listado y el motivo que publica cada lista. Algunas listas rechazan consultas que llegan por resolvers publicos (8.8.8.8); se indica cuando pasa.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IPv4 o dominio | Obligatorio. Ejemplo: `203.0.113.5 o example.com` |

#### Ejemplo

Consulta de la IP 8.8.8.8 en las listas habituales.

![Listas Negras (DNSBL) en funcionamiento](../static/img/documentacion/osint/listas-negras.webp)

#### Casos de uso

- Averiguar por que tus correos rebotan o llegan a spam
- Revisar la reputacion de la IP de un servidor nuevo
- Valorar si una IP o un dominio de un incidente es conocido

> **Ten en cuenta:** Si una lista responde Query Refused, ha rechazado la consulta: no significa que el objetivo este listado. Para salir de una lista, corrige primero la causa y solicita la baja en la web de esa lista.

<a id="osint-typosquatting"></a>

### Detector de Typosquatting

Crea variantes de un dominio como las que usan los atacantes (letras omitidas, repetidas o cambiadas, teclas vecinas, homoglifos como 0 por o, guiones y otras extensiones) y comprueba cuales resuelven y cuales tienen MX, que es la senal de que pueden enviar o recibir correo de phishing.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Variantes registradas de example.com. Las que tienen MX pueden enviar y recibir correo.

![Detector de Typosquatting en funcionamiento](../static/img/documentacion/osint/typosquatting.webp)

#### Casos de uso

- Vigilar dominios que imitan al de tu empresa
- Preparar una lista de bloqueo de dominios de phishing
- Decidir que variantes conviene registrar para protegerte

> **Ten en cuenta:** Una variante registrada no siempre es maliciosa: puede ser del propio dueno o de una empresa distinta.

<a id="osint-politicas-dominio"></a>

### Politicas de Seguridad del Dominio

Comprueba las politicas de seguridad que publica un dominio: que autoridades pueden emitir sus certificados (CAA), si su DNS esta firmado (DNSSEC), si exige TLS al recibir correo (MTA-STS y TLS-RPT), su logotipo verificado (BIMI) y su contacto de seguridad (security.txt) con su caducidad. Da una puntuacion de cuantas tiene.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Dominio | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Politicas que publica github.com y su puntuacion.

![Politicas de Seguridad del Dominio en funcionamiento](../static/img/documentacion/osint/politicas-dominio.webp)

#### Casos de uso

- Auditar la configuracion de tu propio dominio
- Encontrar a quien avisar de una vulnerabilidad (security.txt)
- Comparar la madurez de seguridad de varios proveedores

<a id="osint-buscar-cve"></a>

### Buscador de CVE

Busca un CVE en la NVD y muestra su descripcion, puntuacion CVSS, versiones afectadas y referencias, la probabilidad de que se explote en los proximos 30 dias (EPSS) y si la CISA confirma que ya se esta explotando (KEV). Con el nombre de un producto lista sus vulnerabilidades mas recientes.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| CVE o producto | Obligatorio. Hasta 5 CVE, tambien dentro de un texto, o el nombre de un producto. Ejemplo: `CVE-2021-44228` u `OpenSSH 8.2` |

#### Como se calcula la prioridad

| Prioridad | Cuando |
| --- | --- |
| Urgente | Esta en el catalogo KEV de la CISA: hay ataques confirmados |
| Alta | EPSS del 10 % o mas, o CVSS de 9 o mas |
| Media | CVSS entre 7 y 8,9 |
| Normal | El resto de las puntuadas |

CVSS mide lo grave que seria un ataque; EPSS, lo probable que es que ocurra en los proximos 30 dias. Un CVSS alto con un EPSS bajo suele poder esperar.

#### Ejemplo

Ficha de Log4Shell (CVE-2021-44228): gravedad maxima, probabilidad de explotacion cercana al 100 % y presente en el catalogo de vulnerabilidades explotadas.

![Buscador de CVE en funcionamiento](../static/img/documentacion/osint/buscar-cve.webp)

#### Casos de uso

- Decidir que parches aplicar primero
- Comprobar si te afecta una vulnerabilidad que sale en las noticias
- Ver los fallos conocidos de la version que anuncia un servicio

> **Ten en cuenta:** La busqueda por producto encuentra palabras en la descripcion: comprueba en la ficha si tu version esta afectada. La NVD admite pocas consultas seguidas (5 cada 30 segundos por servidor); si las agotas, espera un momento. Los CVE recien publicados pueden no tener puntuacion.

<a id="osint-reputacion"></a>

### Reputacion de Hash, IP o Dominio

Pregunta a VirusTotal cuantos antivirus detectan un hash, una IP o un dominio y, para las IPs, a AbuseIPDB cuantas veces se ha denunciado. Solo se envia el dato que escribes, nunca un archivo. Necesita tu propia clave de API, gratuita en los dos servicios.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Hash, IP o dominio | Obligatorio. MD5, SHA1 o SHA256; IP publica; o dominio |
| Clave de VirusTotal | Vacia usa la del servidor, si la hay |
| Clave de AbuseIPDB | Solo para IPs. Vacia usa la del servidor, si la hay |

#### Conseguir las claves

- **VirusTotal**: crea una cuenta en virustotal.com y copia la clave de tu perfil, en API key.
- **AbuseIPDB**: crea una cuenta en abuseipdb.com y genera una clave en Account > API.

El navegador no guarda las claves. Para no escribirlas cada vez, el administrador puede ponerlas en el `.env` del servidor (`VIRUSTOTAL_API_KEY` y `ABUSEIPDB_API_KEY`) y reiniciar; entonces cualquiera que use la aplicacion consulta con esa cuota, sin ver la clave.

#### Como se decide el veredicto

- **Malicioso**: lo detectan 5 motores o mas, o AbuseIPDB le da una confianza de abuso del 75 % o mas.
- **Sospechoso**: lo detecta algun motor, o la confianza de abuso es del 25 % o mas.
- **Sin detecciones** o **desconocido**: nadie lo senala, o ningun servicio lo conoce.

#### Ejemplo

Hash del archivo de prueba EICAR: lo detectan casi todos los motores. La captura usa datos de ejemplo.

![Reputacion de Hash, IP o Dominio en funcionamiento](../static/img/documentacion/osint/reputacion.webp)

#### Casos de uso

- Saber si un archivo descargado es malware a partir de su SHA256
- Comprobar una IP que aparece en los logs de tu servidor
- Valorar un dominio que llega en un correo sospechoso

> **Ten en cuenta:** Que un hash sea desconocido no significa que el archivo sea seguro. Solo se envia el dato que escribes, nunca un archivo. Para calcular el hash usa Generar Hashes. Las cuentas gratuitas tienen un limite de consultas y no permiten uso comercial.

<a id="redes"></a>

## Redes

Subredes, CIDR, validacion IP, direcciones MAC.

<a id="redes-ip-decimal"></a>

### Conversor IP ↔ Decimal

Convierte una IPv4 en su numero entero equivalente y al reves.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IP | Ejemplo: `192.168.1.1` |
| Decimal | Ejemplo: `3232235777` |

#### Ejemplo

192.168.1.1 expresada como numero entero.

![Conversor IP ↔ Decimal en funcionamiento](../static/img/documentacion/redes/ip-decimal.webp)

#### Casos de uso

- Guardar IPs como numeros en una base de datos
- Entender URLs con IP en formato decimal
- Calcular rangos de forma numerica

> **Ten en cuenta:** Rellena solo uno de los dos campos, segun el sentido de la conversion.

<a id="redes-cidr"></a>

### Conversor CIDR

Obtiene de un CIDR la direccion de red, la mascara y la direccion de broadcast.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| CIDR | Obligatorio. Ejemplo: `192.168.1.0/24` |

#### Ejemplo

Red, mascara y broadcast de 192.168.10.0/26.

![Conversor CIDR en funcionamiento](../static/img/documentacion/redes/cidr.webp)

#### Casos de uso

- Configurar interfaces y rutas
- Revisar reglas de firewall
- Interpretar rangos de IP de documentacion

<a id="redes-subredes"></a>

### Calculadora de Subredes

A partir de una red en notacion CIDR calcula el primer y el ultimo host utilizables y cuantos equipos caben en ella.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| CIDR | Obligatorio. Ejemplo: `192.168.1.0/24` |

#### Ejemplo

Hosts utilizables de 10.20.0.0/22.

![Calculadora de Subredes en funcionamiento](../static/img/documentacion/redes/subredes.webp)

#### Casos de uso

- Planificar el direccionamiento de una red
- Asignar rangos de DHCP
- Repasar ejercicios de subnetting

<a id="redes-validar-ip"></a>

### Validar IPv4/IPv6

Comprueba si una direccion es una IP valida e indica si es IPv4 o IPv6 y si pertenece a un rango privado.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Direccion IP | Obligatorio |

#### Ejemplo

Una IPv6 abreviada: es valida y pertenece a un rango reservado para documentacion.

![Validar IPv4/IPv6 en funcionamiento](../static/img/documentacion/redes/validar-ip.webp)

#### Casos de uso

- Validar entradas de formularios o configuraciones
- Depurar errores de parseo de IPs
- Limpiar listas de direcciones

<a id="redes-wildcard"></a>

### Calculadora Wildcard

Calcula la mascara wildcard (la inversa de la mascara de red) de un CIDR.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| CIDR | Obligatorio. Ejemplo: `192.168.1.0/24` |

#### Ejemplo

Mascara inversa de 172.16.32.0/20, la que piden las ACL de Cisco y OSPF.

![Calculadora Wildcard en funcionamiento](../static/img/documentacion/redes/wildcard.webp)

#### Casos de uso

- Escribir ACL en routers Cisco
- Configurar areas OSPF
- Repasar para certificaciones de redes

<a id="redes-mac-aleatoria"></a>

### Generador de MAC Aleatorias

Genera una direccion MAC aleatoria unicast y administrada localmente, que no coincide con ningun fabricante real.

#### Datos que pide

No necesita datos: pulsa **Ejecutar**.

#### Ejemplo

No tiene parametros: cada ejecucion da una MAC distinta.

![Generador de MAC Aleatorias en funcionamiento](../static/img/documentacion/redes/mac-aleatoria.webp)

#### Casos de uso

- Proteger tu privacidad en redes WiFi publicas
- Crear interfaces virtuales o contenedores
- Pruebas de red y de filtrado por MAC

<a id="redes-ipv4-ipv6"></a>

### Conversor IPv4 ↔ IPv6

Convierte una IPv4 a su forma IPv6 mapeada (::ffff:a.b.c.d) y extrae la IPv4 de una de esas direcciones.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IPv4 | Ejemplo: `192.168.1.1` |
| IPv6 | Ejemplo: `::ffff:192.168.1.1` |

#### Ejemplo

Forma IPv6 mapeada de 192.168.1.1.

![Conversor IPv4 ↔ IPv6 en funcionamiento](../static/img/documentacion/redes/ipv4-ipv6.webp)

#### Casos de uso

- Interpretar logs de servidores en modo dual-stack
- Configurar reglas de firewall que mezclan IPv4 e IPv6
- Depurar aplicaciones que ven IPs mapeadas

> **Ten en cuenta:** Rellena solo uno de los dos campos, segun el sentido de la conversion.

<a id="redes-wake-on-lan"></a>

### Wake-on-LAN

Envia por UDP el paquete magico de Wake-on-LAN (6 bytes FF y 16 veces la MAC) a la direccion de broadcast. El equipo debe tener WoL activado en la BIOS y en la tarjeta de red. Solo funciona con WebsTools instalado con systemd: en Docker el broadcast no sale de la red del contenedor.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| MAC del equipo | Obligatorio. Ejemplo: `AA:BB:CC:DD:EE:FF` |
| Broadcast | Ejemplo: `192.168.1.255` |
| Puerto UDP | Ejemplo: `9` |

#### Ejemplo

Paquete magico enviado al broadcast de una red de ejemplo.

![Wake-on-LAN en funcionamiento](../static/img/documentacion/redes/wake-on-lan.webp)

#### Casos de uso

- Encender un servidor o un NAS de casa sin ir hasta el
- Arrancar un PC de la oficina antes de conectarte por escritorio remoto
- Comprobar si WoL esta bien configurado en un equipo

> **Ten en cuenta:** WoL no confirma la recepcion: que el envio sea correcto no garantiza que el equipo arranque. Requiere la instalacion con install.sh.

<a id="redes-fabricante-mac"></a>

### Fabricante por MAC

Busca el prefijo de cada MAC en la base OUI del IEEE (MA-L, MA-M y MA-S), embebida y sin conexion, e indica si es multicast o administrada localmente (aleatoria o virtual).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| MAC, una por linea | Obligatorio. Ejemplo: `00:1A:2B:3C:4D:5E` |

#### Ejemplo

Tres MAC a la vez: dos con fabricante conocido y una administrada localmente.

![Fabricante por MAC en funcionamiento](../static/img/documentacion/redes/fabricante-mac.webp)

#### Casos de uso

- Identificar dispositivos desconocidos en la tabla ARP o en el DHCP
- Detectar MAC aleatorias de moviles o maquinas virtuales
- Revisar un inventario de red

> **Ten en cuenta:** Los moviles actuales usan MAC aleatorias por red. Aparecen como administradas localmente y sin fabricante.

<a id="redes-vlsm"></a>

### Calculadora VLSM

Asigna a cada subred el bloque mas pequeno en el que caben sus hosts, de mayor a menor para no fragmentar la red, y muestra mascara, rango de hosts, broadcast, desperdicio y espacio libre.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Red base | Obligatorio. Ejemplo: `192.168.1.0/24` |
| Subredes, una por linea: nombre: hosts | Obligatorio. Ejemplo: `Ventas: 50` |

#### Ejemplo

Reparto de 192.168.1.0/24 entre tres departamentos y un enlace.

![Calculadora VLSM en funcionamiento](../static/img/documentacion/redes/vlsm.webp)

#### Casos de uso

- Planificar VLAN de departamentos con tamanos distintos
- Aprovechar al maximo un rango de direcciones escaso
- Resolver ejercicios de subnetting VLSM

> **Ten en cuenta:** Indica los hosts reales: la herramienta ya reserva las direcciones de red y broadcast.

<a id="redes-agregar-cidr"></a>

### Agregar CIDRs

Elimina duplicados y bloques contenidos en otros y junta los contiguos (supernetting). Admite IPv4 e IPv6, IPs sueltas, CIDRs y rangos inicio-fin.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IPs, CIDRs o rangos, una por linea | Obligatorio. Ejemplo: `10.0.0.0/25` |

#### Ejemplo

Cuatro entradas que se resumen en menos bloques.

![Agregar CIDRs en funcionamiento](../static/img/documentacion/redes/agregar-cidr.webp)

#### Casos de uso

- Simplificar una lista de bloqueo del firewall
- Resumir rutas antes de anunciarlas
- Convertir rangos inicio-fin en CIDRs

<a id="redes-ip-en-rangos"></a>

### IP en Lista de Rangos

Para cada IP indica si pertenece a alguno de los rangos (IPs, CIDRs o rangos inicio-fin) y a cuales, por ejemplo para cruzar IPs de un log con una lista de redes.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IPs a comprobar, una por linea | Obligatorio |
| Rangos, uno por linea | Obligatorio. Ejemplo: `10.0.0.0/8` |

#### Ejemplo

Se cruzan tres IPs con dos redes internas.

![IP en Lista de Rangos en funcionamiento](../static/img/documentacion/redes/ip-en-rangos.webp)

#### Casos de uso

- Ver si las IPs de un log pertenecen a una lista de bloqueo
- Comprobar si un cliente esta en las redes permitidas
- Cruzar IPs con los rangos de un proveedor cloud

<a id="redes-ping"></a>

### Ping

Envia pings ICMP desde el servidor de WebsTools y muestra si el destino responde, la perdida de paquetes y la latencia minima, media y maxima. Las IPs publicas se pueden sondear libremente; las de la red interna solo con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Obligatorio. Ejemplo: `example.com` |
| Paquetes | 1-10. Por defecto: `4` |

#### Ejemplo

Cuatro pings a example.com desde el servidor.

![Ping en funcionamiento](../static/img/documentacion/redes/ping.webp)

#### Casos de uso

- Comprobar si un servidor o un equipo de la LAN esta encendido
- Medir la latencia hacia un servicio desde el servidor
- Distinguir un fallo de red de un fallo de la aplicacion

> **Ten en cuenta:** Muchos equipos descartan ICMP: que no responda no significa que este apagado.

<a id="redes-traceroute"></a>

### Traceroute

Lista los routers por los que pasa el trafico desde el servidor hasta el destino, con la latencia de cada salto, para localizar donde se corta o se ralentiza la conexion. Las IPs internas solo con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Obligatorio. Ejemplo: `example.com` |
| Saltos maximos | 1-30. Por defecto: `20` |

#### Ejemplo

Ruta hasta example.com con la latencia de cada salto. La captura usa datos de ejemplo.

![Traceroute en funcionamiento](../static/img/documentacion/redes/traceroute.webp)

#### Casos de uso

- Localizar en que punto se pierde la conexion con un servicio
- Ver por que proveedores pasa el trafico
- Detectar saltos con latencia anormal

> **Ten en cuenta:** Un salto sin respuesta es normal si los siguientes contestan: ese router no responde a los sondeos.

<a id="redes-barrido-lan"></a>

### Barrido de la LAN

Hace ping a cada direccion de una red privada (como mucho una /24) y, opcionalmente, prueba puertos habituales para encontrar equipos que no contestan al ping. Muestra nombre, latencia y puertos abiertos, y la MAC y el fabricante si WebsTools esta instalado con systemd en la propia LAN. Solo funciona con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Red | Obligatorio. Ejemplo: `192.168.1.0/24` |
| Modo | Opciones: `icmp`, `icmp+tcp` |

#### Ejemplo

Equipos activos de una red domestica, con sus puertos abiertos y su fabricante. La captura usa datos de ejemplo.

![Barrido de la LAN en funcionamiento](../static/img/documentacion/redes/barrido-lan.webp)

#### Casos de uso

- Inventariar los dispositivos conectados a tu red
- Encontrar la IP de una impresora, una camara o una Raspberry Pi
- Detectar equipos desconocidos en la LAN

> **Ten en cuenta:** Solo con la sesion de Ajustes iniciada. La MAC y el fabricante solo aparecen si WebsTools esta instalado con install.sh en la propia LAN.

<a id="redes-banner-servicios"></a>

### Banner de Servicios

Conecta desde el servidor a uno o varios puertos TCP (hasta 20), lee lo que el servicio envia al conectar y, si no dice nada, le hace una peticion HTTP HEAD. Reconoce SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL/MariaDB, Redis y VNC y muestra el banner completo. Las IPs internas solo con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Obligatorio. Ejemplo: `example.com` |
| Puertos | Obligatorio. Ejemplo: `21,22,25,80; maximo 20` |

#### Ejemplo

Software que anuncian los puertos 22 y 80 de scanme.sh.

![Banner de Servicios en funcionamiento](../static/img/documentacion/redes/banner-servicios.webp)

#### Casos de uso

- Comprobar que version de OpenSSH o de servidor de correo expone un equipo
- Identificar que hay detras de un puerto abierto desconocido
- Verificar que un servicio no anuncia su version al publico

> **Ten en cuenta:** Un banner se puede falsear u ocultar: tomalo como una pista. Las IPs internas exigen la sesion de Ajustes.

<a id="redes-huella-ttl"></a>

### Huella de SO por TTL

Hace ping desde el servidor y, a partir del TTL de las respuestas, deduce el TTL inicial (64, 128 o 255), los saltos recorridos y la familia de sistema que suele usarlo: Linux/macOS, Windows o equipo de red. Es orientativo. Las IPs internas solo con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Obligatorio. Ejemplo: `example.com` |

#### Ejemplo

Estimacion del sistema de example.com a partir del TTL.

![Huella de SO por TTL en funcionamiento](../static/img/documentacion/redes/huella-ttl.webp)

#### Casos de uso

- Saber de un vistazo si un equipo es Windows o Linux
- Distinguir un router de un servidor en un rango
- Estimar a cuantos saltos esta un host

> **Ten en cuenta:** Es orientativo: el TTL inicial se puede cambiar y un balanceador puede responder en lugar del servidor.

<a id="redes-nmap"></a>

### Escaner nmap

Ejecuta nmap en el servidor con perfiles fijos de escaneo TCP connect (sin root): los 100 puertos mas habituales, con deteccion de version, los 1000 mas habituales o los puertos que indiques. Muestra servicio, producto, version y las pistas de sistema operativo que da nmap. Las IPs internas solo con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Host o IP | Obligatorio. Ejemplo: `scanme.nmap.org` |
| Perfil | Opciones: `rapido`, `servicios`, `servicios-completo`, `puertos-indicados`. Por defecto: `servicios` |
| Puertos, solo con puertos-indicados | Ejemplo: `22,80,8000-8100; maximo 1024` |

#### Ejemplo

Los 100 puertos habituales de scanme.sh, el servidor de pruebas de ProjectDiscovery.

![Escaner nmap en funcionamiento](../static/img/documentacion/redes/nmap.webp)

#### Casos de uso

- Auditar que servicios y versiones expone un servidor propio
- Detectar software desactualizado antes de que lo haga otro
- Comprobar el efecto de un cambio en el firewall

> **Ten en cuenta:** Escanea solo equipos propios o con permiso escrito.

<a id="redes-descubrir-servicios"></a>

### Descubrir Servicios de la LAN

Envia una busqueda SSDP y una consulta mDNS a la red local y recoge durante unos segundos las respuestas: routers, impresoras, Chromecast, televisores, NAS, altavoces y demas dispositivos que se anuncian solos, con su nombre, los servicios que ofrecen y la URL de su descripcion UPnP. Solo funciona con la sesion de Ajustes iniciada y con WebsTools instalado en la propia LAN (en Docker el multicast no sale del contenedor).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Segundos escuchando | Obligatorio. 1-10. Por defecto: `3` |

#### Ejemplo

Dispositivos de una red domestica que se anuncian por SSDP y mDNS. La captura usa datos de ejemplo.

![Descubrir Servicios de la LAN en funcionamiento](../static/img/documentacion/redes/descubrir-servicios.webp)

#### Casos de uso

- Encontrar impresoras, NAS y dispositivos multimedia de la red
- Detectar routers con UPnP activo
- Ver que anuncian de si mismos los dispositivos IoT

> **Ten en cuenta:** Solo con la sesion de Ajustes iniciada. En Docker el multicast no sale del contenedor: requiere la instalacion con install.sh.

<a id="redes-nombre-netbios"></a>

### Nombres NetBIOS

Envia una consulta NBSTAT (UDP 137) a una IP privada o a todas las de una red privada (como mucho una /24) y muestra el nombre de cada equipo, su grupo de trabajo o dominio, si comparte archivos, el usuario si lo anuncia y la MAC con su fabricante. Solo funciona con la sesion de Ajustes iniciada.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| IP o red privada | Obligatorio. Ejemplo: `192.168.1.20 o 192.168.1.0/24` |
| Segundos esperando respuestas | 1-5. Por defecto: `2` |

#### Ejemplo

Equipos Windows y Samba de una red de ejemplo. La captura usa datos de ejemplo.

![Nombres NetBIOS en funcionamiento](../static/img/documentacion/redes/nombre-netbios.webp)

#### Casos de uso

- Poner nombre a las IPs de la LAN
- Encontrar equipos Windows y NAS con Samba
- Saber el grupo de trabajo o dominio de un equipo

> **Ten en cuenta:** Solo con la sesion de Ajustes iniciada. Los Windows recientes suelen tener NetBIOS desactivado y no contestan.

<a id="utilidades"></a>

## Utilidades

Conversores, generadores y herramientas varias.

<a id="utilidades-timestamp-fecha"></a>

### Conversor Timestamp ↔ Fecha

Convierte un timestamp Unix en una fecha legible ISO 8601 y una fecha en su timestamp.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Timestamp Unix | Segundos |
| Fecha ISO 8601 | Ejemplo: `2026-07-29T12:00:00` |

#### Ejemplo

El timestamp 1781000000 convertido a fecha.

![Conversor Timestamp ↔ Fecha en funcionamiento](../static/img/documentacion/utilidades/timestamp-fecha.webp)

#### Casos de uso

- Interpretar marcas de tiempo de logs
- Depurar campos de fecha en bases de datos o APIs
- Calcular el timestamp de una fecha concreta

> **Ten en cuenta:** Rellena solo uno de los dos campos. El timestamp va en segundos: si tiene 13 digitos esta en milisegundos, usa Conversor Unix Time.

<a id="utilidades-unix-time"></a>

### Conversor Unix Time

Convierte entre segundos y milisegundos Unix. Si lo dejas en blanco, usa la hora actual.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Valor | Vacio = ahora |
| Unidad del valor | Opciones: `segundos`, `milisegundos` |

#### Ejemplo

Un valor en milisegundos, como los que usa JavaScript, pasado a las demas formas.

![Conversor Unix Time en funcionamiento](../static/img/documentacion/utilidades/unix-time.webp)

#### Casos de uso

- Pasar timestamps de JavaScript (ms) a segundos
- Obtener la hora actual en formato Unix
- Corregir fechas desfasadas por mezclar unidades

<a id="utilidades-conversor-unidades"></a>

### Conversor de Unidades

Convierte valores entre unidades de longitud, peso, almacenamiento de datos y temperatura.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Categoria | Opciones: `longitud`, `peso`, `datos`, `temperatura` |
| Valor | - |
| Unidad origen | Ejemplo: `km, kg, gb, c` |
| Unidad destino | Ejemplo: `mi, lb, mb, f` |

#### Ejemplo

42,195 kilometros, la distancia de una maraton, en millas.

![Conversor de Unidades en funcionamiento](../static/img/documentacion/utilidades/conversor-unidades.webp)

#### Casos de uso

- Pasar de pulgadas a centimetros
- Convertir GB a GiB al dimensionar discos
- Cambiar de grados Celsius a Fahrenheit

> **Ten en cuenta:** Escribe los decimales con punto y las unidades con su abreviatura.

<a id="utilidades-generador-clave-api"></a>

### Generador de Claves API

Genera una clave API aleatoria con un generador criptograficamente seguro, lista para usar como secreto.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Longitud en bytes | 8-128, por defecto 32 |
| Formato | Opciones: `hex`, `base64`, `urlsafe` |

#### Ejemplo

Clave de 32 bytes en formato apto para URL.

![Generador de Claves API en funcionamiento](../static/img/documentacion/utilidades/generador-clave-api.webp)

#### Casos de uso

- Crear el token de un servicio propio
- Generar el SECRET_KEY de una aplicacion web
- Rotar credenciales comprometidas

<a id="utilidades-qr-generator"></a>

### QR Generator

Genera un codigo QR con el texto o la URL que indiques y lo descarga como PNG.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto o URL | Obligatorio |

#### Ejemplo

QR con un enlace. Se descarga como PNG y se previsualiza en la pagina.

![QR Generator en funcionamiento](../static/img/documentacion/utilidades/qr-generator.webp)

#### Casos de uso

- Compartir la URL de una web en un cartel
- Pasar un texto largo al movil
- Etiquetar equipos o inventario

<a id="utilidades-qr-reader"></a>

### QR Reader

Lee el contenido de todos los codigos QR que aparecen en una imagen.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Imagen con codigo QR | Obligatorio |

#### Ejemplo

Lectura de una imagen con un codigo QR.

![QR Reader en funcionamiento](../static/img/documentacion/utilidades/qr-reader.webp)

#### Casos de uso

- Ver a donde lleva un QR antes de abrirlo en el movil
- Extraer texto de capturas que contienen QR
- Analizar QR sospechosos (quishing)

> **Ten en cuenta:** Si no detecta nada, recorta la imagen alrededor del codigo o usa una con mas resolucion.

<a id="utilidades-lorem-ipsum"></a>

### Generador de Lorem Ipsum

Genera los parrafos de texto de relleno Lorem Ipsum que necesites.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Numero de parrafos | 1-20 |
| Frases por parrafo | 1-20 |

#### Ejemplo

Dos parrafos de tres frases.

![Generador de Lorem Ipsum en funcionamiento](../static/img/documentacion/utilidades/lorem-ipsum.webp)

#### Casos de uso

- Maquetar una web antes de tener los textos
- Rellenar prototipos y disenos
- Datos de prueba para formularios o bases de datos

<a id="utilidades-nombres-aleatorios"></a>

### Generador de Nombres Aleatorios

Genera nombres y apellidos ficticios aleatorios.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Cantidad | 1-50 |
| Genero | Opciones: `aleatorio`, `masculino`, `femenino` |

#### Ejemplo

Cinco nombres ficticios para rellenar datos de prueba.

![Generador de Nombres Aleatorios en funcionamiento](../static/img/documentacion/utilidades/nombres-aleatorios.webp)

#### Casos de uso

- Datos de prueba para bases de datos
- Personajes o usuarios de ejemplo en demos
- Anonimizar capturas de pantalla

<a id="utilidades-generador-user-agent"></a>

### Generador de User-Agent

Devuelve un User-Agent real de una lista seleccionada por navegador.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Navegador | Obligatorio. Opciones: `aleatorio`, `chrome`, `firefox`, `safari`, `edge` |

#### Ejemplo

User-Agent de Firefox.

![Generador de User-Agent en funcionamiento](../static/img/documentacion/utilidades/generador-user-agent.webp)

#### Casos de uso

- Probar como responde una web a distintos navegadores
- Configurar scripts de scraping o pruebas
- Simular visitas desde movil o escritorio

<a id="utilidades-probador-api"></a>

### Probador de API

Envia una clave API a un endpoint y muestra el codigo de estado y la respuesta, para saber si la clave es valida.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL del endpoint | Ejemplo: `https://api.example.com/v1/me` |
| Clave API | - |
| Clave secreta | Opcional, si el API la requiere |
| Donde enviar la clave | Opciones: `authorization-bearer`, `x-api-key`, `basica`, `query-param` |
| Metodo HTTP | Opciones: `GET`, `POST` |

#### Ejemplo

Una clave de prueba enviada como Bearer a httpbin.org, que la acepta.

![Probador de API en funcionamiento](../static/img/documentacion/utilidades/probador-api.webp)

#### Casos de uso

- Comprobar si una clave API sigue activa
- Verificar que una clave filtrada se ha revocado
- Depurar errores de autenticacion

> **Ten en cuenta:** La clave pasa por el servidor de WebsTools. El envio en lote, debajo del formulario, repite la peticion para comprobar limites de uso: hazlo solo con APIs propias o con permiso.

<a id="utilidades-cron"></a>

### Explicador de Cron

Interpreta los cinco campos de cron (o macros como @daily) con rangos, pasos, listas y nombres de mes o dia, los explica en castellano y calcula las proximas ejecuciones con la hora del servidor. Si la linea trae el comando, lo separa.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Linea de cron | Obligatorio. Ejemplo: `*/15 9-17 * * mon-fri` |
| Proximas ejecuciones | 1-50. Por defecto: `10` |

#### Ejemplo

El dia 1 de cada mes a las 3:30. La captura muestra los valores de cada campo y la explicacion; debajo siguen las cinco proximas ejecuciones.

![Explicador de Cron en funcionamiento](../static/img/documentacion/utilidades/cron.webp)

#### Casos de uso

- Comprobar que una tarea programada se ejecuta cuando crees
- Entender el crontab heredado de otro administrador
- Detectar expresiones que nunca se ejecutan

> **Ten en cuenta:** Las fechas usan la zona horaria del servidor.

<a id="utilidades-chmod"></a>

### Calculadora chmod

Convierte permisos de octal a simbolico y al reves, incluidos setuid, setgid y sticky bit, y da el comando chmod equivalente en ambas notaciones con el desglose por propietario, grupo y otros.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Permisos | Obligatorio. Ejemplo: `755 o rwxr-xr-x` |

#### Ejemplo

Permisos 750 desglosados por propietario, grupo y otros.

![Calculadora chmod en funcionamiento](../static/img/documentacion/utilidades/chmod.webp)

#### Casos de uso

- Saber que numero poner en chmod para unos permisos concretos
- Interpretar la salida de ls -l
- Revisar permisos peligrosos como 777 o setuid

<a id="utilidades-docker-run-compose"></a>

### docker run a Compose

Traduce las opciones habituales de docker run (puertos, volumenes, variables, red, reinicio, limites, capacidades, healthcheck...) a un docker-compose.yml. Las opciones sin equivalente directo se listan aparte para revisarlas a mano.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Comando docker run | Obligatorio. Ejemplo: `docker run -d --name web -p 8080:80 nginx` |
| Nombre del servicio | Vacio = el de --name o la imagen |

#### Ejemplo

Un docker run con puerto, volumen, variable y politica de reinicio, convertido a compose.

![docker run a Compose en funcionamiento](../static/img/documentacion/utilidades/docker-run-compose.webp)

#### Casos de uso

- Pasar a compose un contenedor que arrancaste a mano
- Convertir las instrucciones de docker run de un README
- Documentar un contenedor existente como codigo

<a id="utilidades-htpasswd"></a>

### Generador de .htpasswd

Genera la entrada de .htpasswd con hash bcrypt (el unico formato seguro que aceptan a la vez Apache, nginx y Caddy) y muestra como configurarlo en cada servidor. La contrasena no se guarda ni se registra.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Usuario | Obligatorio |
| Contrasena | Obligatorio |
| Coste bcrypt | 4-14. Por defecto: `10` |

#### Ejemplo

Entrada para el usuario ana y como usarla en cada servidor.

![Generador de .htpasswd en funcionamiento](../static/img/documentacion/utilidades/htpasswd.webp)

#### Casos de uso

- Proteger con contrasena un panel o un directorio web
- Anadir un usuario sin tener instalado apache2-utils
- Configurar basic_auth en Caddy

> **Ten en cuenta:** La autenticacion basica envia la contrasena en cada peticion: usala siempre con HTTPS.

<a id="utilidades-analizar-auth-log"></a>

### Analizador de auth.log

Cuenta los fallos de SSH por IP y por usuario, lista los accesos correctos y los comandos de sudo, y destaca las IPs que fallaron varias veces y despues consiguieron entrar (posible fuerza bruta con exito). Admite /var/log/auth.log y la salida de journalctl de sshd.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| auth.log | - |
| O pega aqui las lineas del log | - |

#### Ejemplo

203.0.113.45 insiste sin exito y 198.51.100.23 entra despues de varios fallos, que es lo que conviene revisar.

![Analizador de auth.log en funcionamiento](../static/img/documentacion/utilidades/analizar-auth-log.webp)

#### Casos de uso

- Ver quien esta intentando entrar por fuerza bruta en tu servidor
- Comprobar si algun ataque llego a tener exito
- Elegir que IPs bloquear o ajustar fail2ban

<a id="utilidades-analizar-log-web"></a>

### Analizador de Logs Web

Resume un log de acceso: IPs, rutas, estados y horas con mas peticiones. Senala los intentos de inyeccion SQL, XSS, salto de directorio, ejecucion de comandos y Log4Shell, la busqueda de archivos sensibles y paneles, las herramientas de escaneo y la posible fuerza bruta, y destaca los ataques que recibieron un 200. Admite los formatos common y combined y el JSON de Caddy.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| access.log | Sin comprimir. Suele estar en /var/log/nginx o /var/log/apache2 |
| O pega aqui las lineas del log | - |

#### Como leer el resultado

- **Avisos**: ataques que recibieron un 200, posible fuerza bruta (20 intentos o mas de una IP en la misma pagina de acceso) y busqueda de rutas (30 errores 404 o mas de una IP).
- **Ataques**: una fila por IP y tipo. Empieza por las que tienen algo en Aceptadas: son las peticiones a las que el servidor respondio 200.
- **Herramientas de escaneo**: programas como sqlmap, Nikto o Nuclei que se identifican en su User-Agent.

#### Ejemplo

203.0.113.45 prueba inyecciones y archivos sensibles, y el servidor le ha entregado /.env: es lo primero que hay que arreglar.

![Analizador de Logs Web en funcionamiento](../static/img/documentacion/utilidades/analizar-log-web.webp)

#### Casos de uso

- Ver quien esta atacando tu web y si algo le ha funcionado
- Encontrar los errores 404 y 5xx mas repetidos
- Elegir que IPs bloquear en el cortafuegos

> **Ten en cuenta:** Un 200 no confirma que el ataque funcionase: muchas webs responden 200 a todo. El log no guarda el cuerpo de las peticiones POST, asi que un ataque enviado ahi no se ve. Si hay un proxy delante, comprueba que el log guarda la IP del visitante y no la del proxy.

<a id="utilidades-auditar-configuracion"></a>

### Auditor de Configuraciones

Revisa un archivo de configuracion y lista sus fallos de seguridad por gravedad, con la linea o el servicio y como arreglarlo: acceso de root por SSH, algoritmos debiles, contenedores privilegiados, secretos escritos en el archivo, bases de datos publicadas, TLS obsoleto o alias de nginx explotables.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Tipo de archivo | Opciones: `Detectar automaticamente`, `sshd_config`, `Dockerfile`, `docker-compose`, `nginx` |
| Archivo de configuracion | - |
| O pega aqui su contenido | - |

#### Que revisa

| Archivo | Comprobaciones |
| --- | --- |
| `sshd_config` | Acceso de root y con contrasena, cuentas sin contrasena, algoritmos debiles, tuneles, registro y usuarios permitidos, tambien dentro de `Match` |
| `Dockerfile` | Imagen sin version, usuario root, secretos en `ENV` y `ARG`, scripts descargados sin verificar y permisos 777 |
| `docker-compose` | Contenedores privilegiados, `docker.sock`, carpetas del sistema, capacidades, secretos escritos y bases de datos publicadas |
| `nginx` | TLS y cifrados obsoletos, `alias` que deja salir de la carpeta, inyeccion con `$uri`, SSRF, listados, HTTP sin redirigir y cabeceras de seguridad |

#### Ejemplo

Un docker-compose.yml con problemas habituales: docker.sock montado, una contrasena escrita y MySQL publicado en toda la red.

![Auditor de Configuraciones en funcionamiento](../static/img/documentacion/utilidades/auditar-configuracion.webp)

#### Casos de uso

- Revisar un servidor antes de abrirlo a Internet
- Comprobar un docker-compose.yml copiado de una guia
- Repasar la configuracion despues de un cambio

> **Ten en cuenta:** Solo revisa el archivo que le das, no el servidor: que no encuentre nada no garantiza que este bien configurado. En SSH, la salida de `sudo sshd -T` incluye los valores por defecto y los archivos incluidos. No cierres tu sesion de SSH hasta comprobar que puedes abrir otra.

<a id="descargas"></a>

## Descargas

Video y audio, stream para VLC, archivos y paginas web.

<a id="descargas-descargador-video"></a>

### Descargador de Video/Audio

Descarga el video en MP4 o solo el audio en MP3 desde YouTube, Twitter/X, TikTok y otras webs compatibles.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL del video | - |
| Formato | Opciones: `mp4`, `mp3` |
| Calidad | Opciones: `mejor`, `1080p`, `720p`, `480p`, `360p`, `320kbps`, `192kbps`, `128kbps`. Video: resolucion, audio: bitrate |

#### Ejemplo

Descarga en MP4 a 360p de un video corto de YouTube. La captura usa datos de ejemplo.

![Descargador de Video/Audio en funcionamiento](../static/img/documentacion/descargas/descargador-video.webp)

#### Casos de uso

- Guardar un video para verlo sin conexion
- Extraer el audio de una charla o un podcast
- Archivar contenido como evidencia

> **Ten en cuenta:** Descarga solo contenido propio o cuya licencia lo permita. Para MP3 elige una calidad en kbps.

<a id="descargas-url-directa-video"></a>

### URL Directa de Video (VLC)

Te da una URL de WebsTools que emite el video con audio para abrirla en VLC (Medio > Abrir ubicacion de red), sin descargar el archivo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL del video | - |
| Calidad | Opciones: `mejor`, `1080p`, `720p`, `480p`, `360p`. Resolucion maxima |

#### Ejemplo

Enlace para pegar en VLC, en Medio > Abrir ubicacion de red.

![URL Directa de Video (VLC) en funcionamiento](../static/img/documentacion/descargas/url-directa-video.webp)

#### Casos de uso

- Ver un video en VLC o en la TV sin descargarlo
- Reproducir en otro dispositivo de la red
- Evitar anuncios o el reproductor de la web

> **Ten en cuenta:** El reproductor debe poder llegar al servidor de WebsTools. Cada stream ocupa un hilo mientras se reproduce.

<a id="descargas-internet-downloader"></a>

### Internet Downloader

Descarga un archivo desde una URL publica a traves del servidor. Solo admite http y https y bloquea las IPs privadas.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL | Obligatorio. Http:// o https:// |

#### Ejemplo

Descarga de un archivo publico a traves del servidor.

![Internet Downloader en funcionamiento](../static/img/documentacion/descargas/internet-downloader.webp)

#### Casos de uso

- Bajar un archivo grande a traves del servidor
- Descargar desde una red con restricciones
- Guardar un archivo publico sin abrirlo en el navegador

<a id="descargas-descargador-paginas-web"></a>

### Descargador de Paginas Web

Descarga una pagina con wget en segundo plano, con sus recursos, y te la entrega en un ZIP que se puede abrir sin conexion.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| URL de la pagina | Ejemplo: `https://ejemplo.com` |
| Modo | Opciones: `pagina`, `sitio`. Pagina: solo esta URL y sus recursos. sitio: enlaces del mismo dominio, hasta 2 niveles |

#### Ejemplo

La pagina example.com con sus recursos, entregada en un ZIP. La captura usa datos de ejemplo.

![Descargador de Paginas Web en funcionamiento](../static/img/documentacion/descargas/descargador-paginas-web.webp)

#### Casos de uso

- Guardar una pagina antes de que desaparezca
- Conservar evidencias de una web
- Consultar documentacion sin conexion

> **Ten en cuenta:** Las paginas que se construyen con JavaScript pueden quedar incompletas.

<a id="descargas-compartir-qr"></a>

### Compartir por QR

Tu navegador cifra el archivo y su nombre con AES-256-GCM antes de subirlo. El QR lleva la URL de descarga y, en la parte que va tras #, la clave: el navegador no la envia nunca, asi que el servidor solo guarda bytes cifrados. Quien escanea el QR descarga el cifrado y lo descifra en su propio navegador. El archivo se borra al caducar o al agotar las descargas. Cifrar y descifrar exige HTTPS (Ajustes > HTTPS) o abrir WebsTools como localhost.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Archivo | Obligatorio |
| Caducidad | Opciones: `10 minutos`, `1 hora`, `24 horas`. Por defecto: `1 hora` |
| Descargas permitidas | Opciones: `1`, `5`, `ilimitadas`. Por defecto: `1` |

#### Ejemplo

informe.txt cifrado y listo para recoger con el QR, una sola descarga y una hora de plazo. Los avisos en rojo salen porque WebsTools se abrio como localhost y sin HTTPS.

![Compartir por QR en funcionamiento](../static/img/documentacion/descargas/compartir-qr.webp)

#### Casos de uso

- Pasar un archivo del ordenador al movil sin cables ni cuentas
- Entregar un documento a alguien de la misma red sin que quede en el servidor
- Compartir un archivo de un solo uso que desaparece al descargarlo

> **Ten en cuenta:** El enlace contiene la clave: quien lo tenga puede abrir el archivo. Para usarlo desde otro aparato activa antes el HTTPS en Ajustes.

<a id="texto"></a>

## Texto

Codificacion, generadores y comparador de texto.

<a id="texto-codificar"></a>

### Codificar Texto

Convierte un texto a Base64, URL Encode, HTML Encode, hexadecimal, binario o codigos ASCII.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | - |
| Formato | Opciones: `base64`, `url`, `html`, `hex`, `binario`, `ascii` |

#### Ejemplo

Texto con acentos convertido a Base64.

![Codificar Texto en funcionamiento](../static/img/documentacion/texto/codificar.webp)

#### Casos de uso

- Preparar parametros para una URL
- Escapar texto para insertarlo en HTML
- Codificar datos para cabeceras o payloads de prueba

> **Ten en cuenta:** Codificar no es cifrar: cualquiera puede deshacerlo.

<a id="texto-decodificar"></a>

### Decodificar Texto

Devuelve a texto legible algo codificado en Base64, URL Encode, HTML Encode, hexadecimal, binario o ASCII.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto codificado | - |
| Formato | Opciones: `base64`, `url`, `html`, `hex`, `binario`, `ascii` |

#### Ejemplo

Un parametro de URL devuelto a texto legible.

![Decodificar Texto en funcionamiento](../static/img/documentacion/texto/decodificar.webp)

#### Casos de uso

- Leer el contenido de un parametro codificado
- Entender un payload sospechoso en Base64
- Resolver retos de codificacion de un CTF

<a id="texto-jwt-decoder"></a>

### JWT Decoder

Decodifica la cabecera y el cuerpo de un token JWT para leer sus datos de un vistazo, sin verificar la firma.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Token JWT | Obligatorio |

#### Ejemplo

Cabecera y datos de un token.

![JWT Decoder en funcionamiento](../static/img/documentacion/texto/jwt-decoder.webp)

#### Casos de uso

- Ver que usuario, roles o permisos lleva un token
- Consultar la fecha de caducidad de un token
- Depurar rapidamente una autenticacion

> **Ten en cuenta:** No verifica la firma: los datos podrian estar alterados. Para validarla usa JWT Inspector.

<a id="texto-generar-uuid"></a>

### Generador de UUID

Genera identificadores unicos UUID: version 4, totalmente aleatorio, o version 1, basado en la marca de tiempo.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Version | Obligatorio. Opciones: `1`, `4` |

#### Ejemplo

UUID version 4, totalmente aleatorio.

![Generador de UUID en funcionamiento](../static/img/documentacion/texto/generar-uuid.webp)

#### Casos de uso

- Claves primarias de una base de datos
- Identificadores de peticiones, sesiones o archivos
- Datos de prueba para una API

> **Ten en cuenta:** La version 1 incluye la hora de creacion: evitala si ese dato no debe conocerse.

<a id="texto-generar-contrasena"></a>

### Generador de Contrasenas

Genera una contrasena aleatoria segura eligiendo la longitud y los tipos de caracteres: mayusculas, minusculas, numeros y simbolos.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Longitud | 4-128 |
| Incluir mayusculas | Opciones: `si`, `no` |
| Incluir minusculas | Opciones: `si`, `no` |
| Incluir numeros | Opciones: `si`, `no` |
| Incluir simbolos | Opciones: `si`, `no` |

#### Ejemplo

Contrasena de 20 caracteres con los cuatro tipos activados.

![Generador de Contrasenas en funcionamiento](../static/img/documentacion/texto/generar-contrasena.webp)

#### Casos de uso

- Crear la contrasena de una cuenta nueva
- Generar credenciales para servicios o bases de datos
- Cumplir politicas de contrasena exigentes

> **Ten en cuenta:** Guardala en un gestor de contrasenas. Para una que tengas que recordar usa Generador de Passphrase.

<a id="texto-generar-passphrase"></a>

### Generador de Passphrase

Genera una frase de contrasena tipo diceware a partir de palabras aleatorias: larga, segura y mas facil de recordar que una cadena de simbolos.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Numero de palabras | 3-12 |
| Separador | Por defecto '-' |

#### Ejemplo

Frase de seis palabras separadas por guiones.

![Generador de Passphrase en funcionamiento](../static/img/documentacion/texto/generar-passphrase.webp)

#### Casos de uso

- Contrasena maestra de un gestor de contrasenas
- Frase para cifrar un disco o una copia de seguridad
- Credenciales que hay que teclear a mano a menudo

> **Ten en cuenta:** Usa cinco palabras o mas para una clave maestra.

<a id="texto-comprobar-fortaleza"></a>

### Comprobar Fortaleza de Contrasena

Analiza una contrasena con zxcvbn, que tiene en cuenta palabras comunes, patrones de teclado y fechas, y estima cuanto tardaria en romperse con sugerencias para mejorarla.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Contrasena | Obligatorio |

#### Ejemplo

Una contrasena que parece compleja pero sigue un patron conocido.

![Comprobar Fortaleza de Contrasena en funcionamiento](../static/img/documentacion/texto/comprobar-fortaleza.webp)

#### Casos de uso

- Elegir una contrasena realmente robusta
- Concienciar a usuarios sobre contrasenas debiles
- Comprobar si una contrasena aprobada por una politica es facil de adivinar

> **Ten en cuenta:** No escribas contrasenas en uso si no accedes por HTTPS.

<a id="texto-comparar-textos"></a>

### Comparador de Textos (Diff)

Compara dos textos y marca linea a linea lo que se ha anadido, eliminado o mantenido.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto A | - |
| Texto B | - |

#### Ejemplo

Dos versiones de una configuracion.

![Comparador de Textos (Diff) en funcionamiento](../static/img/documentacion/texto/comparar-textos.webp)

#### Casos de uso

- Ver que ha cambiado entre dos versiones de un archivo de configuracion
- Revisar cambios en un contrato o documento
- Comparar salidas de un programa

<a id="texto-extraer-iocs"></a>

### Extractor de IoCs

Busca indicadores de compromiso en un log, un informe o un correo: IPv4 e IPv6 validadas, dominios, URLs, emails, hashes MD5/SHA1/SHA256/SHA512 y CVEs, sin duplicados. Reconoce tambien los ya desactivados (hxxp, [.]) y puede convertir un texto a formato defang para compartirlo sin enlaces vivos, o al reves.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | Obligatorio |
| Accion | Opciones: `extraer`, `defang`, `refang` |

#### Ejemplo

Indicadores extraidos de un aviso, incluidos los que venian desactivados.

![Extractor de IoCs en funcionamiento](../static/img/documentacion/texto/extraer-iocs.webp)

#### Casos de uso

- Sacar los indicadores de un informe de amenazas para cargarlos en el SIEM
- Compartir un analisis de phishing sin enlaces clicables
- Recuperar las URLs reales de un informe ya desactivado

<a id="texto-probador-regex"></a>

### Probador de Regex

Aplica una expresion regular de Python a un texto y muestra cada coincidencia con su posicion y sus grupos, o el resultado de reemplazar o dividir. Se ejecuta en un proceso aparte con un plazo de pocos segundos, asi que una expresion con retroceso catastrofico se detiene en vez de colgar el servidor.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Expresion regular | Obligatorio. Ejemplo: `(\d{1,3}\.){3}\d{1,3}` |
| Texto de prueba | - |
| Flags | I = ignorar mayusculas, m = multilinea, s = punto incluye salto, x = verbose |
| Accion | Opciones: `buscar`, `reemplazar`, `dividir` |
| Reemplazo | Solo para reemplazar; admite \1 y \g<nombre> |

#### Ejemplo

Fechas ISO con sus grupos y posiciones.

![Probador de Regex en funcionamiento](../static/img/documentacion/texto/probador-regex.webp)

#### Casos de uso

- Afinar una expresion para filtrar logs o validar formularios
- Comprobar grupos de captura antes de usarlos en un script
- Detectar expresiones vulnerables a ReDoS

> **Ten en cuenta:** La sintaxis es la de Python: otros lenguajes pueden diferir en grupos con nombre y lookbehind.

<a id="texto-texto-ascii"></a>

### Texto a ASCII Art

Dibuja el texto con una fuente FIGlet (ANSI Shadow, Doom, Slant, Standard y cientos mas), respetando los saltos de linea. Al cambiar de fuente el dibujo se regenera solo. Muchas fuentes no tienen la ñ ni las tildes: si falta algun caracter, el resultado lo indica.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Texto | Obligatorio. Ejemplo: `METADATA
MANAGER` |
| Fuente | 559 opciones, por ejemplo `ANSI Shadow`, `Doom`, `Slant`. Por defecto: `ANSI Shadow` |
| Alineacion | Opciones: `izquierda`, `centro`, `derecha` |
| Ancho maximo en columnas | De 20 a 300. Por defecto: `120` |

#### Ejemplo

Cabecera para un script con la fuente ANSI Shadow.

![Texto a ASCII Art en funcionamiento](../static/img/documentacion/texto/texto-ascii.webp)

#### Casos de uso

- Crear el banner de inicio de un script o una aplicacion de consola
- Poner un titulo vistoso en un README o en un mensaje de bienvenida (motd)
- Separar secciones en un archivo de codigo o de configuracion

<a id="json-prog"></a>

## JSON y Programacion

Formateo y validacion de JSON, XML, HTML, CSS, JS.

<a id="json-prog-formatear"></a>

### Formatear JSON

Indenta un JSON y lo ordena en lineas para que se pueda leer y revisar comodamente.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JSON | Obligatorio |

#### Ejemplo

Un pedido en una sola linea, indentado.

![Formatear JSON en funcionamiento](../static/img/documentacion/json-prog/formatear.webp)

#### Casos de uso

- Leer la respuesta de una API
- Revisar archivos de configuracion JSON
- Preparar JSON para documentacion

<a id="json-prog-validar"></a>

### Validar JSON

Comprueba si un texto es JSON valido y, si no lo es, indica el error y su posicion.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JSON | Obligatorio |

#### Ejemplo

Una coma de mas al final de la lista: se indica el error y donde esta.

![Validar JSON en funcionamiento](../static/img/documentacion/json-prog/validar.webp)

#### Casos de uso

- Encontrar la coma o comilla que rompe un archivo
- Verificar un JSON antes de enviarlo a una API
- Revisar configuraciones antes de desplegar

<a id="json-prog-minificar"></a>

### Minificar JSON

Elimina espacios y saltos de linea de un JSON para que ocupe lo minimo sin cambiar su contenido.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JSON | Obligatorio |

#### Ejemplo

El mismo contenido sin espacios ni saltos de linea.

![Minificar JSON en funcionamiento](../static/img/documentacion/json-prog/minificar.webp)

#### Casos de uso

- Reducir el tamano de una carga o de una respuesta
- Pegar un JSON en una sola linea (variables de entorno, CLI)
- Comparar JSON ignorando el formato

<a id="json-prog-beautify-xml"></a>

### Beautify XML

Indenta un documento XML segun su jerarquia de nodos para leerlo con facilidad.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| XML | Obligatorio |

#### Ejemplo

XML de una linea, indentado por niveles.

![Beautify XML en funcionamiento](../static/img/documentacion/json-prog/beautify-xml.webp)

#### Casos de uso

- Leer respuestas SOAP o feeds RSS
- Revisar archivos de configuracion XML
- Inspeccionar sitemaps

<a id="json-prog-beautify-html"></a>

### Beautify HTML

Indenta un HTML siguiendo el anidamiento de sus etiquetas para ver clara su estructura.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| HTML | Obligatorio |

#### Ejemplo

Fragmento HTML con su anidamiento visible.

![Beautify HTML en funcionamiento](../static/img/documentacion/json-prog/beautify-html.webp)

#### Casos de uso

- Leer el codigo fuente de una pagina
- Depurar plantillas o correos HTML
- Revisar HTML generado por otra herramienta

<a id="json-prog-beautify-css"></a>

### Beautify CSS

Da formato a una hoja de estilos CSS con indentacion y una regla por linea.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| CSS | Obligatorio |

#### Ejemplo

Hoja de estilos minificada, con una regla por linea.

![Beautify CSS en funcionamiento](../static/img/documentacion/json-prog/beautify-css.webp)

#### Casos de uso

- Leer el CSS minificado de una web
- Ordenar estilos antes de editarlos
- Revisar el CSS de una plantilla

<a id="json-prog-beautify-js"></a>

### Beautify JavaScript

Da formato legible a codigo JavaScript minificado o mal indentado.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JavaScript | Obligatorio |

#### Ejemplo

Funcion minificada, legible otra vez.

![Beautify JavaScript en funcionamiento](../static/img/documentacion/json-prog/beautify-js.webp)

#### Casos de uso

- Estudiar el JavaScript de una web
- Analizar scripts sospechosos
- Depurar codigo empaquetado

> **Ten en cuenta:** Recupera el formato, no los nombres originales de las variables.

<a id="json-prog-ofuscar-js"></a>

### Ofuscar JavaScript

Transforma codigo JavaScript para que sea dificil de leer y entender, manteniendo el mismo comportamiento.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JavaScript | - |
| Tecnica | Opciones: `charcode`, `base64`, `hexadecimal` |

#### Ejemplo

Un console.log convertido con la tecnica charcode.

![Ofuscar JavaScript en funcionamiento](../static/img/documentacion/json-prog/ofuscar-js.webp)

#### Casos de uso

- Dificultar la copia de logica en el cliente
- Proteger codigo de demostracion
- Ver como queda un script ofuscado para analizar otros

> **Ten en cuenta:** Ofuscar solo dificulta la lectura y se puede revertir. No incluyas claves ni secretos.

<a id="json-prog-convertir-formato"></a>

### Conversor JSON / YAML / TOML / CSV

Lee los datos en el formato de origen y los escribe en el de destino. CSV necesita una lista de objetos (los valores anidados van como JSON en la celda) y TOML un objeto sin valores null. YAML se lee en modo seguro y con un tope de alias contra la expansion exponencial.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| Datos | Obligatorio |
| Formato de origen | Opciones: `json`, `yaml`, `toml`, `csv` |
| Formato de destino | Opciones: `json`, `yaml`, `toml`, `csv`. Por defecto: `yaml` |

#### Ejemplo

De JSON a YAML.

![Conversor JSON / YAML / TOML / CSV en funcionamiento](../static/img/documentacion/json-prog/convertir-formato.webp)

#### Casos de uso

- Pasar un docker-compose o un manifiesto de Kubernetes a JSON
- Convertir la respuesta de una API en un CSV para Excel
- Migrar una configuracion de YAML a TOML (pyproject, Cargo)

<a id="json-prog-jsonpath"></a>

### Consulta JSONPath

Evalua una expresion JSONPath y devuelve cada valor con su ruta exacta. Admite claves, indices (tambien negativos), comodin *, descenso recursivo .., listas [a,b], rangos [inicio:fin] y filtros [?(@.campo op valor)].

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JSON | Obligatorio |
| Expresion | Obligatorio. Ejemplo: `$.items[?(@.precio < 10)].nombre` |

#### Ejemplo

Referencias con un precio superior a 20.

![Consulta JSONPath en funcionamiento](../static/img/documentacion/json-prog/jsonpath.webp)

#### Casos de uso

- Sacar un campo concreto de una respuesta de API enorme
- Probar la expresion antes de usarla en un script o en una alerta
- Filtrar los elementos de una lista que cumplen una condicion

<a id="json-prog-diff-json"></a>

### Diff de JSON

Compara dos documentos JSON sin importar el orden de las claves ni el formato, y lista cada diferencia con su ruta: anadida, eliminada o modificada (con el valor anterior y el nuevo). Las listas se comparan posicion a posicion.

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| JSON original | Obligatorio |
| JSON modificado | Obligatorio |

#### Ejemplo

Cambia el precio, se anade el cupon y desaparece el campo urgente.

![Diff de JSON en funcionamiento](../static/img/documentacion/json-prog/diff-json.webp)

#### Casos de uso

- Ver que cambio entre dos respuestas de una API
- Revisar diferencias entre configuraciones de dos entornos
- Comprobar el efecto de una migracion de datos

<a id="json-prog-formatear-sql"></a>

### Formatear SQL

Reorganiza una o varias sentencias SQL con sangrado y palabras clave en mayusculas para leerlas mejor, o las compacta en una linea sin comentarios. Funciona con los dialectos habituales (MySQL, PostgreSQL, SQLite, SQL Server).

#### Datos que pide

| Campo | Detalles |
| --- | --- |
| SQL | Obligatorio |
| Modo | Opciones: `formatear`, `minificar` |

#### Ejemplo

Consulta en una linea, reorganizada.

![Formatear SQL en funcionamiento](../static/img/documentacion/json-prog/formatear-sql.webp)

#### Casos de uso

- Leer una consulta generada por un ORM o copiada de un log
- Dejar presentable una consulta para documentacion o un ticket
- Compactar una consulta para pegarla en codigo

> **Ten en cuenta:** Solo cambia el formato: no comprueba que la consulta sea correcta ni la ejecuta.
