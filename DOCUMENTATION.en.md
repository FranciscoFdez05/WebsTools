# WebsTools documentation

Technical and administration details for WebsTools. To install it and get started, see the [README](README.en.md). The fields each tool asks for, with an example and a screenshot, are in the [tool guide](docs/DOCUMENTACION.md) (in Spanish), which also opens inside the application with the **Documentacion** button.

[Leer en español](DOCUMENTACION.md)

## Contents

- [Architecture](#architecture)
- [Folder structure](#folder-structure)
- [Tools](#tools)
- [Using the interface](#using-the-interface)
- [Tools with special behaviour](#tools-with-special-behaviour)
- [Analysis in an isolated process](#analysis-in-an-isolated-process)
- [Security and access](#security-and-access)
- [HTTPS](#https)
- [Configuration](#configuration)
- [Installation in detail](#installation-in-detail)
- [Updates](#updates)
- [Administration](#administration)
- [API](#api)
- [Stored data](#stored-data)
- [Development](#development)
- [Publishing](#publishing)

## Architecture

WebsTools is a Flask application that renders pages on the server and uses plain JavaScript in the browser. It runs in a single gunicorn process with 8 threads and a 180-second limit per request.

There is only one process on purpose: the rate limiter, the VLC streams and the Dev panel's errors and logs live in its memory. With several processes, each would keep its own count.

| Component | Role |
| --- | --- |
| Application (`webtools`) | Pages, API and tools |
| Caddy (`webtools-caddy`) | Docker only. Publishes the ports and handles HTTPS |
| Isolated process | One per analysis. Reads uploaded files |
| Fork server | Linux only. Creates isolated processes with the libraries already loaded |
| Watcher | systemd timer on the server. Runs the updates requested from the web |

What happens when a tool is called:

1. The host name, the origin of the request, maintenance mode and the session are checked.
2. The per-IP rate limit is applied.
3. The category's route validates the fields and calls its logic.
4. If there is a file, the logic runs in the isolated process.
5. The response comes back as JSON, or as a file if the tool generates one.

A category that can't be imported doesn't stop the application from starting: it disappears from the home page, the error is kept in the Dev panel and `/healthz` returns 503.

## Folder structure

| Path | Contents |
| --- | --- |
| `app.py` | Application setup, security, limits and Settings routes |
| `catalogo.py` | Category registry and catalogue reload |
| `config.py`, `config.ini` | Configuration loading and default values |
| `ajustes_limites.py` | Limits that can be changed from the web |
| `acceso_ajustes.py`, `cuentas.py`, `cuentas_routes.py` | Settings password and user accounts |
| `tls.py`, `tls_routes.py`, `clientes_tls.py` | HTTPS with Caddy and client certificates |
| `actualizador.py`, `version_remota.py`, `version.py` | Installed version, published version and updates |
| `estado_servidor.py`, `estado_routes.py` | Header metrics |
| `dev_routes.py`, `registro_*.py` | Dev panel: errors, logs, processes, sandbox and environment |
| `modos.py` | Maintenance mode |
| `entrada.py`, `limites_peticion.py`, `salida.py` | Field validation, quotas and JSON responses |
| `documentacion.py` | Turns `docs/DOCUMENTACION.md` into the help pages |
| `categories/<category>/` | `routes.py` with the catalogue and routes, plus `logic.py` and other logic modules |
| `templates/`, `static/` | Templates, styles, JavaScript, icons and screenshots |
| `tools/` | Ports, initial password, icons, vendor database, packaging and watcher |
| `despliegue/` | Files for the package that installs the published image |
| `tests/` | pytest tests |
| `perf/` | Performance measurement scripts |
| `data/` | Installation data. Not under version control |

## Tools

There are 130 tools in eight categories. Names are shown as they appear in the application.

### File analysis (20)

| Tool | Description |
| --- | --- |
| Generar Hashes | Calculates a file's MD5, SHA1, SHA256 and SHA512 |
| Verificar Hash | Checks whether a file's hash matches the expected one |
| Detectar Tipo Real | Detects a file's real type from its contents, not its extension |
| Calcular Entropia | Shannon entropy, to spot encryption or packing |
| Ver Metadatos | Shows the EXIF metadata of an image or the metadata of a PDF |
| Eliminar Metadatos | Strips the metadata and downloads the clean file |
| Editar Metadatos | Edits an image's EXIF tags and downloads the result |
| Extraer Strings | Extracts printable strings from a binary (like `strings`) |
| Visor de Base de Datos | Browses a SQLite database: tables, views, schema and rows |
| Analizar Firma Digital | Checks the Authenticode signature of a Windows PE executable |
| Ocultar Archivo en Imagen | LSB steganography: hides an image or any file inside another image, with an optional password |
| Extraer Archivo de Imagen | Recovers the hidden file with its original name |
| Cifrar / Descifrar Archivo | Protects any file with a password, in its own format (AES-256-GCM) or one compatible with GnuPG, age, 7-Zip and OpenSSL, and gives the code to decrypt it in Python, Node.js, PHP, Java, C#, Go, Ruby or the terminal, depending on the format |
| Inspeccionar ZIP / TAR | Lists the contents without extracting them and warns about Zip Slip, links, decompression bombs, encryption, executables and setuid |
| Analizar PDF Sospechoso | Counts JavaScript, OpenAction, Launch and embedded files (even obfuscated with `#xx`) and extracts URLs without opening the PDF |
| Visor Hexadecimal | `hexdump -C` style dump from any offset, page by page |
| Analizar Ejecutable (PE / ELF) | Sections with entropy, imports, suspicious APIs, packers, imphash and protections (ASLR, DEP/NX, CFG, PIE, RELRO) |
| Analizar Macros de Office | Extracts VBA and XLM macros with olevba and flags auto-execution, shell use, downloads, obfuscation and IoCs (in a separate process with a time limit) |
| Analizar Captura de Red (PCAP) | Conversations, DNS queries, TLS servers (SNI), HTTP requests and cleartext credentials in a pcap or pcapng, with port scan and ARP spoofing warnings |
| Escaner YARA | Looks for malware patterns and exposed keys with the bundled rules or your own, pasted or in a `.yar` file |

### Cryptography (18)

| Tool | Description |
| --- | --- |
| Generar Claves RSA | RSA private and public key pair in PEM format |
| Generar Clave AES | Random AES key in Base64 and hex |
| Cifrar AES-GCM | Encrypts text with AES in GCM mode using a Base64 key |
| Descifrar AES-GCM | Decrypts text encrypted with AES-GCM |
| Cifrar RSA | Encrypts text with an RSA public key (OAEP-SHA256) |
| Descifrar RSA | Decrypts text with an RSA private key (OAEP-SHA256) |
| Generar HMAC | Calculates the HMAC of a text with a secret key |
| JWT Inspector | Decodes a JWT and verifies its signature if you provide the key or secret |
| Generador de Frases BIP39 | 1 to 10 phrases of 12 to 24 words in English or Spanish, with extra entropy, dots, seed, password and key |
| Lector de Puntos BIP39 | Fill in the dots for each word to get the phrase and its validity; includes the dictionary with its dots |
| Generar Certificado Autofirmado | Self-signed X.509 certificate with its private key |
| Decodificar Certificado / CSR | Fields, expiry, alternative names, key and fingerprints of one or more PEMs, including full chains and CSRs |
| TOTP (2FA) | Generates secrets with their `otpauth://` URI and QR code, calculates the current code and verifies codes (RFC 6238) |
| Identificar Tipo de Hash | More than 30 formats with their hashcat mode and John the Ripper format; accepts `user:hash` lines |
| Hash de Contrasena (Argon2 / bcrypt) | Generates Argon2id or bcrypt hashes and verifies passwords against a hash, with cost caps |
| Claves SSH | Ed25519 or RSA 4096 pairs in OpenSSH format, with an optional passphrase, and public key fingerprints |
| Claves Poscuanticas (ML-KEM / ML-DSA) | ML-KEM-768/1024 and ML-DSA-44/65/87 pairs in PEM compatible with OpenSSL 3.5; encapsulates and decapsulates secrets, signs and verifies |
| Cifrados Clasicos (CTF) | Caesar, ROT13, ROT47, Atbash, Vigenère and XOR, with brute force for Caesar and single-byte XOR |

### OSINT (27)

| Tool | Description |
| --- | --- |
| WHOIS | Public registration data of a domain |
| DNS Lookup | Queries a domain's DNS records |
| Reverse DNS | Host name associated with an IP |
| DNS Propagation | Queries a record against several public resolvers |
| Geolocalizacion IP | Approximate location of an IP address |
| ASN Lookup | Autonomous system (ASN) an IP belongs to |
| Comprobar SPF | Checks whether a domain publishes an SPF record |
| Comprobar DKIM | Checks a domain's DKIM record for a selector |
| Comprobar DMARC | Checks whether a domain publishes a DMARC record |
| Comprobar IP Cloudflare | Checks whether an IP is in the ranges published by Cloudflare |
| Buscar Subdominios | Subdomains via Certificate Transparency (crt.sh) |
| Buscar Usuario (Sherlock) | Looks up a username on more than 400 networks and sites, with the rules from the Sherlock project |
| Comprobar Email (Holehe) | Which services an email address is registered with, using holehe's modules and without notifying its owner |
| Analizar Cabeceras HTTP | Headers, redirects, cookies, detected technologies and missing security headers |
| Escaner de Puertos | Open TCP ports on a host: the common ones or those you list (up to 1024) |
| Transferencia de Zona DNS (AXFR) | Requests the full zone from each name server and shows the records if any hands it over |
| Wayback Machine | First capture, latest captures and links to a URL's history on archive.org |
| Extraer Datos de una Pagina | Emails, phone numbers, social profiles, linked domains, external scripts and HTML comments |
| robots.txt y Sitemap | Paths the site asks not to index and URLs published in its sitemap |
| Analizar Cabeceras de Correo | Server path, source IP, SPF/DKIM/DMARC and spoofing warnings from an `.eml` or pasted headers |
| Certificado TLS de un Host | Browser validity, expiry, names, fingerprints and accepted TLS versions (warns about 1.0 and 1.1) |
| Contrasena Filtrada (Pwned Passwords) | How many times it appears in breaches, by k-anonymity: only the SHA-1 prefix is sent |
| Listas Negras (DNSBL) | An IPv4 or a domain (and its IPs) on Spamhaus, SpamCop, Barracuda, SURBL and others, with the reason |
| Detector de Typosquatting | Domain variants (omissions, neighbouring keys, homoglyphs, other extensions) that are registered, and whether they have MX records |
| Politicas de Seguridad del Dominio | CAA, DNSSEC, MTA-STS, TLS-RPT, BIMI and `security.txt`, with a score |
| Buscador de CVE | NVD entry with CVSS, affected versions, exploitation probability (EPSS) and known exploitation (CISA KEV); also searches by product |
| Reputacion de Hash, IP o Dominio | VirusTotal and AbuseIPDB with your API key or the server's; only the queried value is sent, never a file |

### Networking (20)

| Tool | Description |
| --- | --- |
| Conversor CIDR | Network address, mask and broadcast from a CIDR |
| Calculadora de Subredes | Range of usable hosts in a subnet |
| Calculadora Wildcard | Inverse wildcard mask of a CIDR |
| Validar IPv4/IPv6 | Checks an IP's validity and version |
| Conversor IP <-> Decimal | IPv4 to its decimal form and back |
| Conversor IPv4 <-> IPv6 | IPv4 to mapped IPv6 (`::ffff:a.b.c.d`) and back |
| Generador de MAC Aleatorias | Locally administered unicast MAC address |
| Wake-on-LAN | Wakes a computer on the LAN with the magic packet (only with `install.sh`; under Docker the broadcast doesn't leave the container) |
| Fabricante por MAC | Vendor of one or more MACs from the bundled IEEE OUI database, offline |
| Calculadora VLSM | Splits an IPv4 network into variable-size subnets based on the hosts each one needs |
| Agregar CIDRs | Merges IPs, CIDRs and `start-end` ranges into the fewest blocks (IPv4 and IPv6) |
| IP en Lista de Rangos | Which ranges in a list contain each IP |
| Ping | Whether a host responds from the server, packet loss and latency. Internal IPs: with a Settings session |
| Traceroute | Hops from the server to a destination, with their latency. Internal IPs: with a Settings session |
| Barrido de la LAN | Active devices on a private network (up to a /24) with name, ports and, with `install.sh`, MAC and vendor. Only with a Settings session |
| Banner de Servicios | Greeting from up to 20 TCP ports (with an HTTP probe if the service stays silent) and the software and version it announces: SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL, Redis, VNC. Internal IPs: with a Settings session |
| Huella de SO por TTL | Likely system family (Linux/macOS, Windows, network device) and hops, based on the ping TTL. Indicative only. Internal IPs: with a Settings session |
| Escaner nmap | nmap with fixed TCP connect profiles: 100 or 1000 common ports, with or without version detection, or the ports you list. Internal IPs: with a Settings session |
| Descubrir Servicios de la LAN | Devices announced over SSDP (UPnP) and mDNS: routers, printers, Chromecast, NAS. Only with a Settings session and `install.sh` |
| Nombres NetBIOS | Computer name, workgroup, user and MAC of Windows/Samba devices on a private IP or /24. Only with a Settings session |

### Text (11)

| Tool | Description |
| --- | --- |
| Codificar Texto | Encodes to Base64, URL Encode, HTML Encode, hex, binary or ASCII |
| Decodificar Texto | Decodes from Base64, URL Encode, HTML Encode, hex, binary or ASCII |
| JWT Decoder | Header and body of a JWT without verifying the signature |
| Generador de UUID | Version 1 or version 4 UUIDs |
| Generador de Contrasenas | Configurable length and character sets |
| Generador de Passphrase | Diceware style, from a bundled word list |
| Comprobar Fortaleza de Contrasena | Analysis with the zxcvbn library |
| Comparador de Textos (Diff) | Compares two texts and shows the differences line by line |
| Extractor de IoCs | IPs, domains, URLs, emails, hashes and CVEs in a text, and defang/refang conversion (`hxxp`, `[.]`) |
| Probador de Regex | Matches, groups, replacement and splitting, in a separate process that stops catastrophic backtracking |
| Texto a ASCII Art | Draws text in large letters with more than 500 FIGlet fonts (ANSI Shadow, Doom, Slant...), with width and alignment |

### Utilities (17)

| Tool | Description |
| --- | --- |
| Probador de API | Checks whether an API key is valid against an endpoint, with batch sending and the reason for rejection |
| QR Generator | Generates a QR code from text or a URL and downloads it as PNG |
| QR Reader | Reads one or more QR codes in an image |
| Conversor Timestamp <-> Fecha | Unix timestamp to ISO 8601 and back |
| Conversor Unix Time | Between Unix seconds and milliseconds |
| Conversor de Unidades | Length, weight, data and temperature |
| Generador de Claves API | Cryptographically secure random key |
| Generador de Lorem Ipsum | Paragraphs of filler text |
| Generador de Nombres Aleatorios | Random first and last names |
| Generador de User-Agent | Real User-Agent from a list curated by browser |
| Explicador de Cron | Explains a cron line (or `@daily`...) and calculates its next runs |
| Calculadora chmod | Permissions between octal and symbolic, with setuid, setgid and sticky, and the `chmod` command |
| docker run a Compose | Turns a `docker run` into a `docker-compose.yml` service and lists what couldn't be translated |
| Generador de .htpasswd | bcrypt `user:hash` line with examples for Apache, nginx and Caddy |
| Analizador de auth.log | SSH failures by IP and user, logins, sudo, and IPs that failed and later got in |
| Analizador de Logs Web | Traffic, attacks (SQLi, XSS, Log4Shell, sensitive paths), scanners and brute force in an nginx, Apache or Caddy log, and which attacks got a 200 |
| Auditor de Configuraciones | Security issues by severity in `sshd_config`, Dockerfile, docker-compose and nginx, with the line and how to fix them |

### Downloads (5)

| Tool | Description |
| --- | --- |
| Descargador de Video/Audio | MP4 or MP3 from YouTube, Twitter/X, TikTok and other sites |
| URL Directa de Video (VLC) | A WebsTools URL that streams the video with audio, to paste into VLC, with a panel to stop active streams |
| Internet Downloader | Downloads from a public URL (http/https only, private IPs blocked) |
| Descargador de Paginas Web | Fetches a page with its resources, or a site up to a limited depth, with `wget` and delivers it as a ZIP |
| Compartir por QR | Sends a file to another device with a QR code that carries the key. It is encrypted in the browser and the server only keeps the encrypted data until it expires or its downloads run out |

### JSON and programming (12)

| Tool | Description |
| --- | --- |
| Formatear JSON | Indents JSON and makes it readable |
| Validar JSON | Checks whether a text is valid JSON |
| Minificar JSON | Removes unnecessary spaces and line breaks from JSON |
| Beautify XML | Indents XML and makes it readable |
| Beautify HTML | Indents HTML and makes it readable |
| Beautify CSS | Indents CSS and makes it readable |
| Beautify JavaScript | Indents JavaScript and makes it readable |
| Ofuscar JavaScript | Obfuscates JavaScript to make it hard to read while keeping it runnable |
| Conversor JSON / YAML / TOML / CSV | Converts data between the four formats (safe-mode YAML with an alias cap) |
| Consulta JSONPath | Values and paths in a JSON with keys, indexes, wildcards, `..`, ranges and `[?(@.field op value)]` filters |
| Diff de JSON | Keys added and removed and values changed between two JSON documents, with their path |
| Formatear SQL | Indents a query with uppercase keywords, or minifies it |

The old addresses under `/utilidades/` for the tools that moved to Downloads, and `/utilidades/vlc`, redirect to `/descargas/`.

## Using the interface

- **Form and result:** the form is on the left and the result on the right, with the status and time of the request. Required fields have an asterisk and are validated before sending. Empty fields aren't sent, so the tool applies its default value.
- **Generated files:** they download automatically. The panel shows their name, size, a preview if it's an image and a link to download them again.
- **Remembered values:** **Autocompletar** restores the last run, and single-line fields suggest recent values. **Datos guardados** keeps several named sets of values. Everything stays in the browser's `localStorage`. Passwords, private keys, secrets, tokens and BIP39 phrases are never saved.
- **Recent tools:** the home page shows the last six tools opened in that browser.
- **Filter:** the home page searches by name, description or category, and each category has its own filter.

### Server status in the header

The header shows CPU, RAM, disk, uptime, the server's public IP and the latency from the browser. Resources turn yellow at 80% and red at 95%. The dot next to the IP turns red if the application stops responding. The machine's CPU, RAM and uptime are read from `/proc`, so they only appear on Linux.

The speed button measures the download, upload and ping of the **server's** connection against `speed.cloudflare.com`. It uses about 35 MB, allows one test at a time and waits a minute between two. The last result is remembered.

## Tools with special behaviour

### Video in VLC

1. In **Descargas > URL Directa de Video (VLC)**, paste the video URL, choose the quality and click **Ejecutar**.
2. Click **Copiar URL para VLC**.
3. In VLC, open *Media > Open Network Stream*, paste the URL and click Play.

YouTube serves video and audio separately. WebsTools joins them with `ffmpeg`, without re-encoding, and streams them as Matroska. The video goes through the server and you can't seek.

**Streams activos** shows the title, quality, player IP and MB sent, and lets you stop each stream. Closing VLC releases the stream. Once `maxStreamsVlc` is reached, the next one gets a 503.

### Sharing by QR code

1. In **Descargas > Compartir por QR**, choose the file, its lifetime (10 minutes, 1 hour or 24 hours) and the downloads allowed (1, 5 or unlimited), and click **Ejecutar**.
2. Scan the QR code with your phone and tap **Descargar y descifrar**.

The browser encrypts the file and its name with AES-256-GCM before uploading it. The key goes after `#k=` in the address, a part the browser never sends. The server only stores encrypted bytes.

- [HTTPS](#https) is required, with the CA installed on the phone. On the server itself, `http://localhost` also works for encrypting. With HTTPS on, the QR code always points to its port.
- Opening the page doesn't use up downloads; **Descargar y descifrar** does. The file is deleted after the last one. **Dejar de compartir** removes it earlier.
- Anyone with the QR code or the full link can download the file.
- The file is encrypted in the browser's memory. On phones, stay below a few hundred MB.

### Encrypting and decrypting files

| Format | Opens with | Detects changes | Original name |
| --- | --- | --- | --- |
| WebsTools (`.cifrado`) | WebsTools or the code from **Ver codigo** | Yes | Encrypted inside |
| OpenPGP (`.gpg`) | GnuPG, Kleopatra, GPG Suite | Yes | Encrypted inside |
| age (`.age`) | age, rage | Yes | Not stored |
| AES-256 ZIP (`.zip`) | 7-Zip, WinRAR, WinZip, Keka | Yes | Visible |
| OpenSSL AES-CBC (`.enc`) | `openssl` and most languages | No | Not stored |

The format is recognised automatically when decrypting, except for OpenSSL, which needs the same key size and iterations. **Ver codigo** gives you a program to decrypt each format; the languages available depend on the format. Formats other than the native one are in the current code and will be released in the next version.

### Network diagnostics and reconnaissance

Programs run with a fixed list of arguments, without a shell and with the IP already resolved and validated.

| Tool | Public IPs | Internal IPs |
| --- | --- | --- |
| Ping, Traceroute, Banner de Servicios, Huella de SO por TTL, Escaner nmap | Unrestricted | With a Settings session |
| Barrido de la LAN, Descubrir Servicios de la LAN, Nombres NetBIOS | Not applicable | Always with a Settings session |

- Without a session they return 403. The Settings password over HTTP Basic also works.
- The LAN sweep and NetBIOS cover a private `/24` at most. In `icmp+tcp` mode, the sweep also tries ports 22, 80, 443, 445, 3389 and 8080.
- nmap uses fixed profiles (`-sT -Pn -n -T4`) and doesn't need root. There is no SYN scan or `-O` system detection. The user only chooses the profile and, with `puertos-indicados`, up to 1024 ports.
- Under Docker the server sees the container's network. The sweep shows no MAC or vendor, and neither Wake-on-LAN nor SSDP/mDNS discovery reaches the LAN. They work with `install.sh`.

### BIP39 phrases

**Don't use them for wallets that hold real funds.** The phrase goes through the server and, without HTTPS, travels unencrypted. For a wallet, use a dedicated offline device.

- **Generator:** creates 1 to 10 phrases of 12, 15, 18, 21 or 24 words, in English or Spanish. It always starts from `os.urandom` and can add text, dice rolls, mouse movement or keystroke timing. Everything is mixed with SHA-256, so a poor contribution doesn't weaken the result.
- **Derived data:** each phrase includes its dots, entropy, BIP39 seed, a 24-character password and a 256-bit key. The password and key are derived with HKDF and are not standard BIP39: a wallet won't reproduce them. The passphrase changes the seed and everything derived from it.
- **Reader:** turns dots or numbers into words and verifies the checksum. It includes the full dictionary.
- **Dots:** each word is represented by its number (1 to 2048) with 12 dots worth 1, 2, 4… 2048, from left to right. `abandon` is 1 (first dot) and `actual` is 24 (dots 8 and 16).

### Post-quantum keys

- **ML-KEM** (FIPS 203) replaces RSA or ECDH key exchange. Encapsulating with the public key gives a 32-byte secret and a ciphertext; decapsulating it with the private key returns the same secret, which works as a key for Cifrar AES-GCM. If the ciphertext belongs to another key or has been altered, there is no error: you get a different secret, as the standard specifies.
- **ML-DSA** (FIPS 204) replaces RSA or ECDSA signatures. It accepts an optional context of up to 255 bytes, which must be identical when verifying.

Keys come out as PEM PKCS#8 and SubjectPublicKeyInfo, compatible with OpenSSL 3.5, and the private key can be encrypted with a passphrase. When you use a key, the algorithm is deduced from it. The defaults are ML-KEM-768 and ML-DSA-65. ML-KEM-512 is not available.

## Analysis in an isolated process

The 20 File analysis tools, QR Reader, Analizador de Logs Web and Probador de Regex read user data in a single-use process. It has a time limit, memory, CPU and disk caps, and an environment without the application's secrets.

- **Linux barriers:** Landlock only lets it read the system libraries and write to its temporary directory; seccomp takes away the network and process creation. Only the three metadata tools can launch another program, `exiftool`. No root or extra container privileges are needed.
- **Requirements:** Linux 5.13 or later with Landlock, on x86-64 or ARM64. If they are missing and `exigirAislamiento` is on, the tools return 503 and the reason is logged. Windows has no equivalent, so only the time-limited process remains.
- **Fork server:** it preloads the libraries and creates each process with `fork`, in about 20 ms instead of about 300 ms. If it fails, a new process is used and it is retried after a minute. Child processes share the server's memory layout (ASLR) and die with it.
- **Queue:** at most `maxSimultaneos` analyses run at once. The rest wait in order of arrival or get a 503.

## Security and access

### Settings password

Settings can change the code the server runs, so it asks for a password. `docker-up.sh`, `webstools.sh` and `install.sh` generate one if there is none, store it in `.env` and show it once. It isn't shown during an update: look it up in `.env`.

The password in force is the first one that exists, in this order:

1. The one set in **Ajustes > Seguridad**, stored as a hash in `data/ajustes/password.json`. Delete that file to go back to the next one.
2. `AJUSTES_PASSWORD`, in `.env`.
3. `[app] ajustesPassword`, in `config.ini`.

With none, Settings only opens from the server itself. From another device you have to create it with a one-time code that the application writes to its log. Passwords are 8 to 256 characters long.

The form is at `/ajustes/acceso`, with the user `root` and 10 attempts per minute. The former names `admin` and `webstools` also work. The session lasts 30 days and is renewed on each visit, or ends when the browser closes if you clear **Mantener la sesion iniciada**. Changing the password closes the other sessions. Scripts can use HTTP Basic with any username.

The version check (`/api/ajustes/version`) is left open on purpose: the header notice uses it.

### User accounts

**Ajustes > Cuentas** creates accounts that can only use the tools. Each has its own upload limit, which never exceeds the global one. Changing its password or deleting it closes its sessions immediately.

The **Exigir inicio de sesion** switch decides who can use the web:

- **Off** (default): anyone can use the tools with the global limit.
- **On:** without a session, only the sign-in page, `/healthz` and the pickup of files shared by QR code respond. Pages redirect to sign-in and APIs return 401. VLC links carry a signature, so earlier ones must be generated again.

Deleting `data/cuentas/cuentas.json` removes every account and opens the web again.

### No quotas for the administrator

While signed in as `root` there is no limit on uploads, characters per field, megapixels or tool requests, and analyses have no memory cap or time limit, apart from a cut-off at 24 hours. Isolation, the queue and each tool's own caps still apply. HTTP Basic doesn't lift the limits.

### Rate limiting

Only calls to the tools count; browsing doesn't use up the quota. When it runs out, the response is a JSON 429 with the seconds remaining, repeated in `Retry-After`.

| Group | Limit per IP and minute |
| --- | --- |
| General | 20 |
| OSINT | 15 |
| Video downloader, web page downloader and VLC stream | 6 |
| Heavy: Buscar Usuario, Comprobar Email, Escaner de Puertos, Detector de Typosquatting, Traceroute, Barrido de la LAN, Banner de Servicios, Escaner nmap, Descubrir Servicios, Nombres NetBIOS and Analizar Macros | 3 |
| Updating the application | 2 |

### Protection against other websites

- Content security policy (CSP), `nosniff` and a ban on embedding the application in another site.
- Rejection of cross-site requests that change something (CSRF).
- Rejection of unknown host names (DNS rebinding). IPs, `localhost` and the certificate's names always work; others are added in `hostsPermitidos`.
- Tools that visit addresses reject private, loopback and link-local IPs.

## HTTPS

It is only available under Docker, with the Caddy container included in the project. With `install.sh` you need to put your own reverse proxy in front.

| Port | Default | What it serves |
| --- | --- | --- |
| HTTP | `8580` | The application unencrypted, even with HTTPS on. It is the fallback access |
| HTTPS | `8543` | Nothing until the certificate is issued, then a test page and, once enabled, the application |

Turn it on in **Ajustes > Conexion**, with no restart:

1. Review the **names** used to reach the server. The LAN IP is suggested; `localhost` and `127.0.0.1` are always included. Only one IP can be validated; use a name for the others.
2. Click **Emitir el certificado**. Caddy issues it with its own certificate authority (CA).
3. Click **Descargar la CA** and install it on each device. The panel explains how on Windows, macOS, iOS, Android and Firefox.
4. Click **Comprobar en este aparato**. **Probar desde el servidor** validates each name and shows the expiry date.
5. Click **Activar HTTPS**. It is refused if the certificate doesn't cover the address you are using.

The state is kept in `data/tls/estado.json` and the CA in the `caddy_data` volume, so recreating the containers doesn't force you to reinstall it. Caddy's admin API is only reachable inside the Compose network. Don't share this Caddy with other projects: WebsTools loads its whole configuration and would delete the other sites.

### Client certificates

The HTTPS port can require each user to present their own certificate (mutual TLS):

1. In **Usuarios y certificados de cliente**, enter a name and create the user. A `.p12` file is downloaded and its password is shown only once. The server doesn't keep the private key: if it's lost, revoke it and create another.
2. Install the `.p12` on the device, along with the CA.
3. Click **Exigir certificado en el HTTPS**. At least one valid user is needed.

Revoking cuts off access immediately. The last valid user can't be revoked while the certificate is required. Certificates are valid for 365 days and the panel warns when fewer than 30 remain. The HTTP port doesn't ask for a certificate.

From the server:

```bash
docker exec webtools python -m clientes_tls desactivar   # stop requiring it
docker exec webtools python -m clientes_tls estado       # users and whether it is required
```

### Changing the ports

In **Ajustes > Conexion > HTTPS**. Docker only publishes ports when containers are created, so the change stays pending until you click **Aplicar ahora**, which needs the watcher, or run the startup script on the server. The HTTPS port can't be changed while HTTPS is on.

The value set in Settings comes first, then `config.ini`, then `8580` and `8543`. Ports range from 1024 to 65535. Don't define `PORT` or `CADDY_HTTPS_PORT` by hand: `tools/puertos.py` works them out. With `install.sh`, change `[server] port` and run it again.

## Configuration

Default values live in `config.ini` and are read at startup. **Ajustes > Limites** changes those marked "Yes" without a restart, stores them in `data/ajustes/limites.json` and they override `config.ini`. Only values that differ are stored; **Restablecer** deletes that file.

| Key | Default | On the web | What it does |
| --- | --- | --- | --- |
| `[server] host` | `0.0.0.0` | No | Interface it listens on |
| `[server] port` | `8580` | Conexion | HTTP port |
| `[server] debug` | `false` | No | Flask debug mode |
| `[server] hostsPermitidos` | Empty | No | Accepted host names, separated by commas |
| `[https] puerto` | `8543` | Conexion | HTTPS port, Docker only |
| `[app] secretKey` | Example value | No | Key that signs the sessions. Use `SECRET_KEY` in `.env` |
| `[app] maxUploadMb` | `256` | Yes | Maximum upload size, up to 1 TB. Best kept below half of `memoriaMb` |
| `[app] ajustesPassword` | Empty | No | Settings password |
| `[app] ajustesSesionDias` | `30` | No | Session length in days |
| `[app] rateLimitStorageUri` | `memory://` | No | Where requests are counted. Several processes need Redis |
| `[dev] maxErrores` | `100` | No | Distinct errors in the Dev panel |
| `[dev] maxLineasLog` | `2000` | No | Log lines in the Dev panel |
| `[dev] nivelLogs` | `INFO` | No | Minimum level of those lines. The console stays at WARNING |
| `[osint] timeoutSegundos` | `5` | Yes | Timeout of each OSINT query |
| `[osint] geolocalizacionUrl` | `http://ip-api.com/json/` | No | Geolocation service |
| `[osint] sherlockSitiosUrl` | Sherlock repository | No | Site list for Buscar Usuario, refreshed once a day. If empty, uses the bundled copy |
| `[osint] permitirRedesInternas` | `false` | No | Lets OSINT visit internal IPs |
| `[osint] virusTotalClave`, `abuseIpdbClave` | Empty | No | Reputation keys for anyone who doesn't enter their own. They use your quota; better in `.env` |
| `[limites] maxCaracteresCampo` | `1000000` | Yes | Characters per field |
| `[limites] maxPuertos` | `1024` | Yes | Ports per scan. Applied when the tools are reloaded |
| `[limites] maxCantidadBip39` | `10` | No | BIP39 phrases per request |
| `[limites] rateLimitDefecto` | `20 per minute` | Yes | General limit per IP |
| `[limites] rateLimitOsint` | `15 per minute` | Yes | OSINT limit |
| `[limites] rateLimitPesadas` | `3 per minute` | Yes | Limit for heavy tools |
| `[limites] maxStreamsVlc` | `4` | Yes | Simultaneous VLC streams. Each one takes up a thread |
| `[compartir] maxTotalMb` | `1024` | No | MB used by all shared files |
| `[compartir] maxActivos` | `50` | No | Files shared at the same time |
| `[sandbox] plazoSegundos` | `60` | Yes | Time limit of each analysis. Analizar Macros has 30 s |
| `[sandbox] memoriaMb` | `1536` | Yes | Memory of each analysis, Linux only |
| `[sandbox] maxMegapixeles` | `100` | Yes | Megapixels per image. Hiding files in images above 40 may need more memory |
| `[sandbox] exigirAislamiento` | `true` | Yes | Returns 503 if the kernel can't isolate the analysis. Turning it off lowers security |
| `[sandbox] maxSimultaneos` | `3` | Yes | Simultaneous analyses. Each can reach `memoriaMb` |
| `[sandbox] esperaSegundos` | `10` | Yes | Queue wait before the 503 |
| `[sandbox] maxEnEspera` | `3` | Yes | Requests that can queue. Each one takes up a thread |
| `[sandbox] servidorFork` | `true` | Yes | Uses the fork server, Linux only |
| `[proxy] confiarXForwardedFor` | `false` | No | Reads the client IP from `X-Forwarded-For`. Turn it on only behind a reverse proxy |
| `[actualizaciones] canal` | `release` | No | Announces the latest release, or the branch with `rama` |
| `[actualizaciones] repoGithub` | `FranciscoFdez05/WebsTools` | No | Repository to compare against |
| `[actualizaciones] rama` | `main` | No | Branch to check. It must be the one the server follows |
| `[actualizaciones] cacheSegundos` | `3600` | No | How long GitHub's response is remembered |
| `[actualizaciones] timeoutSegundos` | `5` | No | Timeout of the GitHub query |
| `[actualizaciones] permitirAplicar` | `true` | No | Allows **Traer cambios ahora**. Always off under Docker |
| `[estado] timeoutSegundos` | `10` | No | Timeout of the header's requests |
| `[estado] ipPublicaUrl` | Cloudflare | No | Service that returns the public IP |
| `[estado] ipPublicaCacheSegundos` | `600` | No | How long the public IP is remembered |
| `[estado] velocidadUrl` | `https://speed.cloudflare.com` | No | Speed test service |
| `[estado] velocidadMbBajada`, `velocidadMbSubida` | `25`, `10` | No | Maximum MB of each phase |
| `[estado] velocidadSegundosMax` | `10` | No | Maximum length of each phase |
| `[estado] velocidadEsperaSegundos` | `60` | No | Wait between two tests |

### Environment variables

They take priority over `config.ini`. Under Docker, the first four rows and the memory are set in `.env`; the scripts and Compose set the rest.

| Variable | What it does |
| --- | --- |
| `SECRET_KEY` | Key that signs the sessions. Generated by the scripts |
| `AJUSTES_PASSWORD` | Settings password |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Reputation keys |
| `FLASK_DEBUG` | Debug mode |
| `WEBTOOLS_MEM_LIMIT` | Container memory, `2g` by default |
| `WEBTOOLS_THREADS` | gunicorn threads in the image, 8 by default |
| `WEBTOOLS_HOST`, `WEBTOOLS_PORT` | Application interface and port |
| `WEBTOOLS_CONFIAR_X_FORWARDED_FOR` | Same as `confiarXForwardedFor`. Compose turns it on because Caddy is always in front |
| `WEBTOOLS_PERMITIR_APLICAR` | Same as `permitirAplicar`. Compose turns it off |
| `WEBTOOLS_LAN_IP` | Server IP suggested for the certificate |
| `CADDY_ADMIN_URL`, `CADDY_HTTPS_PORT` | Connection to Caddy and published HTTPS port |

### Files of several GB

An analysis takes several times the size of the file. Under Docker, raise `WEBTOOLS_MEM_LIMIT` in `.env` (for example, `WEBTOOLS_MEM_LIMIT=16g`), without exceeding the free RAM, and run the startup script again. For accounts, also raise **Memoria (MB)** in Ajustes > Limites. If memory runs out, the kernel stops the analysis and may restart the web.

## Installation in detail

### Native packages

The Docker image includes them and `install.sh` installs them with `apt`.

| Package | Used by |
| --- | --- |
| `libmagic1` | Detectar Tipo Real |
| `libzbar0` | QR Reader |
| `libimage-exiftool-perl` | Viewing, editing and removing metadata |
| `ffmpeg` | Video downloader and VLC streams |
| `wget` | Descargador de Paginas Web |
| `iputils-ping` | Ping and Barrido de la LAN |
| `traceroute` | Traceroute |
| `nmap` | Escaner nmap |

### Published image

`webstools.sh` creates the `.env` file with a `SECRET_KEY`, generates the Settings password, works out the ports and starts the containers. It waits up to 180 seconds for them to respond. The configuration stays in `config.ini` and the data in `data/`; no update touches them.

### `docker-up.sh`

1. Creates the `.env` file with a random `SECRET_KEY`, or changes it if it still has the example value.
2. Generates the Settings password if it's missing.
3. Works out the ports and the LAN IP.
4. Builds the image, tags it with the version and starts the containers.

### `install.sh`

1. Installs the native packages, `git`, `python3-venv` and `python3-pip`.
2. Looks for Python 3.11 or later and creates `.venv`. On Ubuntu 22.04, which ships 3.10, it stops and explains how to install a newer one from the deadsnakes PPA.
3. Generates the `.env` file, readable only by your user.
4. Registers the `webstools` service under your user and starts it.
5. Opens the port if `ufw` is active.
6. Waits up to 60 seconds for `/healthz` to respond and, if it doesn't, shows the log.
7. Installs the update watcher.

You can run it as many times as you need. You have to do so after changing the port.

### Unprivileged container

`docker-entrypoint.sh` starts as root only to hand `data/` over to the project's owner, then launches the application as that user. The code is mounted read-only and only `data/` is writable. The container uses `no-new-privileges`, at most 2 GB of memory and 512 processes, and restarts by itself if it goes down.

## Updates

| Installation | Command | Wait |
| --- | --- | --- |
| Published image | `./webstools.sh --actualizar` | 180 s |
| Docker from the repository | `./docker-update.sh` | 90 s |
| Without Docker | `./install.sh --actualizar` | 60 s |

All three check `/healthz` and go back to the previous version if the new one doesn't respond in that time.

- `webstools.sh --actualizar 2.6.0` installs a specific version, including an earlier one.
- `docker-update.sh --sin-pull` rebuilds and checks without downloading anything. Each version is kept as `webstools:<version>`, so rolling back is immediate.
- `docker-update.sh` and `install.sh` set aside changes to `config.ini` and put them back afterwards. If other files have been modified or the branch has diverged, they stop without touching anything.

### From the web

The version number in the header opens a menu with the installed and published versions. The update window shows the changelog entries and the progress step by step; you can close it and resume with **Ver como va**. Settings has two options:

- **Actualizacion completa** (full update): does the same as your installation's command. The application can't restart itself, so it leaves a signal in `data/tmp/` that the watcher picks up every 30 seconds.
- **Traer cambios ahora** (pull changes now): does a quick `git pull`, without installing dependencies or restarting. It only works without Docker, from a git clone with the `origin` remote and no local changes.

Both require a Settings session. To stop anyone from updating from the web, set `permitirAplicar = false` and don't install the watcher.

### The watcher

`install.sh` installs it automatically. With Docker you install it once:

```bash
sudo ./tools/actualizador/instalar-vigilante.sh
```

- If it shows no sign of life for more than 5 minutes, the panel warns you. Check `sudo journalctl -u webstools-actualizador -n 20`. The usual cause is that root owns `data/tmp`: fix it with `sudo chown -R "$USER": data/tmp` or by installing it again.
- With `install.sh`, if your user needs a password for `sudo`, the watcher only updates the code and the Python dependencies. If system packages or the service have to change, it says so and you need to run `./install.sh --actualizar` over SSH.

## Administration

### Containers

```bash
docker compose logs -f webtools    # application logs
docker compose logs -f caddy       # proxy logs
docker compose restart webtools    # restart
docker compose ps                  # status and health
docker compose down                # stop and remove the containers
```

### systemd service

```bash
sudo systemctl status webstools    # status
sudo journalctl -u webstools -f    # logs
sudo systemctl restart webstools   # restart
sudo systemctl stop webstools      # stop until the server's next boot
```

### Reloading the tools

**Actualizar herramientas**, in Ajustes > Sistema, reads the catalogue again without a restart and shows the tools added or removed. Use it after editing names, descriptions or fields. A tool with a new route needs the application to be restarted.

### Maintenance mode

**Ajustes > Sistema** closes the web to everyone except the administrator. Everyone else sees the message you choose, and APIs return 503 with `Retry-After`. Settings, the Dev panel, the sign-in page, `/healthz` and static files stay open. It survives a restart.

### Dev panel

The **Dev** button in the header only appears with access to Settings. Everything lives in memory and is lost on restart.

| Tab | What it shows |
| --- | --- |
| Errores | Startup, catalogue, reload, execution and browser failures, with their trace and how often they repeat |
| Logs | Latest log lines, with filters, pause and follow. They may include client IPs |
| Procesos | Running programs and VLC streams. Lets you stop streams, `git` commands and analyses created by the fork server |
| Sandbox | Analyses running and queued, isolation and fork server status |
| Entorno | Whether `.venv` works and with which Python. Lets you rebuild it, except in Docker |

If the application doesn't start because `.venv` is broken, rebuild it from the terminal with `python3 tools/recrear_venv.py` (`py -3.13 tools/recrear_venv.py` on Windows). If anything fails, the previous one is kept.

JavaScript errors are only collected in the administrator's browser, up to 20 distinct ones per page.

## API

Each tool runs with `POST /<category>/api/<tool>`. The body is a JSON object, or a `multipart/form-data` form if it carries a file. Field names are the ones declared by `TOOLS` in the category's `routes.py`.

```bash
curl -X POST http://localhost:8580/redes/api/cidr \
  -H "Content-Type: application/json" \
  -d '{"cidr": "192.168.1.0/24"}'
```

Errors always have the form `{"error": "message", "codigo": 400}`.

| Code | Reason |
| --- | --- |
| 400 | Invalid data or host name not allowed |
| 401 | Sign-in required |
| 403 | Cross-site request, or internal IP without a Settings session |
| 413 | File too large |
| 429 | Rate limit reached |
| 500 | Internal tool error |
| 503 | Server busy, no isolation or under maintenance |

`GET /healthz` returns the status, the version and the number of tools. It responds 200 with `"estado": "ok"`, and 503 with `"degradado"` if a category failed to load (listed in `categoriasNoCargadas`) or with `"error"` if there are no tools.

### Administration routes

They need access to Settings, except the status routes and the version check.

| Route | Purpose |
| --- | --- |
| `GET /api/estado/sistema` | Header metrics |
| `GET`, `POST /api/estado/velocidad` | Last speed test, or a new one |
| `GET /api/ajustes/version` | Installed and published versions. `?forzar=1` skips the cache |
| `POST /api/ajustes/password` | Change the password |
| `POST /api/ajustes/limites`, `/limites/restablecer` | Save or reset the limits |
| `POST /api/ajustes/modos` | Maintenance mode: `{"mantenimiento": {"activo": true, "mensaje": "..."}}` |
| `POST /api/ajustes/actualizar-herramientas` | Reload the catalogue |
| `POST /api/ajustes/actualizar-app` | Pull changes with `git pull` |
| `POST /api/ajustes/actualizar-app-completa` | Request the full update |
| `GET /api/ajustes/actualizacion-estado` | Update progress |
| `GET`, `POST /api/ajustes/cuentas` | List or create accounts |
| `POST /api/ajustes/cuentas/exigir` | Require sign-in |
| `POST /api/ajustes/cuentas/<name>/limite`, `/password`, `/borrar` | Change or delete an account |
| `/api/tls`, `/api/tls/*` | HTTPS, ports, CA and client certificates |
| `GET /api/dev/errores`, `POST /api/dev/errores/limpiar` | Dev panel errors |
| `POST /api/dev/errores/navegador` | JavaScript errors, up to 30 per minute |
| `GET /api/dev/logs?desde=&nivel=&texto=`, `POST /api/dev/logs/limpiar` | Logs |
| `GET /api/dev/procesos`, `POST /api/dev/procesos/<id>/matar` | Processes |
| `POST /api/dev/streams/<id>/finalizar` | Stop a VLC stream |
| `GET /api/dev/sandbox` | Isolated process status |
| `GET /api/dev/entorno`, `/api/dev/entorno/progreso` | Status of `.venv` and of its rebuild |
| `POST /api/dev/entorno/recrear` | Rebuild `.venv`: `{"version": "3.13.9"}` |

## Stored data

Everything is in `data/`, which is not under version control. Under Docker it is the only writable folder.

| Path | Contents |
| --- | --- |
| `data/ajustes/password.json` | Hash of the Settings password |
| `data/ajustes/limites.json` | Limits changed from the web |
| `data/ajustes/modos.json` | Maintenance mode |
| `data/cuentas/cuentas.json` | Accounts, with hashed passwords |
| `data/tls/estado.json` | HTTPS ports, names and state |
| `data/tls/clientes/` | Client CA and certificates |
| `data/compartidos/` | Files shared by QR code: encrypted `<id>.bin` and `<id>.json` with their metadata |
| `data/estado/velocidad.json` | Last speed test |
| `data/tmp/` | Watcher signals and published version cache |

Files shared by QR code contain a 12-byte IV followed, encrypted with AES-256-GCM, by the header length (32-bit big-endian integer), the JSON header and the file.

## Development

The manual installation is in the [README](README.en.md#from-source-for-development). On Windows the application starts with a warning: tools that use the native packages fail and there is no kernel isolation.

### Tests

```bash
pytest
```

On Windows, tests that depend on Linux, `libmagic` or `exiftool` are skipped. The CI runs the full suite on Linux and checks:

- Python 3.11, 3.12 and 3.13 on x86-64, and Python 3.11 on ARM64.
- The image build on both architectures, its startup, and the installation from the release package.
- `install.sh` on a clean Ubuntu, the service, the watcher and a second run.

### Adding a tool

1. Write the logic in `logic.py`, or in another module of the category.
2. Add the entry to `TOOLS` in `routes.py` and create its `POST /api/<tool>` route. Each field has `nombre`, `tipo` and `etiqueta`, and accepts these keys:

   | Key | What it does |
   | --- | --- |
   | `placeholder` | Example inside the field. If missing, taken from a label ending in `(ej. ...)` |
   | `ayuda` | Note below the field. If missing, taken from any other closing parenthesis, such as `(4-128)` |
   | `requerido` | Required field. Files and single fields are required by default |
   | `defecto` | Initial value |
   | `sensible` | Stops the browser from remembering the value |

3. Draw the `icono` as an SVG line drawing on a 24x24 grid and generate the files. It only uses the standard library:

   ```bash
   python tools/generar_iconos_herramientas.py
   ```

4. Document the tool in `docs/DOCUMENTACION.md`, in the same position as in `TOOLS`, with the anchor `<category>-<tool>` and the screenshot in `static/img/documentacion/<category>/<tool>.webp`. The screenshot must not show your public IP or details of your network.
5. Add tests in `tests/`. `test_iconos_herramientas.py` and `test_documentacion.py` fail if the icon or the documentation is missing.

The MAC vendor database is refreshed with `python tools/generar_oui.py`.

## Publishing

The version lives only in `version.py` and follows [semantic versioning](https://semver.org/): patch for fixes, minor for compatible features and major for changes that break an installation.

1. Change `VERSION` in `version.py`.
2. Update the number in `README.md` and `README.en.md`: the badge and the download. The CI checks the badge.
3. Add the `## [X.Y.Z] - date` section to `CHANGELOG.md`. It becomes the release text and the changes shown in the update window.
4. Push the changes to `main` and wait for the CI to pass.
5. Push the tag:

   ```bash
   git tag -a vX.Y.Z -m "WebsTools X.Y.Z"
   git push origin vX.Y.Z
   ```

6. When the workflow finishes, review the draft in **Releases** and publish it, or use `gh release edit vX.Y.Z --draft=false --latest`.

`release.yml` repeats the CI, checks that the tag, `version.py` and the README match, and produces:

| Output | Contents |
| --- | --- |
| `ghcr.io/franciscofdez05/webstools:X.Y.Z` | Image for amd64 and arm64 |
| `webstools-docker-X.Y.Z.tar.gz` | Package to install without cloning |
| `SHA256SUMS` | Hashes of the packages |

It also publishes the package and the image with a leading "v" (`webstools-docker-vX.Y.Z.tar.gz` and `:vX.Y.Z`), the names the 2.5.0 updater looks for. When the draft is published, `latest.yml` moves `:latest` to the new version.

A published version is never replaced: it is fixed with a new one. Servers announce it once the release is no longer a draft, after `cacheSegundos` at most. Cloned installations update to whatever is on `main`, so don't push unfinished work there. If the project is published from another account, GitHub creates the image as private: you have to make it public once in the package settings.
