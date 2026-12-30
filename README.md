<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-238636?style=for-the-badge" alt="Español (idioma actual)" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-30363D?style=for-the-badge" alt="Read in English" /></a>
</p>

<p align="center">
	<img src="static/img/logo.svg" alt="Logo de WebsTools" width="140" />
</p>

<h1 align="center">WebsTools</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/WebsTools/releases/latest"><img src="https://img.shields.io/badge/versi%C3%B3n-2.6.0-3DDC97" alt="Versión 2.6.0" /></a>
	<a href="https://github.com/FranciscoFdez05/WebsTools/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/WebsTools/ci.yml?branch=main&label=CI&logo=github" alt="Estado de la CI" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/licencia-MIT-blue" alt="Licencia MIT" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Compatible con Linux" />
	<img src="https://img.shields.io/badge/arquitectura-x64%20%7C%20ARM64-6E7681" alt="Arquitecturas x64 y ARM64" />
	<img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB" alt="Python 3.11, 3.12 y 3.13" />
	<img src="https://img.shields.io/badge/Docker-Compose-2496ED" alt="Docker Compose" />
</p>

WebsTools reúne 130 herramientas web de ciberseguridad y administración de sistemas: análisis de archivos, criptografía, OSINT, redes, texto, utilidades, descargas y formato de código. Se instala en un servidor Linux de tu red, con Docker o como servicio de systemd, y se usa desde el navegador de cualquier dispositivo sin instalar nada en él.

> [!NOTE]
> WebsTools es un proyecto independiente. No es un producto oficial de Cloudflare, Docker, GitHub, VideoLAN, VirusTotal, AbuseIPDB, YouTube ni de las demás marcas que menciona, ni está respaldado por esas empresas.

<p align="center">
	<img src="assets/preview.png" alt="Ventana principal de WebsTools" width="840" />
</p>

## ✨ Características ✨

| Categoría | Herramientas | Qué incluye |
| --- | --- | --- |
| Análisis de archivos | 20 | Hashes, tipo real, entropía, metadatos, esteganografía, cifrado, PDF, macros, ejecutables, PCAP y YARA |
| Criptografía | 18 | RSA, AES, JWT, certificados, TOTP, claves SSH y poscuánticas, BIP39 y cifrados clásicos |
| OSINT | 27 | WHOIS, DNS, SPF/DKIM/DMARC, subdominios, usuarios, puertos, CVE, listas negras y reputación |
| Redes | 20 | Subredes, VLSM, MAC, ping, traceroute, nmap, barrido y descubrimiento de la LAN |
| Texto | 11 | Codificación, contraseñas, UUID, comparador, IoC, regex y ASCII Art |
| Utilidades | 17 | Probador de API, QR, fechas, cron, chmod, `docker run` a Compose, logs y auditoría de configuraciones |
| Descargas | 5 | Vídeo y audio, stream para VLC, archivos, páginas web y envío cifrado por QR |
| JSON y programación | 12 | Formato, validación, conversión, JSONPath, diff, SQL y ofuscación de JavaScript |

La lista completa, con lo que hace cada una, está en la [documentación](DOCUMENTACION.md#herramientas).

- **Cifrado de archivos compatible:** además del formato propio (AES-256-GCM), cifra y descifra OpenPGP, age, ZIP AES-256 y OpenSSL, y da el código para descifrarlos en Python, Node.js, PHP, Java, C#, Go, Ruby o la terminal, según el formato.
- **Buscador y recientes:** la portada filtra todas las herramientas y recuerda las seis últimas que has abierto en ese navegador.
- **Resultados legibles:** fichas y tablas con copia en un clic, descarga del resultado y la respuesta JSON original. Los errores se explican en el propio panel.
- **Archivos en un proceso aislado:** cada archivo subido se analiza en un proceso de un solo uso, con plazo y topes de memoria. En Linux, el kernel le impide usar la red y leer el resto del disco.
- **Protección de la web:** límite de peticiones por IP, cabeceras de seguridad y rechazo de peticiones de otras webs y de nombres de host desconocidos.
- **HTTPS propio (solo Docker):** se activa desde Ajustes, con su autoridad de certificación y acceso opcional por certificado de cliente.
- **Cuentas de usuario:** acceso solo a las herramientas y con límite de subida por cuenta.
- **Actualización desde la web:** avisa de cada versión, enseña qué trae, la instala y vuelve a la anterior si no arranca.
- **Administración:** estado del servidor en la cabecera, modo mantenimiento y panel Dev con errores, logs, procesos y entorno de Python.

## 🖥 Requisitos

**Para usarlo**, un servidor Linux con los puertos `8580` (HTTP) y `8543` (HTTPS) libres, y una de estas opciones:

| Instalación | Necesita |
| --- | --- |
| Imagen publicada | Docker con Compose 2.24.4 o superior, `curl` y `tar`, en x86-64 o ARM de 64 bits |
| Docker desde el repositorio | Docker con Compose v2, `git` y Python 3 en el servidor |
| Sin Docker | Ubuntu Server 24.04 o Debian 12 con `sudo`. En Ubuntu 22.04 hay que añadir antes Python 3.11 |

El análisis de archivos exige Linux 5.13 o superior con Landlock; Ubuntu 22.04, Ubuntu 24.04 y Debian 12 lo cumplen. En los dispositivos que lo usan basta un navegador.

**Para desarrollarlo**, Python 3.11 o superior y los paquetes nativos de la [instalación manual](#desde-el-código-para-desarrollo). En Windows arranca, pero fallan las herramientas que dependen de esos paquetes.

## 📦 Guía de instalación ⚙

### Con la imagen publicada (recomendada)

No hay que clonar el repositorio ni compilar nada.

1. Descarga y descomprime el paquete de la release:

   ```bash
   curl -fsSLO https://github.com/FranciscoFdez05/WebsTools/releases/download/v2.6.0/webstools-docker-2.6.0.tar.gz
   tar -xzf webstools-docker-2.6.0.tar.gz
   cd webstools
   ```

2. Arráncalo:

   ```bash
   ./webstools.sh
   ```

3. Guarda la contraseña de Ajustes que aparece en la terminal. También queda en el archivo `.env`.
4. Abre `http://<ip-del-servidor>:8580` en cualquier dispositivo de la red.

### Con Docker desde el repositorio

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./docker-up.sh
```

El script crea el `.env` con sus claves, construye la imagen, arranca los contenedores y muestra la dirección. No uses `docker compose up` directamente: faltarían las variables que prepara el script y el arranque falla a propósito.

### En Ubuntu Server o Debian sin Docker

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./install.sh
```

Ejecútalo con tu usuario normal; pide `sudo` cuando lo necesita. Instala los paquetes del sistema, crea el entorno de Python y registra el servicio `webstools`, que arranca con el servidor.

### Desde el código, para desarrollo

```bash
sudo apt-get install python3-venv libmagic1 libzbar0 libimage-exiftool-perl ffmpeg wget iputils-ping traceroute nmap
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### Actualizar

| Instalación | Comando |
| --- | --- |
| Imagen publicada | `./webstools.sh --actualizar` |
| Docker desde el repositorio | `./docker-update.sh` |
| Sin Docker | `./install.sh --actualizar` |

Los tres vuelven solos a la versión anterior si la nueva no responde. Para actualizar también desde la web con Docker, instala una vez el vigilante:

```bash
sudo ./tools/actualizador/instalar-vigilante.sh
```

## 📋 Guía de uso 🕹

### Primeros pasos

1. Abre `http://<ip-del-servidor>:8580`.
2. Elige una categoría o pulsa `/` para buscar una herramienta.
3. Rellena el formulario y pulsa **Ejecutar**.
4. Copia un valor con un clic, o usa **Copiar**, **Guardar .json** o **Ver JSON** para el resultado completo.

<p align="center">
	<img src="assets/herramienta.png" alt="Auditor de Configuraciones con el resultado de revisar un sshd_config" width="840" />
</p>

| Acción | Cómo |
| --- | --- |
| Buscar desde la portada | `/` |
| Abrir la primera coincidencia | `Enter` |
| Limpiar la búsqueda | `Esc` |
| Ejecutar la herramienta | `Ctrl + Enter` |
| Repetir los últimos valores | **Autocompletar** |
| Guardar unos valores con nombre | **Datos guardados** |
| Leer la guía de una herramienta | **Documentacion**, en su cabecera |
| Ocultar la IP pública | Un clic en ella la emborrona, otro la oculta y otro la muestra |

Los valores guardados se quedan en el navegador. Las contraseñas, claves y frases BIP39 nunca se guardan.

### Ajustes

El icono del engranaje abre Ajustes. Se entra con el usuario `root` y la contraseña que generó la instalación (`AJUSTES_PASSWORD` en `.env`).

<p align="center">
	<img src="assets/ajustes.png" alt="Límites de WebsTools en la pantalla de Ajustes" width="840" />
</p>

Los valores por defecto están en `config.ini`. Lo que se cambia desde la web tiene prioridad.

| Ajuste | Por defecto | Dónde se cambia |
| --- | --- | --- |
| Puerto HTTP | `8580` | Ajustes > Conexion, o `[server] port` |
| Puerto HTTPS | `8543` | Ajustes > Conexion, o `[https] puerto` |
| HTTPS | Desactivado | Ajustes > Conexion (solo Docker) |
| Subida máxima | 256 MB | Ajustes > Limites, o `[app] maxUploadMb` |
| Peticiones por minuto e IP | 20; 15 en OSINT; 3 en las pesadas | Ajustes > Limites, o `[limites]` |
| Exigir inicio de sesión | Desactivado | Ajustes > Cuentas |
| Memoria del contenedor | `2g` | `WEBTOOLS_MEM_LIMIT` en `.env` |
| Claves de VirusTotal y AbuseIPDB | Vacías | `VIRUSTOTAL_API_KEY` y `ABUSEIPDB_API_KEY` en `.env` |

Tras editar `config.ini` o `.env`, vuelve a ejecutar `./webstools.sh`, `./docker-up.sh` o `./install.sh`, según tu instalación. Todas las opciones están en la [documentación](DOCUMENTACION.md#configuración).

### Limitaciones

- Ping, traceroute, nmap y los banners solo llegan a IP internas con la sesión de Ajustes iniciada. El barrido, el descubrimiento de servicios y NetBIOS la exigen siempre.
- En Docker no funcionan Wake-on-LAN ni el descubrimiento de servicios, y el barrido no muestra las MAC: el contenedor no ve la LAN directamente.
- **Compartir por QR** necesita HTTPS, porque los navegadores solo cifran en páginas seguras.
- Los archivos se analizan en memoria. Para subir archivos de varios GB, aumenta `WEBTOOLS_MEM_LIMIT` y los límites de Ajustes.
- No uses las herramientas BIP39 para carteras con fondos reales: la frase pasa por el servidor.
- La interfaz está solo en español.

### Problemas frecuentes

| Problema | Solución |
| --- | --- |
| No abre desde otro equipo | Abre los puertos: `sudo ufw allow 8580/tcp` y `sudo ufw allow 8543/tcp` |
| «Nombre de host no permitido» | Entra por IP o añade el nombre a `[server] hostsPermitidos` |
| Ajustes pide un código | No hay contraseña creada. El código está en el log: `docker logs webtools` o `sudo journalctl -u webstools` |
| Las herramientas de archivos responden 503 | El servidor está ocupado o el kernel no admite el aislamiento; el log dice cuál de los dos |
| La actualización completa no avanza | Instala el vigilante o mira `sudo journalctl -u webstools-actualizador -n 20` |
| El certificado HTTPS deja de valer | Entra por el puerto HTTP, que sigue abierto |

### Documentación

- [Documentación completa](DOCUMENTACION.md)
- [Historial de cambios](CHANGELOG.md)

## 🤝 Contribuciones 🤝

Si encuentras un fallo o echas en falta una herramienta, abre un issue. Para proponer un cambio:

1. Haz un fork y crea una rama (`git checkout -b feature/mi-herramienta`).
2. Sigue las convenciones: nombres en `camelCase`, código y comentarios en español sin tildes, y la lógica separada de las rutas.
3. Si añades una herramienta, regístrala, genera su icono y documéntala como explica [Añadir una herramienta](DOCUMENTACION.md#añadir-una-herramienta).
4. Acompaña el cambio con tests y comprueba que pasan todos:

   ```bash
   pytest
   ```

5. Abre un pull request que explique qué aporta.

### Publicar una versión

1. Sube `VERSION` en `version.py` y actualiza el número en los dos README: la insignia, que comprueba la CI, y la descarga.
2. Añade la sección `## [X.Y.Z] - fecha` a `CHANGELOG.md`.
3. Sube los cambios a `main` y espera a que pase la CI.
4. Sube la etiqueta `vX.Y.Z`. El flujo de publicación repite las pruebas, sube la imagen y crea la release en borrador.
5. Revisa el borrador y publícalo.

El proceso completo está en la [documentación](DOCUMENTACION.md#publicación).

## 📜 Licencia

WebsTools se distribuye bajo la [licencia MIT](LICENSE).

Buscar Usuario usa las reglas del proyecto [Sherlock](https://github.com/sherlock-project/sherlock), Comprobar Email usa [holehe](https://github.com/megadose/holehe) y la base de fabricantes por MAC procede de los registros públicos del IEEE. Cada dependencia conserva su propia licencia.

La imagen Docker incluye componentes con licencia GPLv3 (holehe y pcodedmp), por lo que la imagen en conjunto se distribuye según esa licencia. Los avisos están en `/app/THIRD-PARTY-NOTICES.txt`, dentro de la imagen.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
