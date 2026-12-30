<p align="center">
	<a href="README.md"><img src="https://img.shields.io/badge/Espa%C3%B1ol-30363D?style=for-the-badge" alt="Leer en español" /></a>
	<a href="README.en.md"><img src="https://img.shields.io/badge/English-238636?style=for-the-badge" alt="English (current language)" /></a>
</p>

<p align="center">
	<img src="static/img/logo.svg" alt="WebsTools logo" width="140" />
</p>

<h1 align="center">WebsTools</h1>

<p align="center">
	<a href="https://github.com/FranciscoFdez05/WebsTools/releases/latest"><img src="https://img.shields.io/badge/version-2.6.0-3DDC97" alt="Version 2.6.0" /></a>
	<a href="https://github.com/FranciscoFdez05/WebsTools/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/FranciscoFdez05/WebsTools/ci.yml?branch=main&label=CI&logo=github" alt="CI status" /></a>
	<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
</p>

<p align="center">
	<img src="https://img.shields.io/badge/Linux-compatible-E95420" alt="Runs on Linux" />
	<img src="https://img.shields.io/badge/architecture-x64%20%7C%20ARM64-6E7681" alt="x64 and ARM64 architectures" />
	<img src="https://img.shields.io/badge/Python-3.11%20%7C%203.12%20%7C%203.13-3776AB" alt="Python 3.11, 3.12 and 3.13" />
	<img src="https://img.shields.io/badge/Docker-Compose-2496ED" alt="Docker Compose" />
</p>

WebsTools brings together 130 web tools for cybersecurity and system administration: file analysis, cryptography, OSINT, networking, text, utilities, downloads and code formatting. It installs on a Linux server on your network, with Docker or as a systemd service, and you use it from any device's browser without installing anything on it.

> [!NOTE]
> WebsTools is an independent project. It is not an official product of Cloudflare, Docker, GitHub, VideoLAN, VirusTotal, AbuseIPDB, YouTube or any other brand it mentions, nor is it endorsed by those companies.

<p align="center">
	<img src="assets/preview.png" alt="WebsTools main window" width="840" />
</p>

## ✨ Features ✨

| Category | Tools | What it covers |
| --- | --- | --- |
| File analysis | 20 | Hashes, real file type, entropy, metadata, steganography, encryption, PDFs, macros, executables, PCAP and YARA |
| Cryptography | 18 | RSA, AES, JWT, certificates, TOTP, SSH and post-quantum keys, BIP39 and classical ciphers |
| OSINT | 27 | WHOIS, DNS, SPF/DKIM/DMARC, subdomains, usernames, ports, CVEs, blocklists and reputation |
| Networking | 20 | Subnets, VLSM, MAC addresses, ping, traceroute, nmap, LAN sweep and discovery |
| Text | 11 | Encoding, passwords, UUIDs, text diff, IoCs, regex and ASCII art |
| Utilities | 17 | API tester, QR codes, dates, cron, chmod, `docker run` to Compose, logs and configuration audits |
| Downloads | 5 | Video and audio, VLC streaming, files, web pages and encrypted sharing by QR code |
| JSON and programming | 12 | Formatting, validation, conversion, JSONPath, diff, SQL and JavaScript obfuscation |

The full list, with what each tool does, is in the [documentation](DOCUMENTATION.en.md#tools).

- **Compatible file encryption:** besides its own format (AES-256-GCM), it encrypts and decrypts OpenPGP, age, AES-256 ZIP and OpenSSL files, and gives you the code to decrypt them in Python, Node.js, PHP, Java, C#, Go, Ruby or the terminal, depending on the format.
- **Search and recent tools:** the home page filters every tool and remembers the last six you opened in that browser.
- **Readable results:** cards and tables with one-click copy, a download of the result and the original JSON response. Errors are explained in the panel itself.
- **Files in an isolated process:** each uploaded file is analysed in a single-use process with a time limit and memory caps. On Linux, the kernel blocks its access to the network and the rest of the disk.
- **Web protection:** per-IP rate limiting, security headers, and rejection of cross-site requests and unknown host names.
- **Built-in HTTPS (Docker only):** you turn it on in Settings, with its own certificate authority and optional client certificate access.
- **User accounts:** access to the tools only, with an upload limit for each account.
- **Updates from the web:** it announces each version, shows what's new, installs it and rolls back if it fails to start.
- **Administration:** server status in the header, maintenance mode and a Dev panel with errors, logs, processes and the Python environment.

## 🖥 Requirements

**To use it**, a Linux server with ports `8580` (HTTP) and `8543` (HTTPS) free, and one of these options:

| Installation | Needs |
| --- | --- |
| Published image | Docker with Compose 2.24.4 or later, `curl` and `tar`, on x86-64 or 64-bit ARM |
| Docker from the repository | Docker with Compose v2, `git` and Python 3 on the server |
| Without Docker | Ubuntu Server 24.04 or Debian 12 with `sudo`. On Ubuntu 22.04 you need to add Python 3.11 first |

File analysis requires Linux 5.13 or later with Landlock; Ubuntu 22.04, Ubuntu 24.04 and Debian 12 all qualify. The devices that use it only need a browser.

**To develop it**, Python 3.11 or later and the native packages listed in the [manual installation](#from-source-for-development). It starts on Windows, but the tools that depend on those packages fail.

## 📦 Installation guide ⚙

### With the published image (recommended)

There is no repository to clone and nothing to build.

1. Download and extract the release package:

   ```bash
   curl -fsSLO https://github.com/FranciscoFdez05/WebsTools/releases/download/v2.6.0/webstools-docker-2.6.0.tar.gz
   tar -xzf webstools-docker-2.6.0.tar.gz
   cd webstools
   ```

2. Start it:

   ```bash
   ./webstools.sh
   ```

3. Save the Settings password shown in the terminal. It is also stored in the `.env` file.
4. Open `http://<server-ip>:8580` on any device on the network.

### With Docker from the repository

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./docker-up.sh
```

The script creates the `.env` file with its secrets, builds the image, starts the containers and prints the address. Don't run `docker compose up` directly: the variables the script prepares would be missing, and startup fails on purpose.

### On Ubuntu Server or Debian without Docker

```bash
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
./install.sh
```

Run it as your regular user; it asks for `sudo` when needed. It installs the system packages, creates the Python environment and registers the `webstools` service, which starts with the server.

### From source, for development

```bash
sudo apt-get install python3-venv libmagic1 libzbar0 libimage-exiftool-perl ffmpeg wget iputils-ping traceroute nmap
git clone https://github.com/FranciscoFdez05/WebsTools.git
cd WebsTools
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

### Updating

| Installation | Command |
| --- | --- |
| Published image | `./webstools.sh --actualizar` |
| Docker from the repository | `./docker-update.sh` |
| Without Docker | `./install.sh --actualizar` |

All three roll back to the previous version on their own if the new one doesn't respond. To update from the web as well when using Docker, install the watcher once:

```bash
sudo ./tools/actualizador/instalar-vigilante.sh
```

## 📋 User guide 🕹

### Getting started

1. Open `http://<server-ip>:8580`.
2. Pick a category, or press `/` to search for a tool.
3. Fill in the form and click **Ejecutar** (Run).
4. Copy a value with one click, or use **Copiar** (Copy), **Guardar .json** (Save) or **Ver JSON** (View JSON) for the whole result.

<p align="center">
	<img src="assets/herramienta.png" alt="Configuration auditor with the result of checking an sshd_config file" width="840" />
</p>

| Action | How |
| --- | --- |
| Search from the home page | `/` |
| Open the first match | `Enter` |
| Clear the search | `Esc` |
| Run the tool | `Ctrl + Enter` |
| Reuse the last values | **Autocompletar** |
| Save a named set of values | **Datos guardados** |
| Read a tool's guide | **Documentacion**, in its header |
| Hide the public IP | One click blurs it, another hides it and another shows it |

Saved values stay in the browser. Passwords, keys and BIP39 phrases are never saved.

### Settings

The gear icon opens Settings (**Ajustes**). Sign in as `root` with the password generated during installation (`AJUSTES_PASSWORD` in `.env`).

<p align="center">
	<img src="assets/ajustes.png" alt="WebsTools limits on the Settings screen" width="840" />
</p>

Default values live in `config.ini`. Anything you change from the web takes priority.

| Setting | Default | Where to change it |
| --- | --- | --- |
| HTTP port | `8580` | Ajustes > Conexion, or `[server] port` |
| HTTPS port | `8543` | Ajustes > Conexion, or `[https] puerto` |
| HTTPS | Off | Ajustes > Conexion (Docker only) |
| Maximum upload | 256 MB | Ajustes > Limites, or `[app] maxUploadMb` |
| Requests per minute and IP | 20; 15 for OSINT; 3 for heavy tools | Ajustes > Limites, or `[limites]` |
| Require sign-in | Off | Ajustes > Cuentas |
| Container memory | `2g` | `WEBTOOLS_MEM_LIMIT` in `.env` |
| VirusTotal and AbuseIPDB keys | Empty | `VIRUSTOTAL_API_KEY` and `ABUSEIPDB_API_KEY` in `.env` |

After editing `config.ini` or `.env`, run `./webstools.sh`, `./docker-up.sh` or `./install.sh` again, depending on your installation. Every option is in the [documentation](DOCUMENTATION.en.md#configuration).

### Limitations

- Ping, traceroute, nmap and service banners only reach internal IPs while you are signed in to Settings. The LAN sweep, service discovery and NetBIOS always require it.
- Under Docker, Wake-on-LAN and service discovery don't work, and the LAN sweep doesn't show MAC addresses: the container can't see the LAN directly.
- **Compartir por QR** (share by QR code) needs HTTPS, because browsers only encrypt on secure pages.
- Files are analysed in memory. To upload files of several GB, raise `WEBTOOLS_MEM_LIMIT` and the limits in Settings.
- Don't use the BIP39 tools for wallets that hold real funds: the phrase goes through the server.
- The interface is only available in Spanish.

### Troubleshooting

| Problem | Solution |
| --- | --- |
| It doesn't open from another device | Open the ports: `sudo ufw allow 8580/tcp` and `sudo ufw allow 8543/tcp` |
| "Nombre de host no permitido" (host name not allowed) | Use the IP address, or add the name to `[server] hostsPermitidos` |
| Settings asks for a code | No password has been created. The code is in the log: `docker logs webtools` or `sudo journalctl -u webstools` |
| File tools return 503 | Either the server is busy or the kernel doesn't support the isolation; the log tells you which |
| The full update doesn't progress | Install the watcher, or check `sudo journalctl -u webstools-actualizador -n 20` |
| The HTTPS certificate is no longer valid | Use the HTTP port, which stays open |

### Documentation

- [Full documentation](DOCUMENTATION.en.md)
- [Changelog](CHANGELOG.md)

## 🤝 Contributing 🤝

If you find a bug or miss a tool, open an issue. To propose a change:

1. Fork the repository and create a branch (`git checkout -b feature/my-tool`).
2. Follow the conventions: `camelCase` names, code and comments in Spanish without accents, and logic kept separate from the routes.
3. If you add a tool, register it, generate its icon and document it as described in [Adding a tool](DOCUMENTATION.en.md#adding-a-tool).
4. Include tests with your change and check that they all pass:

   ```bash
   pytest
   ```

5. Open a pull request explaining what it adds.

### Publishing a version

1. Bump `VERSION` in `version.py` and update the number in both READMEs: the badge, which the CI checks, and the download.
2. Add the `## [X.Y.Z] - date` section to `CHANGELOG.md`.
3. Push the changes to `main` and wait for the CI to pass.
4. Push the `vX.Y.Z` tag. The release workflow repeats the tests, uploads the image and creates a draft release.
5. Review the draft and publish it.

The full process is in the [documentation](DOCUMENTATION.en.md#publishing).

## 📜 License

WebsTools is released under the [MIT license](LICENSE).

Buscar Usuario uses the rules from the [Sherlock](https://github.com/sherlock-project/sherlock) project, Comprobar Email uses [holehe](https://github.com/megadose/holehe), and the MAC vendor database comes from the public IEEE registries. Each dependency keeps its own license.

The Docker image includes GPLv3 components (holehe and pcodedmp), so the image as a whole is distributed under that license. The notices are in `/app/THIRD-PARTY-NOTICES.txt`, inside the image.

---

<p align="center">Developed with ❤ by <a href="https://github.com/FranciscoFdez05">Francisco</a></p>
