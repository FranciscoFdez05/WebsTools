### Instalación

- **Instalación nueva con Docker** (x86-64 o ARM de 64 bits): descarga `webstools-docker-@VERSION@.tar.gz`, descomprímelo y ejecuta `./webstools.sh`.
- **Actualizar:** `./webstools.sh --actualizar`, `./docker-update.sh` si clonaste el repositorio o `./install.sh --actualizar` si no usas Docker.
- **Solo la imagen:** `docker pull ghcr.io/franciscofdez05/webstools:@VERSION@`

`webstools-docker-v@VERSION@.tar.gz` es el mismo paquete con otro nombre: solo lo usa el actualizador de la 2.5.0. Comprueba la descarga con `sha256sum --ignore-missing -c SHA256SUMS`.
