#!/usr/bin/env sh
# Genera webstools-docker-v<version>.tar.gz, el adjunto de la release con el que se instala
# WebsTools sin clonar el repositorio (ver despliegue/webstools.sh). Lo lanza GitHub Actions.
#
# Uso: sh tools/empaquetar_release.sh [carpeta_de_salida]
set -e
cd "$(dirname "$0")/.."

SALIDA="${1:-dist}"
VERSION=$(sed -n 's/^VERSION = "\(.*\)"/\1/p' version.py)
[ -n "$VERSION" ] || { echo "ERROR: version.py no declara VERSION" >&2; exit 1; }

temporal=$(mktemp -d)
trap 'rm -rf "$temporal"' EXIT
kit="$temporal/webstools"
mkdir -p "$kit/tools/actualizador" "$SALIDA"

cp docker-compose.yml Caddyfile config.ini .env.example LICENSE despliegue/docker-compose.release.yml despliegue/webstools.sh "$kit/"
cp tools/actualizador/*.sh "$kit/tools/actualizador/"
echo "$VERSION" > "$kit/VERSION"
chmod 755 "$kit/webstools.sh" "$kit"/tools/actualizador/*.sh

tar -czf - -C "$temporal" webstools > "$SALIDA/webstools-docker-v$VERSION.tar.gz"
echo "$SALIDA/webstools-docker-v$VERSION.tar.gz"
