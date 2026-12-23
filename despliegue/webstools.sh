#!/usr/bin/env sh
# WebsTools con la imagen ya construida de la release: sin clonar el repositorio ni compilar.
#
# Uso: ./webstools.sh                        arranca (y aplica cambios de config.ini o .env)
#      ./webstools.sh --actualizar           pasa a la ultima release
#      ./webstools.sh --actualizar v2.5.0    pasa a esa version, tambien si es anterior
#
# La version instalada esta en el fichero VERSION. Si al actualizar la nueva no responde, se
# vuelve sola a la anterior. config.ini, .env y data/ no se tocan nunca al actualizar.
set -e
cd "$(dirname "$0")"

REPOSITORIO="https://github.com/FranciscoFdez05/WebsTools"
IMAGEN="ghcr.io/franciscofdez05/webstools"
ESPERA_SALUD=180
# lo que cambia de una version a otra; el resto de la carpeta es del usuario
ARCHIVOS="docker-compose.yml docker-compose.release.yml Caddyfile webstools.sh VERSION tools/actualizador/webtools-actualizador.sh tools/actualizador/instalar-vigilante.sh"

error() { printf '\nERROR: %s\n' "$*" >&2; }
paso()  { printf '\n── %s\n' "$*"; }

# Paso en curso para la ventana de actualizacion de la web, con el mismo formato que
# docker-update.sh. Solo si lo pide el vigilante.
fase() {
    [ -n "$WT_FASE_ARCHIVO" ] || return 0
    temporal=$(mktemp "$WT_FASE_ARCHIVO.tmp.XXXXXX" 2>/dev/null) || return 0
    chmod 644 "$temporal" 2>/dev/null || true
    printf '{"fase": "%s", "momento": "%s", "detalle": "%s"}\n' "$1" "$(date -Is)" "${2:-}" \
        > "$temporal" 2>/dev/null && mv -f "$temporal" "$WT_FASE_ARCHIVO" 2>/dev/null \
        || rm -f "$temporal" 2>/dev/null
    return 0
}

# La imagen y el paquete llevan la "v" delante desde la 2.5.0; las anteriores se publicaron sin ella
etiqueta() {
    case "$1" in
        2.[34].*) echo "$1" ;;
        *) echo "v$1" ;;
    esac
}

# Python de la propia imagen: el host no necesita tenerlo
python_imagen() { docker run --rm --entrypoint python "$@"; }

crear_env() {
    paso "Creando .env con una SECRET_KEY propia"
    clave=$(python_imagen "$IMAGEN:$ETIQUETA" -c 'import secrets; print(secrets.token_hex(32))') || return 1
    [ -n "$clave" ] || return 1
    (
        umask 077
        sed "s/^SECRET_KEY=.*/SECRET_KEY=$clave/" .env.example > .env.tmp
        # asi "docker compose logs", "ps" o "down" funcionan a mano sin indicar los ficheros
        printf '\nCOMPOSE_FILE=docker-compose.yml:docker-compose.release.yml\n' >> .env.tmp
    ) || return 1
    mv .env.tmp .env
}

arrancar() {
    VERSION=$(cat VERSION) || return 1
    ETIQUETA=$(etiqueta "$VERSION")
    [ -f .env ] || crear_env || return 1

    # la contrasena se crea antes del primer arranque; despues manda la que se elija en la web
    if [ ! -e data ] && grep -q '^AJUSTES_PASSWORD=$' .env; then
        password=$(python_imagen -u "$(id -u):$(id -g)" -v "$PWD:/w" "$IMAGEN:$ETIQUETA" tools/password_ajustes.py /w) || return 1
        [ -z "$password" ] || echo "Contrasena de Ajustes, guardada en .env (AJUSTES_PASSWORD): $password"
    fi
    mkdir -p data/tmp || return 1

    puertos=$(python_imagen -v "$PWD:/w:ro" "$IMAGEN:$ETIQUETA" tools/puertos.py /w) || return 1
    PORT=${puertos% *}
    CADDY_HTTPS_PORT=${puertos#* }
    WEBTOOLS_LAN_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
    WEBSTOOLS_VERSION=$ETIQUETA
    WEBTOOLS_UID=$(id -u)
    WEBTOOLS_GID=$(id -g)
    export PORT CADDY_HTTPS_PORT WEBTOOLS_LAN_IP WEBSTOOLS_VERSION WEBTOOLS_UID WEBTOOLS_GID

    paso "Arrancando WebsTools $VERSION (hasta ${ESPERA_SALUD}s)"
    fase levantando "$VERSION"
    # --wait espera a los healthcheck, que consultan /healthz. --force-recreate porque un cambio
    # en config.ini no es un cambio para Compose y la app solo lo lee al arrancar
    docker compose up -d --force-recreate --wait --wait-timeout "$ESPERA_SALUD"
}

# copia ARCHIVOS de una carpeta a otra; temporal y mv para no reescribir el script en ejecucion
copiar() {
    for archivo in $ARCHIVOS; do
        mkdir -p "$2/$(dirname "$archivo")" || return 1
        cp -p "$1/$archivo" "$2/$archivo.nuevo" && mv -f "$2/$archivo.nuevo" "$2/$archivo" || return 1
    done
}

ultima_version() {
    # la redireccion de /releases/latest y no la API, que tiene un cupo de 60 consultas por hora
    destino=$(curl -fsSL -o /dev/null -w '%{url_effective}' "$REPOSITORIO/releases/latest") || return 1
    echo "${destino##*/v}"
}

actualizar() {
    actual=$(cat VERSION)
    fase comprobando
    nueva=${1#v}
    [ -n "$nueva" ] || nueva=$(ultima_version) || { error "No se pudo consultar la ultima release."; return 1; }
    if ! printf '%s\n' "$nueva" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+'; then
        error "No hay ninguna release o la version no es valida: $nueva"
        return 1
    fi
    if [ "$nueva" = "$actual" ]; then
        echo "Ya estas en la $actual."
        fase correcta "$actual"
        return 0
    fi

    paso "Descargando la $nueva (instalada: $actual)"
    fase descargando
    temporal=$(mktemp -d) || return 1
    trap 'rm -rf "$temporal"' EXIT
    # todo lo que puede fallar por la red va antes de tocar la instalacion
    if ! curl -fsSL -o "$temporal/kit.tar.gz" "$REPOSITORIO/releases/download/v$nueva/webstools-docker-$(etiqueta "$nueva").tar.gz" \
       || ! tar -xzf "$temporal/kit.tar.gz" -C "$temporal" \
       || ! docker pull "$IMAGEN:$(etiqueta "$nueva")"; then
        error "No se pudo descargar la $nueva. No se ha cambiado nada."
        return 1
    fi

    rm -rf .anterior
    copiar . .anterior || { error "No se pudo guardar la version instalada. No se ha cambiado nada."; return 1; }
    if copiar "$temporal/webstools" . && arrancar; then
        fase correcta "$nueva"
        paso "Actualizado: $actual → $nueva"
        return 0
    fi

    error "La $nueva no arranca. Volviendo a la $actual."
    fase volviendo "$actual"
    docker compose logs --tail 40 webtools 2>&1 || true
    if copiar .anterior . && arrancar; then
        echo "Se ha vuelto a la $actual."
    else
        error "La $actual tampoco responde: mira  docker compose ps"
    fi
    return 1
}

# dentro de una funcion y con exit: sh ya la ha leido entera cuando se reemplaza este fichero
principal() {
    for programa in docker curl tar; do
        command -v "$programa" >/dev/null 2>&1 || { error "Falta $programa."; exit 1; }
    done
    case "${1:-}" in
        "")
            arrancar || { error "WebsTools no ha arrancado: mira  docker compose logs webtools"; exit 1; }
            ip=${WEBTOOLS_LAN_IP:-<ip-del-servidor>}
            printf '\nWebsTools %s en marcha: http://%s:%s\n' "$VERSION" "$ip" "$PORT"
            ;;
        --actualizar) actualizar "${2:-}" || exit 1 ;;
        *) error "Uso: ./webstools.sh [--actualizar [version]]"; exit 1 ;;
    esac
    exit 0
}

principal "$@"
