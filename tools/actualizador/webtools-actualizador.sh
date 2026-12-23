#!/usr/bin/env sh
# Vigilante de WebsTools: recoge la senial que deja el boton "Actualizacion completa" de
# Ajustes y ejecuta la actualizacion de verdad (build, comprobacion de salud, vuelta atras si
# hace falta), fuera del contenedor. Lo lanza el temporizador webstools-actualizador.timer
# cada 30s (lo instala install.sh, o tools/actualizador/instalar-vigilante.sh si se desplego
# con Docker). La app nunca hace esto ella misma: no podria reconstruir su propia imagen ni
# reiniciarse sin matarse a mitad de la operacion, asi que solo deja la senial y este script,
# que corre en el host, es quien de verdad actualiza.
#
# Uso: ./webtools-actualizador.sh   (pensado para el timer; tambien se puede lanzar a mano)
set -e
cd "$(dirname "$0")/../.."   # tools/actualizador/ -> raiz del repo

DATOS="data/tmp"
SOLICITADA="$DATOS/actualizacion.solicitada.json"
LATIDO="$DATOS/vigilante.latido"
CERROJO="$DATOS/actualizacion.lock"
# docker-update.sh / install.sh dejan aqui el paso en curso: es la lista de pasos de la ventana
FASE="$(pwd)/$DATOS/actualizacion.fase"

mkdir -p "$DATOS"
# se toca en cada pasada, haya o no senial: es como el panel de Ajustes sabe que el vigilante
# esta instalado y vivo, en vez de dejar el boton esperando para siempre a que nadie responda
if ! touch "$LATIDO" 2>/dev/null; then
    # el caso tipico: el contenedor (root) creo data/tmp antes que nadie. Sin este mensaje el
    # journal solo mostraria "Permission denied" y el panel un vigilante "sin senales de vida"
    echo "ERROR: $(id -un) no puede escribir en $(pwd)/$DATOS (dueno: $(stat -c '%U' "$DATOS" 2>/dev/null))." >&2
    echo "       Arreglalo con: sudo chown -R $(id -un): $(pwd)/$DATOS" >&2
    exit 1
fi

# nada que hacer: la pasada mas barata posible, la de cada 30s sin que nadie haya pulsado nada
[ -f "$SOLICITADA" ] || exit 0

# El cerrojo guarda el pid de quien lo tiene. Si ese proceso ya no existe (el host se reinicio a
# mitad, o lo mataron con SIGKILL y el trap no corrio) o lleva mas de MINUTOS_CERROJO (el pid lo
# puede haber reutilizado otro proceso), esta obsoleto: sin esto, un cerrojo huerfano dejaba el
# boton de actualizar sin efecto para siempre.
MINUTOS_CERROJO=35

cerrojo_obsoleto() {
    if [ -f "$CERROJO/pid" ]; then
        pid=$(cat "$CERROJO/pid" 2>/dev/null)
        case "$pid" in
            ''|*[!0-9]*) return 0 ;;
        esac
        kill -0 "$pid" 2>/dev/null || return 0
        [ -n "$(find "$CERROJO/pid" -mmin "+$MINUTOS_CERROJO" 2>/dev/null)" ]
        return
    fi
    # sin pid: otra pasada acaba de crear el directorio y aun no lo ha escrito (o es de una
    # version anterior a esta). Un minuto de margen antes de darlo por abandonado
    [ -n "$(find "$CERROJO" -maxdepth 0 -mmin +1 2>/dev/null)" ]
}

# cerrojo atomico con mkdir: si otra pasada ya esta trabajando (una actualizacion larga
# solapando con el siguiente disparo del timer), esta se retira sin tocar nada
if ! mkdir "$CERROJO" 2>/dev/null; then
    cerrojo_obsoleto || exit 0
    # mv y no rm: es atomico, asi que de dos pasadas que lo vean obsoleto a la vez solo una se lo
    # lleva, y la otra no borra el cerrojo recien creado
    mv "$CERROJO" "$CERROJO.obsoleto.$$" 2>/dev/null || exit 0
    rm -rf "$CERROJO.obsoleto.$$"
    mkdir "$CERROJO" 2>/dev/null || exit 0
fi
echo "$$" > "$CERROJO/pid"
trap 'rm -rf "$CERROJO"' EXIT

if command -v python3 >/dev/null 2>&1; then
    PY_CMD=python3
elif command -v python >/dev/null 2>&1; then
    PY_CMD=python
else
    PY_CMD=""
fi

SOLICITADA_EN=""
if [ -n "$PY_CMD" ]; then
    SOLICITADA_EN=$("$PY_CMD" -c "import json; print(json.load(open('$SOLICITADA')).get('solicitadaEn') or '')" 2>/dev/null) || SOLICITADA_EN=""
fi

# se consume ANTES de empezar a actualizar: si se va la luz a mitad de camino, al volver no
# se relanza sola otra vez
rm -f "$SOLICITADA"

# escribe data/tmp/actualizacion.estado.json de forma atomica (temporal + rename), igual que
# actualizador.py en el lado de la app. Sin python (muy raro: docker-up.sh e install.sh ya lo
# exigen) simplemente no deja estado, y el panel se queda sin saber el resultado.
escribir_estado() {
    [ -n "$PY_CMD" ] || return 0
    "$PY_CMD" - "$1" "$2" "$SOLICITADA_EN" <<'PYEOF'
import json
import sys
import time
from pathlib import Path

estado, salida, solicitadaEn = sys.argv[1], sys.argv[2], (sys.argv[3] or None)
ruta = Path("data/tmp/actualizacion.estado.json")
ruta.parent.mkdir(parents=True, exist_ok=True)
datos = {
    "estado": estado,
    "actualizadoEn": time.strftime("%Y-%m-%dT%H:%M:%S"),
    "solicitadaEn": solicitadaEn,
    "salida": salida,
}
temporal = ruta.with_name(ruta.name + ".tmp")
temporal.write_text(json.dumps(datos), encoding="utf-8")
temporal.replace(ruta)
PYEOF
}

# la fase de la actualizacion anterior no puede hacerse pasar por la de esta; antes de
# marcar "en_marcha", que es cuando la app empieza a leerla
rm -f "$FASE"
escribir_estado en_marcha ""

# Docker si hay un docker-compose.yml y el contenedor "webtools" esta corriendo; si no,
# systemd si el servicio "webstools" de install.sh esta activo. Ninguno de los dos: no se
# sabe como actualizar y se deja constancia en vez de intentar algo a ciegas.
modo_despliegue() {
    if [ -f docker-compose.yml ] && command -v docker >/dev/null 2>&1 \
       && docker compose ps --status running --format '{{.Name}}' 2>/dev/null | grep -qx webtools; then
        echo docker
    elif command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet webstools 2>/dev/null; then
        echo systemd
    else
        echo desconocido
    fi
}

MODO=$(modo_despliegue)
case "$MODO" in
    docker)
        # webstools.sh solo existe si se instalo desde la release, sin clon que reconstruir
        if [ -f webstools.sh ]; then
            salida=$(WT_FASE_ARCHIVO="$FASE" sh ./webstools.sh --actualizar 2>&1) && resultado=ok || resultado=fallo
        else
            salida=$(WT_FASE_ARCHIVO="$FASE" ./docker-update.sh 2>&1) && resultado=ok || resultado=fallo
        fi
        ;;
    systemd)
        salida=$(WT_FASE_ARCHIVO="$FASE" ./install.sh --actualizar 2>&1) && resultado=ok || resultado=fallo
        ;;
    *)
        salida="No se detecto un despliegue Docker (contenedor webtools) ni un servicio systemd (webstools) activo: no se sabe con que actualizar."
        resultado=fallo
        ;;
esac

# el estado es para el panel de Ajustes, no un log: se recorta a las ultimas lineas y se quitan
# los colores de terminal, que en la web se verian como texto basura
esc=$(printf '\033')
salida=$(printf '%s\n' "$salida" | tail -n 60 | sed "s/${esc}\[[0-9;]*[A-Za-z]//g")
escribir_estado "$resultado" "$salida"
