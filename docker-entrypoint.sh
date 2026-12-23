#!/bin/sh
# Arranque del contenedor de WebsTools: deja data/ a nombre del dueno del clon y ejecuta la
# app con ese usuario, nunca como root.
#
# Por que aqui y no con USER en el Dockerfile: el UID del dueno del clon cambia de un servidor
# a otro, y una actualizacion la aplica el docker-update.sh de la version ANTERIOR (se ejecuta
# desde una copia hecha antes del git pull), que no sabe pasar ese UID ni arreglar los permisos
# de data/. Resolviendolo al arrancar, cualquier version del script deja el contenedor bien.
#
# El UID sale del dueno de /app (el clon montado), o de WEBTOOLS_UID si el codigo va dentro de la
# imagen y no hay clon del que sacarlo (despliegue/webstools.sh). Si el clon es de root (se desplego con sudo),
# se usa 1000 para no correr como root igualmente.
set -e

UID_POR_DEFECTO=1000

if [ "$(id -u)" = "0" ]; then
    UID_APP=${WEBTOOLS_UID:-$(stat -c %u /app)}
    GID_APP=${WEBTOOLS_GID:-$(stat -c %g /app)}
    if [ "$UID_APP" = "0" ]; then
        UID_APP=$UID_POR_DEFECTO
        GID_APP=$UID_POR_DEFECTO
    fi

    # data/ es lo unico escribible (el codigo va en solo lectura). Versiones anteriores corrian
    # como root y dejaron archivos suyos ahi: se devuelven al usuario de la app.
    mkdir -p /app/data/tmp
    chown -R "$UID_APP:$GID_APP" /app/data

    # sin passwd para ese UID, HOME seria "/": yt-dlp y git escriben ahi su cache y config
    export HOME=/tmp/webtools
    mkdir -p "$HOME"
    chown "$UID_APP:$GID_APP" "$HOME"

    # Python y no setpriv/gosu: va seguro en la imagen base y no anade paquetes
    exec python -c '
import os, sys
uid, gid = int(sys.argv[1]), int(sys.argv[2])
os.setgroups([])
os.setgid(gid)
os.setuid(uid)
os.execvp(sys.argv[3], sys.argv[3:])
' "$UID_APP" "$GID_APP" "$@"
fi

exec "$@"
