"""Puertos con los que levantar el stack de Docker: los imprime como `PORT HTTPS`.

Lo usan docker-up.sh y docker-update.sh, en el host, para exportar PORT y
CADDY_HTTPS_PORT antes de `docker compose up`. El orden de prioridad es:

    1. Lo elegido en Ajustes > HTTPS (data/tls/estado.json).
    2. config.ini: [server] port y [https] puerto.
    3. 8580 y 8543.

Un unico sitio para esta regla: si cada script la repitiese, bastaria con que uno
la cambiase para que el puerto publicado y el que usa la app se separasen.

Solo biblioteca estandar: corre con el Python del host o con la imagen base si el
host no tiene. Nunca falla: ante cualquier valor raro cae al siguiente nivel.

Uso: python tools/puertos.py [raiz_del_proyecto]
"""

import configparser
import json
import sys
from pathlib import Path

PUERTO_HTTP_POR_DEFECTO = 8580
PUERTO_HTTPS_POR_DEFECTO = 8543
PUERTO_MIN = 1024
PUERTO_MAX = 65535


def puertoValido(valor) -> int | None:
    """El puerto como entero si esta en rango, o None.

    Args:
        valor: lo leido del JSON o de config.ini.

    Returns:
        El puerto, o None si no es un entero entre 1024 y 65535.
    """
    if isinstance(valor, bool):
        return None
    try:
        puerto = int(valor)
    except (TypeError, ValueError):
        return None
    return puerto if PUERTO_MIN <= puerto <= PUERTO_MAX else None


def leerEstado(raiz: Path) -> dict:
    """Contenido de data/tls/estado.json, o {} si no existe o no se puede leer."""
    try:
        datos = json.loads((raiz / "data" / "tls" / "estado.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return datos if isinstance(datos, dict) else {}


def resolverPuertos(raiz: Path) -> tuple[int, int]:
    """Puertos HTTP y HTTPS segun la prioridad del docstring del modulo.

    Args:
        raiz: carpeta del proyecto (la que tiene config.ini).

    Returns:
        (puertoHttp, puertoHttps). Si coincidiesen, el HTTPS vuelve a su valor por
        defecto (o al HTTP + 1 si ese tambien choca): dos servicios no pueden publicar
        el mismo puerto y Docker se negaria a levantar.
    """
    estado = leerEstado(raiz)
    config = configparser.ConfigParser()
    config.read(raiz / "config.ini")

    puertoHttp = (
        puertoValido(estado.get("puertoHttp"))
        or puertoValido(config.get("server", "port", fallback=None))
        or PUERTO_HTTP_POR_DEFECTO
    )
    puertoHttps = (
        puertoValido(estado.get("puertoHttps"))
        or puertoValido(config.get("https", "puerto", fallback=None))
        or PUERTO_HTTPS_POR_DEFECTO
    )
    if puertoHttps == puertoHttp:
        puertoHttps = PUERTO_HTTPS_POR_DEFECTO if puertoHttp != PUERTO_HTTPS_POR_DEFECTO else puertoHttp + 1
    return puertoHttp, puertoHttps


def main() -> int:
    raiz = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    puertoHttp, puertoHttps = resolverPuertos(raiz)
    print(f"{puertoHttp} {puertoHttps}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
