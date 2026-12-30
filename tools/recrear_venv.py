"""Rehace .venv con el Python que ejecuta este script e instala requirements.txt.

Uso, desde la carpeta del proyecto y con un Python 3.11 o superior del sistema (no el de .venv):

    py -3.13 tools/recrear_venv.py        Windows
    python3 tools/recrear_venv.py         Linux

El panel Dev (pestana Entorno) ejecuta este mismo archivo. Los paquetes se descargan y compilan
antes de tocar .venv: si alguno falla, que es lo habitual con un Python demasiado nuevo, el entorno
actual sigue como estaba. Un venv no se puede mover de sitio (sus scripts llevan la ruta escrita),
asi que el nuevo se crea ya en .venv y el viejo queda en data/entorno/anterior.

Solo biblioteca estandar: tiene que funcionar justo cuando no hay ningun paquete instalado.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
VENV = RAIZ / ".venv"
REQUISITOS = RAIZ / "requirements.txt"
TRABAJO = RAIZ / "data" / "entorno"
ANTERIOR = TRABAJO / "anterior"
CONSTRUCTOR = TRABAJO / "constructor"
RUEDAS = TRABAJO / "ruedas"
VERSION_MINIMA = (3, 11)
# las que prueba la CI: con otra mas nueva puede faltar la version compilada de algun paquete
VERSION_MAXIMA_PROBADA = (3, 13)
MARCA_DOCKER = Path("/.dockerenv")


class ErrorEntorno(RuntimeError):
    """No se pudo rehacer el entorno; el mensaje se muestra tal cual."""


def pythonDeVenv(carpeta: Path) -> Path:
    """Ruta del interprete dentro de un entorno virtual."""
    return carpeta / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _ejecutar(*comando: object) -> None:
    entorno = {clave: valor for clave, valor in os.environ.items() if clave not in ("VIRTUAL_ENV", "PYTHONHOME", "PYTHONPATH")}
    entorno.update(PIP_DISABLE_PIP_VERSION_CHECK="1", PIP_NO_INPUT="1")
    try:
        subprocess.run([str(parte) for parte in comando], cwd=RAIZ, env=entorno, check=True)
    except subprocess.CalledProcessError as error:
        raise ErrorEntorno(f"Fallo el paso anterior (codigo {error.returncode}); el motivo esta en las lineas de arriba.") from error


def _paso(texto: str) -> None:
    print(f"\n== {texto}", flush=True)


def _borrar(carpeta: Path) -> None:
    if carpeta.exists():
        shutil.rmtree(carpeta)


def comprobar() -> None:
    """Comprueba que se puede rehacer el entorno desde aqui.

    Raises:
        ErrorEntorno: En Docker, con un Python antiguo o si se ejecuta con el propio .venv.
    """
    if MARCA_DOCKER.exists():
        raise ErrorEntorno("En Docker no se usa .venv: los paquetes van en la imagen. Actualiza con ./docker-update.sh")
    if sys.version_info[:2] < VERSION_MINIMA:
        raise ErrorEntorno(f"Hace falta Python {VERSION_MINIMA[0]}.{VERSION_MINIMA[1]} o superior y este es {sys.version.split()[0]}")
    if sys.prefix != sys.base_prefix:
        raise ErrorEntorno("Ejecutalo con el Python del sistema, no con el de un entorno virtual (sal antes con deactivate)")


def _instalar() -> None:
    _ejecutar(sys.executable, "-m", "venv", VENV)
    python = pythonDeVenv(VENV)
    _ejecutar(python, "-m", "pip", "install", "--quiet", "--no-index", "--find-links", RUEDAS, "-r", REQUISITOS)
    _ejecutar(python, "-m", "pip", "check")
    _ejecutar(python, "-c", "import flask, cryptography")


def _volverAlAnterior() -> None:
    _borrar(VENV)
    if ANTERIOR.exists():
        ANTERIOR.rename(VENV)


def recrear() -> None:
    """Rehace .venv, o lo deja como estaba si algo falla.

    Raises:
        ErrorEntorno: Si no se pudo; el mensaje dice por que.
    """
    comprobar()
    TRABAJO.mkdir(parents=True, exist_ok=True)
    if not VENV.exists() and ANTERIOR.exists():
        # un intento cortado a medias (apagon, proceso matado) lo dejo aqui
        ANTERIOR.rename(VENV)
    _borrar(CONSTRUCTOR)
    _borrar(RUEDAS)
    try:
        _paso(f"Preparando los paquetes para Python {sys.version.split()[0]} (.venv no se toca todavia)")
        _ejecutar(sys.executable, "-m", "venv", CONSTRUCTOR)
        _ejecutar(pythonDeVenv(CONSTRUCTOR), "-m", "pip", "wheel", "--prefer-binary", "--progress-bar", "off", "-w", RUEDAS, "-r", REQUISITOS)

        _paso("Creando el .venv nuevo")
        if VENV.exists():
            _borrar(ANTERIOR)
            try:
                VENV.rename(ANTERIOR)
            except OSError as error:
                raise ErrorEntorno(
                    f"No se pudo apartar el .venv actual ({error}). Cierra lo que lo este usando: "
                    "WebsTools, terminales con el entorno activado o el editor."
                ) from error
        try:
            _instalar()
        except BaseException:
            _paso("Ha fallado: se recupera el .venv anterior")
            _volverAlAnterior()
            raise
    finally:
        shutil.rmtree(CONSTRUCTOR, ignore_errors=True)
        shutil.rmtree(RUEDAS, ignore_errors=True)


def main() -> int:
    """Punto de entrada. Devuelve 0 si .venv queda listo."""
    try:
        recrear()
    except (ErrorEntorno, OSError) as error:
        print(f"\nERROR: {error}", flush=True)
        if sys.version_info[:2] > VERSION_MAXIMA_PROBADA:
            maxima = ".".join(map(str, VERSION_MAXIMA_PROBADA))
            print(f"Este Python es mas nuevo que los probados. Con Python {maxima} deberia funcionar.", flush=True)
        return 1
    print("\nListo: .venv funciona. Reinicia WebsTools para usarlo.", flush=True)
    if ANTERIOR.exists():
        print("El anterior queda en data/entorno/anterior; se puede borrar.", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
