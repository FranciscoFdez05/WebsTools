"""Estado de .venv y su reconstruccion desde el panel Dev (pestana Entorno).

La reconstruccion la hace ``tools/recrear_venv.py`` en un proceso aparte, el mismo que se puede
lanzar a mano cuando .venv esta tan roto que la app no arranca con el. Aqui solo se elige el Python,
se lanza y se lee su salida.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import threading
from dataclasses import asdict, dataclass

import registro_procesos
from tools import recrear_venv as guion

log = logging.getLogger(__name__)

RUTA_GUION = guion.RAIZ / "tools" / "recrear_venv.py"
RUTA_SALIDA = guion.TRABAJO / "salida.log"
NOMBRE_PROCESO = "recrear .venv"
PLAZO_CONSULTA_SEGUNDOS = 15
# descargar y, si falta alguna rueda, compilar
PLAZO_RECREAR_SEGUNDOS = 30 * 60
MAX_CARACTERES_SALIDA = 20_000
_CONSULTA = "import json,sys,venv,ensurepip;print(json.dumps([list(sys.version_info[:3]),sys.executable,sys.prefix!=sys.base_prefix]))"
_RUTA_LANZADOR = re.compile(r"[A-Za-z]:\\.*python[\w.-]*\.exe", re.IGNORECASE)


class ErrorEntornoPython(ValueError):
    """No se puede rehacer el entorno; el mensaje se muestra en el panel."""


@dataclass(frozen=True)
class Interprete:
    """Un Python del sistema con el que se puede crear .venv."""

    version: str
    ruta: str
    # si es una de las versiones que prueba la CI
    probado: bool


def _consultar(python: str) -> tuple[list | None, str]:
    """Version, ruta y si es un venv segun el propio interprete; o None y el motivo."""
    try:
        proceso = subprocess.run(
            [python, "-c", _CONSULTA], capture_output=True, text=True, errors="replace", timeout=PLAZO_CONSULTA_SEGUNDOS, stdin=subprocess.DEVNULL,
        )
        if proceso.returncode == 0:
            return json.loads(proceso.stdout), ""
        return None, (proceso.stderr or proceso.stdout).strip()[-500:] or f"Termino con el codigo {proceso.returncode}"
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        return None, str(error)


def _rutasCandidatas() -> list[str]:
    rutas = [getattr(sys, "_base_executable", "") or sys.executable]
    if os.name == "nt":
        lanzador = shutil.which("py")
        if lanzador:
            try:
                salida = subprocess.run([lanzador, "-0p"], capture_output=True, text=True, errors="replace", timeout=PLAZO_CONSULTA_SEGUNDOS).stdout
                rutas += _RUTA_LANZADOR.findall(salida)
            except (OSError, subprocess.TimeoutExpired) as error:
                log.warning("No se pudo preguntar al lanzador py: %s", error)
    minimo, maximo = guion.VERSION_MINIMA[1], guion.VERSION_MAXIMA_PROBADA[1]
    rutas += [shutil.which(nombre) or "" for nombre in (*(f"python3.{menor}" for menor in range(maximo, minimo - 1, -1)), "python3", "python")]
    return [ruta for ruta in dict.fromkeys(rutas) if ruta]


def buscarInterpretes() -> list[Interprete]:
    """Pythons del sistema que sirven, uno por version y los probados primero."""
    encontrados: dict[tuple[int, int], Interprete] = {}
    for ruta in _rutasCandidatas():
        datos, _ = _consultar(ruta)
        if datos is None:
            continue
        (mayor, menor, parche), ejecutable, esVenv = datos
        clave = (mayor, menor)
        if esVenv or clave < guion.VERSION_MINIMA or clave in encontrados:
            continue
        encontrados[clave] = Interprete(f"{mayor}.{menor}.{parche}", ejecutable, clave <= guion.VERSION_MAXIMA_PROBADA)
    ordenados = sorted(encontrados.items(), key=lambda par: (par[1].probado, par[0]), reverse=True)
    return [interprete for _, interprete in ordenados]


def _estadoVenv() -> dict:
    python = guion.pythonDeVenv(guion.VENV)
    if not python.exists():
        return {"existe": guion.VENV.exists(), "funciona": False, "version": None, "error": "No existe" if not guion.VENV.exists() else "Le falta el interprete"}
    datos, error = _consultar(str(python))
    return {"existe": True, "funciona": datos is not None, "version": ".".join(map(str, datos[0])) if datos else None, "error": error}


def _motivoBloqueo() -> str:
    if guion.MARCA_DOCKER.exists():
        return "En Docker no se usa .venv: los paquetes van en la imagen. Usa la actualizacion completa de Ajustes."
    # Windows no deja apartar una carpeta con archivos en uso
    if os.name == "nt" and os.path.normcase(sys.prefix) == os.path.normcase(guion.VENV):
        return "WebsTools se esta ejecutando con este .venv y Windows no deja cambiarlo en uso. Cierrala y usa el comando de abajo."
    return ""


class GestorEntorno:
    """Lanza la reconstruccion, de una en una, y recuerda como acabo la ultima."""

    def __init__(self) -> None:
        self._cerrojo = threading.Lock()
        self._enMarcha = False
        self._codigo: int | None = None

    def progreso(self) -> dict:
        """Si hay una en marcha, el codigo de la ultima (None si no hubo) y el final de su salida."""
        with self._cerrojo:
            enMarcha, codigo = self._enMarcha, self._codigo
        salida = ""
        if enMarcha or codigo is not None:
            try:
                salida = RUTA_SALIDA.read_text(encoding="utf-8", errors="replace")[-MAX_CARACTERES_SALIDA:]
            except OSError as error:
                salida = f"No se pudo leer la salida: {error}"
        return {"enMarcha": enMarcha, "correcta": None if enMarcha or codigo is None else codigo == 0, "salida": salida}

    def iniciar(self, version: str) -> None:
        """Lanza la reconstruccion en segundo plano.

        Args:
            version: Version de uno de los interpretes de ``buscarInterpretes``. Nunca una ruta: lo
                que se ejecuta lo decide el servidor.

        Raises:
            ErrorEntornoPython: Si no se puede hacer aqui, ya hay una en marcha o no existe ese Python.
        """
        motivo = _motivoBloqueo()
        if motivo:
            raise ErrorEntornoPython(motivo)
        interprete = next((candidato for candidato in buscarInterpretes() if candidato.version == version), None)
        if interprete is None:
            raise ErrorEntornoPython("Ese Python no esta instalado en el servidor.")
        with self._cerrojo:
            if self._enMarcha:
                raise ErrorEntornoPython("Ya se esta rehaciendo .venv.")
            self._enMarcha, self._codigo = True, None
        try:
            RUTA_SALIDA.parent.mkdir(parents=True, exist_ok=True)
            RUTA_SALIDA.write_text("", encoding="utf-8")
            threading.Thread(target=self._ejecutar, args=(interprete,), name="recrear-venv", daemon=True).start()
        except (OSError, RuntimeError) as error:
            with self._cerrojo:
                self._enMarcha, self._codigo = False, None
            raise ErrorEntornoPython(f"No se pudo empezar: {error}") from error

    def _ejecutar(self, interprete: Interprete) -> None:
        codigo = 1
        log.info("Rehaciendo .venv con Python %s", interprete.version)
        try:
            with RUTA_SALIDA.open("ab") as salida:
                codigo = registro_procesos.ejecutar(
                    [interprete.ruta, "-u", str(RUTA_GUION)], herramienta=NOMBRE_PROCESO, timeout=PLAZO_RECREAR_SEGUNDOS,
                    cwd=guion.RAIZ, stdin=subprocess.DEVNULL, stdout=salida, stderr=subprocess.STDOUT,
                    env={**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}, start_new_session=True,
                ).returncode
        except (OSError, subprocess.TimeoutExpired) as error:
            log.error("No se pudo rehacer .venv: %s", error)
            with RUTA_SALIDA.open("a", encoding="utf-8") as salida:
                salida.write(f"\nERROR: {error}\n")
        finally:
            with self._cerrojo:
                self._enMarcha, self._codigo = False, codigo
        log.info("Rehacer .venv termino con el codigo %s", codigo)


gestor = GestorEntorno()


def estadoPanel() -> dict:
    """Todo lo que pinta la pestana Entorno."""
    interpretes = buscarInterpretes()
    recomendado = ".".join(map(str, guion.VERSION_MAXIMA_PROBADA))
    elegido = ".".join(interpretes[0].version.split(".")[:2]) if interpretes else recomendado
    return {
        "venv": _estadoVenv(),
        "enUso": {"version": sys.version.split()[0], "ruta": sys.executable},
        "interpretes": [asdict(interprete) for interprete in interpretes],
        "recomendado": recomendado,
        "motivoBloqueo": _motivoBloqueo(),
        "comando": f"py -{elegido} tools/recrear_venv.py" if os.name == "nt" else f"python{elegido} tools/recrear_venv.py",
        "progreso": gestor.progreso(),
    }
