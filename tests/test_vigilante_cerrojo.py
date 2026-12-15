"""Tests del vigilante del host: el cerrojo no se queda huerfano y el estado llega limpio."""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "tools" / "actualizador" / "webtools-actualizador.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None,
    reason="el vigilante es un script POSIX del host Linux",
)


def _escribirEjecutable(ruta: Path, contenido: str) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8")
    ruta.chmod(0o755)


@pytest.fixture
def proyecto(tmp_path: Path) -> Path:
    """Clon minimo con una actualizacion pedida y un docker simulado."""
    # el script se situa en el proyecto a partir de su propia ruta: hay que copiarlo
    _escribirEjecutable(tmp_path / "tools" / "actualizador" / SCRIPT.name, SCRIPT.read_text(encoding="utf-8"))
    _escribirEjecutable(tmp_path / "bin" / "docker", "#!/bin/sh\necho webtools\n")
    _escribirEjecutable(tmp_path / "docker-update.sh", "#!/bin/sh\nprintf '\\033[36mactualizado\\033[0m\\n'\n")
    (tmp_path / "docker-compose.yml").touch()
    datos = tmp_path / "data" / "tmp"
    datos.mkdir(parents=True)
    (datos / "actualizacion.solicitada.json").write_text("{}", encoding="utf-8")
    return tmp_path


def _ejecutar(proyecto: Path) -> None:
    entorno = {**os.environ, "PATH": f"{proyecto / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    script = proyecto / "tools" / "actualizador" / SCRIPT.name
    subprocess.run(["sh", str(script)], env=entorno, capture_output=True, timeout=30, check=True)


def _crearCerrojo(proyecto: Path, pid: int | None = None) -> Path:
    cerrojo = proyecto / "data" / "tmp" / "actualizacion.lock"
    cerrojo.mkdir()
    if pid is not None:
        (cerrojo / "pid").write_text(str(pid), encoding="utf-8")
    return cerrojo


def _envejecer(ruta: Path, minutos: int) -> None:
    antes = time.time() - minutos * 60
    os.utime(ruta, (antes, antes))


def _pidMuerto() -> int:
    proceso = subprocess.Popen(["sh", "-c", "exit 0"])
    proceso.wait()
    return proceso.pid


def _actualizo(proyecto: Path) -> bool:
    estado = proyecto / "data" / "tmp" / "actualizacion.estado.json"
    return estado.exists() and json.loads(estado.read_text(encoding="utf-8"))["estado"] == "ok"


def test_vigilante_sinCerrojoActualizaYLoSuelta(proyecto: Path) -> None:
    _ejecutar(proyecto)
    assert _actualizo(proyecto)
    assert not (proyecto / "data" / "tmp" / "actualizacion.lock").exists()


def test_vigilante_quitaLosColoresDeLaSalida(proyecto: Path) -> None:
    _ejecutar(proyecto)
    estado = json.loads((proyecto / "data" / "tmp" / "actualizacion.estado.json").read_text(encoding="utf-8"))
    assert estado["salida"] == "actualizado"


def test_vigilante_recuperaElCerrojoDeUnProcesoMuerto(proyecto: Path) -> None:
    cerrojo = _crearCerrojo(proyecto, _pidMuerto())
    _ejecutar(proyecto)
    assert _actualizo(proyecto)
    assert not cerrojo.exists()


def test_vigilante_respetaElCerrojoDeUnProcesoVivo(proyecto: Path) -> None:
    cerrojo = _crearCerrojo(proyecto, os.getpid())
    _ejecutar(proyecto)
    assert cerrojo.exists()
    assert not _actualizo(proyecto)
    assert (proyecto / "data" / "tmp" / "actualizacion.solicitada.json").exists()


def test_vigilante_recuperaUnCerrojoDemasiadoViejo(proyecto: Path) -> None:
    cerrojo = _crearCerrojo(proyecto, os.getpid())
    _envejecer(cerrojo / "pid", 40)
    _ejecutar(proyecto)
    assert _actualizo(proyecto)


def test_vigilante_cerrojoSinPidTieneUnMinutoDeMargen(proyecto: Path) -> None:
    cerrojo = _crearCerrojo(proyecto)
    _ejecutar(proyecto)
    assert not _actualizo(proyecto)
    _envejecer(cerrojo, 5)
    _ejecutar(proyecto)
    assert _actualizo(proyecto)
