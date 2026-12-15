"""Tests de docker-update.sh: la vuelta atras cuando la version nueva no se puede levantar."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "docker-update.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="script POSIX del host Linux, que ademas se niega a correr como root",
)

# apunta cada llamada y falla los "up" que pida el test: "nuevo" (el primero) o "todos"
DOCKER_SIMULADO = """#!/bin/sh
echo "$WEBSTOOLS_VERSION $*" >> llamadas.txt
case "$*" in
    "compose up -d --no-build") [ "$FALLO_UP" != todos ] ;;
    "compose up -d") [ -z "$FALLO_UP" ] ;;
esac
"""


def _escribirEjecutable(ruta: Path, contenido: str) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8", newline="\n")
    ruta.chmod(0o755)


def _actualizar(proyecto: Path, falloUp: str) -> tuple[subprocess.CompletedProcess, str]:
    _escribirEjecutable(proyecto / "docker-update.sh", SCRIPT.read_text(encoding="utf-8"))
    _escribirEjecutable(proyecto / "bin" / "docker", DOCKER_SIMULADO)
    # /healthz responde siempre, como haria el contenedor anterior si siguiera en pie
    _escribirEjecutable(proyecto / "bin" / "curl", "#!/bin/sh\necho ok\n")
    (proyecto / ".git").mkdir()
    (proyecto / ".env").touch()
    (proyecto / "version.py").write_text('VERSION = "2.0.0"\n', encoding="utf-8")
    entorno = {**os.environ, "PATH": f"{proyecto / 'bin'}{os.pathsep}{os.environ['PATH']}", "FALLO_UP": falloUp}
    entorno.pop("WT_PROYECTO", None)
    entorno.pop("WT_UPDATE_COPIA", None)
    resultado = subprocess.run(
        ["sh", (proyecto / "docker-update.sh").as_posix(), "--sin-pull"],
        env=entorno, capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    return resultado, (proyecto / "llamadas.txt").read_text(encoding="utf-8")


def test_dockerUpdate_siTodoVaBienNoVuelveAtras(tmp_path: Path) -> None:
    resultado, llamadas = _actualizar(tmp_path, "")
    assert resultado.returncode == 0
    assert "--no-build" not in llamadas


def test_dockerUpdate_vuelveAtrasSiUpFalla(tmp_path: Path) -> None:
    resultado, llamadas = _actualizar(tmp_path, "nuevo")
    assert resultado.returncode == 1
    assert "2.0.0 compose up -d --no-build" in llamadas
    assert "no se ha podido levantar" in resultado.stderr
    assert "Se ha vuelto a la 2.0.0" in resultado.stdout


def test_dockerUpdate_avisaSiLaAnteriorTampocoLevanta(tmp_path: Path) -> None:
    resultado, _ = _actualizar(tmp_path, "todos")
    assert resultado.returncode == 1
    assert "tampoco se ha podido levantar" in resultado.stderr
    assert "Se ha vuelto a la" not in resultado.stdout
