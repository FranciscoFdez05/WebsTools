"""Tests de install.sh --actualizar: vuelta atras y actualizacion sin sudo, con el sistema simulado."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "install.sh"
UNIDAD_REAL = 'UNIDAD="/etc/systemd/system/${SERVICIO}.service"'

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sh") is None or (hasattr(os, "geteuid") and os.geteuid() == 0),
    reason="script POSIX del host Linux, que ademas se niega a correr como root",
)

# pip se apunta; /healthz responde segun la version que haya en disco; lo demas, Python de verdad
PYTHON_SIMULADO = """#!/bin/sh
case "$*" in
    *"pip install"*) echo "pip $(cat requirements.txt)" >> "$REGISTRO"; [ "$(cat requirements.txt)" != imposible ] ;;
    *healthz*) ! grep -q rota version.py ;;
    *password_ajustes*) ;;
    *) exec "$PYTHON_REAL" "$@" ;;
esac
"""
SUDO_SIMULADO = """#!/bin/sh
[ -n "$SUDO_LIBRE" ] || exit 1
echo "sudo $*" >> "$REGISTRO"
case "$1" in tee) cat > "$2" ;; esac
"""


class Servidor:
    """Clon instalado, con su remoto, y los comandos del sistema sustituidos por simulacros."""

    def __init__(self, raiz: Path) -> None:
        self.remoto, self.clon, self.bin = raiz / "remoto", raiz / "clon", raiz / "bin"
        self.registro, self.unidad = raiz / "registro.txt", raiz / "webstools.service"
        self.registro.touch()
        self._simularSistema()
        self._crearRemoto()
        self.git(raiz, "clone", "-q", self.remoto.as_posix(), self.clon.as_posix())
        self._ejecutable(self.clon / ".venv" / "bin" / "python", PYTHON_SIMULADO)
        (self.clon / ".env").write_text("SECRET_KEY=x\n", encoding="utf-8")

    @staticmethod
    def _ejecutable(ruta: Path, contenido: str) -> None:
        ruta.parent.mkdir(parents=True, exist_ok=True)
        ruta.write_text(contenido, encoding="utf-8", newline="\n")
        ruta.chmod(0o755)

    @staticmethod
    def git(carpeta: Path, *argumentos: str) -> str:
        opciones = ["-c", "user.name=t", "-c", "user.email=t@t", "-c", "core.autocrlf=false"]
        return subprocess.run(
            ["git", *opciones, *argumentos], cwd=carpeta, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def _simularSistema(self) -> None:
        self._ejecutable(self.bin / "python3.13", PYTHON_SIMULADO)
        self._ejecutable(self.bin / "sudo", SUDO_SIMULADO)
        self._ejecutable(self.bin / "systemctl", '#!/bin/sh\ncat "$PID_SERVICIO"\n')
        self._ejecutable(self.bin / "dpkg-query", '#!/bin/sh\n[ "$3" != "$FALTA_PAQUETE" ] && echo "install ok installed"\n')
        self._ejecutable(self.bin / "id", '#!/bin/sh\n[ "$1" = -u ] && echo 1000 || echo usuario\n')
        # sleep tampoco espera: los 60 intentos de /healthz pasan al momento
        for nombre in ("apt-get", "journalctl", "sleep"):
            self._ejecutable(self.bin / nombre, "#!/bin/sh\n")

    def _crearRemoto(self) -> None:
        self.remoto.mkdir()
        self.git(self.remoto, "init", "-q", "-b", "main")
        script = SCRIPT.read_text(encoding="utf-8")
        assert UNIDAD_REAL in script
        self._ejecutable(self.remoto / "install.sh", script.replace(UNIDAD_REAL, f'UNIDAD="{self.unidad.as_posix()}"'))
        (self.remoto / ".gitignore").write_text(".venv/\n.env\n", encoding="utf-8")
        (self.remoto / "config.ini").write_text("[server]\nport = 8580\n", encoding="utf-8")
        self.publicar("1.0.0", "viejas")

    def publicar(self, version: str, dependencias: str) -> None:
        """Sube al remoto una version nueva."""
        (self.remoto / "version.py").write_text(f'VERSION = "{version}"\n', encoding="utf-8")
        (self.remoto / "requirements.txt").write_text(dependencias, encoding="utf-8")
        self.git(self.remoto, "add", "-A")
        self.git(self.remoto, "commit", "-q", "-m", version)

    def anadirPaquete(self, paquete: str) -> None:
        """Hace que el install.sh del remoto pida un paquete mas (entra al publicar)."""
        script = self.remoto / "install.sh"
        texto = script.read_text(encoding="utf-8")
        assert texto.count('PAQUETES_APT="python3 ') == 1
        script.write_text(texto.replace('PAQUETES_APT="python3 ', f'PAQUETES_APT="{paquete} python3 '),
                          encoding="utf-8", newline="\n")

    def actualizar(self, **variables: str) -> subprocess.CompletedProcess:
        """Lanza install.sh --actualizar como lo hace el vigilante: sin terminal."""
        entorno = {
            **os.environ, "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "REGISTRO": self.registro.as_posix(), "PYTHON_REAL": Path(sys.executable).as_posix(),
            "PID_SERVICIO": (self.bin / "pid").as_posix(), **variables,
        }
        (self.bin / "pid").write_text(self.pid, encoding="utf-8")
        return subprocess.run(
            ["sh", (self.clon / "install.sh").as_posix(), "--actualizar"], env=entorno, cwd=self.clon,
            stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", timeout=120,
        )

    def instalarUnidad(self) -> None:
        """Deja la unidad como la dejo una instalacion anterior, hecha con sudo."""
        assert self.actualizar(SUDO_LIBRE="1").returncode == 0
        self.registro.write_text("", encoding="utf-8")

    def arrancarServicio(self) -> None:
        # huerfano a proposito: si fuera hijo del test quedaria zombi y kill -0 lo daria por vivo
        self.pid = subprocess.run(
            ["sh", "-c", "sleep 120 >/dev/null 2>&1 & echo $!"], capture_output=True, text=True, check=True,
        ).stdout.strip()

    def servicioVivo(self) -> bool:
        return subprocess.run(["sh", "-c", f"kill -0 {self.pid}"], capture_output=True).returncode == 0

    @property
    def version(self) -> str:
        return (self.clon / "version.py").read_text(encoding="utf-8").split('"')[1]


@pytest.fixture
def servidor(tmp_path: Path):
    servidor = Servidor(tmp_path)
    servidor.pid = "0"
    servidor.instalarUnidad()
    servidor.arrancarServicio()
    yield servidor
    subprocess.run(["sh", "-c", f"kill {servidor.pid}"], capture_output=True)


def test_actualizar_sinSudoReiniciaTerminandoElProceso(servidor: Servidor) -> None:
    servidor.publicar("1.1.0", "nuevas")
    resultado = servidor.actualizar()
    assert resultado.returncode == 0, resultado.stdout + resultado.stderr
    assert servidor.version == "1.1.0"
    assert not servidor.servicioVivo()
    assert "sudo" not in servidor.registro.read_text(encoding="utf-8")


def test_actualizar_conSudoUsaSystemctl(servidor: Servidor) -> None:
    servidor.publicar("1.1.0", "nuevas")
    assert servidor.actualizar(SUDO_LIBRE="1").returncode == 0
    assert "sudo systemctl restart webstools" in servidor.registro.read_text(encoding="utf-8")


@pytest.mark.parametrize("variables", [{}, {"SUDO_LIBRE": "1"}])
def test_actualizar_siNoArrancaVuelveAtras(servidor: Servidor, variables: dict) -> None:
    configLocal = "[server]\nport = 8580\n# mio\n"
    (servidor.clon / "config.ini").write_text(configLocal, encoding="utf-8")
    (servidor.remoto / "config.ini").write_text("[otra]\n[server]\nport = 8580\n", encoding="utf-8")
    servidor.publicar("1.1.0-rota", "nuevas")
    resultado = servidor.actualizar(**variables)
    assert resultado.returncode == 1
    assert "Se ha vuelto a la 1.0.0 y responde" in resultado.stdout
    assert servidor.version == "1.0.0"
    assert (servidor.clon / "config.ini").read_text(encoding="utf-8") == configLocal
    assert servidor.registro.read_text(encoding="utf-8").rstrip().count("pip viejas") == 1


def test_actualizar_siFallanLasDependenciasNoReinicia(servidor: Servidor) -> None:
    servidor.publicar("1.1.0", "imposible")
    resultado = servidor.actualizar()
    assert resultado.returncode == 1
    assert servidor.version == "1.0.0"
    assert servidor.servicioVivo()


def test_actualizar_sinSudoAvisaSiFaltanPaquetes(servidor: Servidor) -> None:
    servidor.publicar("1.1.0", "nuevas")
    resultado = servidor.actualizar(FALTA_PAQUETE="nmap")
    assert resultado.returncode == 1
    assert "Faltan paquetes del sistema" in resultado.stderr
    assert servidor.version == "1.0.0"
    assert servidor.servicioVivo()


def test_actualizar_instalaLosPaquetesQueAnadeLaVersionNueva(servidor: Servidor) -> None:
    servidor.anadirPaquete("paquete-nuevo")
    servidor.publicar("1.1.0", "nuevas")
    assert servidor.actualizar(SUDO_LIBRE="1").returncode == 0
    instalacion = [linea for linea in servidor.registro.read_text(encoding="utf-8").splitlines() if "apt-get install" in linea]
    assert len(instalacion) == 1 and " paquete-nuevo " in instalacion[0]


def test_actualizar_sinSudoAvisaDeUnPaqueteQueAnadeLaVersionNueva(servidor: Servidor) -> None:
    servidor.anadirPaquete("paquete-nuevo")
    servidor.publicar("1.1.0", "nuevas")
    resultado = servidor.actualizar(FALTA_PAQUETE="paquete-nuevo")
    assert resultado.returncode == 1
    assert "no se pueden instalar: paquete-nuevo" in resultado.stderr
    assert servidor.version == "1.0.0"


def test_actualizar_sinSudoAvisaSiCambiaElPuerto(servidor: Servidor) -> None:
    (servidor.clon / "config.ini").write_text("[server]\nport = 9000\n", encoding="utf-8")
    servidor.publicar("1.1.0", "nuevas")
    resultado = servidor.actualizar()
    assert resultado.returncode == 1
    assert "servicio de systemd tiene que cambiar" in resultado.stderr
    assert servidor.servicioVivo()


def test_actualizar_reinstalarLaMismaVersionRotaNoInventaVueltaAtras(servidor: Servidor) -> None:
    (servidor.clon / ".venv" / "bin" / "python").write_text(
        PYTHON_SIMULADO.replace("! grep -q rota version.py", "false"), encoding="utf-8", newline="\n"
    )
    resultado = servidor.actualizar()
    assert resultado.returncode == 1
    assert "no hay una version anterior" in resultado.stderr
