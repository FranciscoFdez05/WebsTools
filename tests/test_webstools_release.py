"""Tests de la instalacion desde la release: el paquete y despliegue/webstools.sh, con docker y curl simulados."""

import os
import shutil
import subprocess
import tarfile
from pathlib import Path

import pytest

from version import VERSION

RAIZ = Path(__file__).resolve().parent.parent
NUEVA = "99.0.0"

pytestmark = pytest.mark.skipif(shutil.which("sh") is None, reason="scripts POSIX del host Linux")

# "compose up" falla con las versiones de ROTAS; lo que se pide a la imagen se contesta aqui
DOCKER_SIMULADO = """#!/bin/sh
echo "$WEBSTOOLS_VERSION $*" >> "$REGISTRO"
case "$*" in
    pull*) [ -z "$FALLO_PULL" ] ;;
    *token_hex*) echo clave-generada ;;
    *password_ajustes*) echo pw-generada ;;
    *puertos.py*) echo "8580 8543" ;;
    "compose up"*) case " $ROTAS " in *" $WEBSTOOLS_VERSION "*) exit 1 ;; esac ;;
esac
"""
CURL_SIMULADO = """#!/bin/sh
case "$*" in
    *releases/latest*) printf '%s' "https://github.com/x/y/releases/tag/v$ULTIMA" ;;
    */webstools-docker-"$PAQUETE".tar.gz) cp "$KIT_NUEVO" "$3" ;;
esac
"""


def _escribirEjecutable(ruta: Path, contenido: str) -> None:
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8", newline="\n")
    ruta.chmod(0o755)


class Instalacion:
    """Paquete de la release recien descomprimido y otro de una version posterior."""

    def __init__(self, raiz: Path) -> None:
        self.raiz, self.carpeta, self.registro = raiz, raiz / "webstools", raiz / "registro.txt"
        subprocess.run(["sh", "tools/empaquetar_release.sh", raiz.as_posix()], cwd=RAIZ, check=True, capture_output=True)
        with tarfile.open(raiz / f"webstools-docker-{VERSION}.tar.gz") as paquete:
            paquete.extractall(raiz, filter="data")
        nuevo = raiz / "nuevo" / "webstools"
        shutil.copytree(self.carpeta, nuevo)
        (nuevo / "VERSION").write_text(f"{NUEVA}\n", encoding="utf-8")
        (nuevo / "Caddyfile").write_text("nuevo", encoding="utf-8")
        (nuevo / "config.ini").write_text("de fabrica", encoding="utf-8")
        with tarfile.open(raiz / "nuevo.tar.gz", "w:gz") as paquete:
            paquete.add(nuevo, "webstools")
        _escribirEjecutable(raiz / "bin" / "docker", DOCKER_SIMULADO)
        _escribirEjecutable(raiz / "bin" / "curl", CURL_SIMULADO)

    def ejecutar(self, *argumentos: str, **variables: str) -> subprocess.CompletedProcess:
        entorno = {
            **os.environ, "PATH": f"{self.raiz / 'bin'}{os.pathsep}{os.environ['PATH']}",
            "REGISTRO": self.registro.as_posix(), "KIT_NUEVO": (self.raiz / "nuevo.tar.gz").as_posix(),
            "ULTIMA": NUEVA, "PAQUETE": NUEVA, **variables,
        }
        return subprocess.run(
            ["sh", "./webstools.sh", *argumentos], cwd=self.carpeta, env=entorno,
            capture_output=True, text=True, encoding="utf-8", timeout=60,
        )

    def leer(self, nombre: str) -> str:
        return (self.carpeta / nombre).read_text(encoding="utf-8")

    @property
    def arranques(self) -> list[str]:
        """Version de cada "compose up", en orden."""
        return [linea.split()[0] for linea in self.registro.read_text(encoding="utf-8").splitlines() if "compose up" in linea]


@pytest.fixture
def instalacion(tmp_path: Path) -> Instalacion:
    return Instalacion(tmp_path)


def test_primerArranque_creaElEnvYLaContrasena(instalacion: Instalacion) -> None:
    resultado = instalacion.ejecutar()

    assert resultado.returncode == 0, resultado.stderr
    assert "SECRET_KEY=clave-generada\n" in instalacion.leer(".env")
    assert "COMPOSE_FILE=docker-compose.yml:docker-compose.release.yml" in instalacion.leer(".env")
    assert "pw-generada" in resultado.stdout
    assert instalacion.arranques == [VERSION]


def test_segundoArranque_conservaElEnv(instalacion: Instalacion) -> None:
    instalacion.ejecutar()
    (instalacion.carpeta / ".env").write_text("SECRET_KEY=mia\nAJUSTES_PASSWORD=\n", encoding="utf-8")

    resultado = instalacion.ejecutar()

    assert resultado.returncode == 0, resultado.stderr
    assert instalacion.leer(".env") == "SECRET_KEY=mia\nAJUSTES_PASSWORD=\n"
    assert "pw-generada" not in resultado.stdout


@pytest.mark.parametrize("argumentos", [(), (NUEVA,), (f"v{NUEVA}",)])
def test_actualizar_conservaLaConfiguracion(instalacion: Instalacion, argumentos: tuple) -> None:
    instalacion.ejecutar()
    (instalacion.carpeta / "config.ini").write_text("mio", encoding="utf-8")
    fase = instalacion.raiz / "fase.json"

    resultado = instalacion.ejecutar("--actualizar", *argumentos, WT_FASE_ARCHIVO=fase.as_posix())

    assert resultado.returncode == 0, resultado.stderr
    assert instalacion.leer("VERSION").strip() == NUEVA
    assert instalacion.leer("Caddyfile") == "nuevo"
    assert instalacion.leer("config.ini") == "mio"
    assert instalacion.arranques == [VERSION, NUEVA]
    assert '"fase": "correcta"' in fase.read_text(encoding="utf-8")


@pytest.mark.parametrize("version, etiqueta", [("2.4.0", "2.4.0"), ("2.5.0", "v2.5.0")])
def test_actualizar_aUnaVersionAnterior_usaSusNombres(instalacion: Instalacion, version: str, etiqueta: str) -> None:
    resultado = instalacion.ejecutar("--actualizar", f"v{version}", PAQUETE=etiqueta)

    assert resultado.returncode == 0, resultado.stderr
    assert f" pull ghcr.io/franciscofdez05/webstools:{etiqueta}\n" in instalacion.registro.read_text(encoding="utf-8")


def test_actualizar_siNoArrancaVuelveAtras(instalacion: Instalacion) -> None:
    instalacion.ejecutar()
    caddyfile = instalacion.leer("Caddyfile")

    resultado = instalacion.ejecutar("--actualizar", ROTAS=NUEVA)

    assert resultado.returncode == 1
    assert f"Se ha vuelto a la {VERSION}" in resultado.stdout
    assert instalacion.leer("VERSION").strip() == VERSION
    assert instalacion.leer("Caddyfile") == caddyfile
    assert instalacion.arranques == [VERSION, NUEVA, VERSION]


def test_actualizar_siFallaLaDescargaNoTocaNada(instalacion: Instalacion) -> None:
    instalacion.ejecutar()

    resultado = instalacion.ejecutar("--actualizar", FALLO_PULL="1")

    assert resultado.returncode == 1
    assert "No se ha cambiado nada" in resultado.stderr
    assert instalacion.leer("VERSION").strip() == VERSION
    assert instalacion.arranques == [VERSION]


@pytest.mark.parametrize("ultima, codigo", [(VERSION, 0), ("https://github.com/x/y/releases", 1), ("1.0;ls", 1)])
def test_actualizar_sinVersionNuevaOInvalidaNoArranca(instalacion: Instalacion, ultima: str, codigo: int) -> None:
    resultado = instalacion.ejecutar("--actualizar", ULTIMA=ultima)

    assert resultado.returncode == codigo
    assert not instalacion.registro.exists()
