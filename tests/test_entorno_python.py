"""Reconstruccion de .venv: el script, su lanzador y las rutas del panel Dev. No instala nada."""

import subprocess
import sys
import time

import pytest

import entorno_python
from app import app, limiter
from config import Config
from tools import recrear_venv

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}


@pytest.fixture
def cliente(monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "")
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture(autouse=True)
def proyecto(tmp_path, monkeypatch):
    """Un proyecto falso: ningun test puede tocar el .venv de verdad."""
    trabajo = tmp_path / "data" / "entorno"
    for nombre, valor in {
        "RAIZ": tmp_path, "VENV": tmp_path / ".venv", "TRABAJO": trabajo, "ANTERIOR": trabajo / "anterior",
        "CONSTRUCTOR": trabajo / "constructor", "RUEDAS": trabajo / "ruedas", "MARCA_DOCKER": tmp_path / "no-docker",
    }.items():
        monkeypatch.setattr(recrear_venv, nombre, valor)
    monkeypatch.setattr(entorno_python, "RUTA_SALIDA", trabajo / "salida.log")
    monkeypatch.setattr(entorno_python, "gestor", entorno_python.GestorEntorno())
    monkeypatch.setattr(sys, "prefix", sys.base_prefix)
    monkeypatch.setattr(recrear_venv, "VERSION_MAXIMA_PROBADA", tuple(sys.version_info[:2]))
    return tmp_path


@pytest.fixture
def ordenes(monkeypatch):
    """Sustituye venv y pip: anota cada orden y crea la carpeta del entorno. `falla` corta en una."""
    class Ordenes(list):
        falla = None

    anotadas = Ordenes()

    def ejecutar(*comando):
        texto = " ".join(map(str, comando[1:]))
        anotadas.append(texto)
        if anotadas.falla and anotadas.falla in texto:
            raise recrear_venv.ErrorEntorno("fallo simulado")
        if comando[1:3] == ("-m", "venv"):
            comando[3].mkdir(parents=True)
            (comando[3] / "nuevo").touch()

    monkeypatch.setattr(recrear_venv, "_ejecutar", ejecutar)
    return anotadas


def _venvViejo(proyecto):
    (proyecto / ".venv").mkdir()
    (proyecto / ".venv" / "viejo").touch()


def test_recrear_sustituyeYGuardaElAnterior(proyecto, ordenes):
    _venvViejo(proyecto)
    assert recrear_venv.main() == 0
    assert (proyecto / ".venv" / "nuevo").exists() and not (proyecto / ".venv" / "viejo").exists()
    assert (recrear_venv.ANTERIOR / "viejo").exists()
    assert not recrear_venv.CONSTRUCTOR.exists() and not recrear_venv.RUEDAS.exists()


def test_recrear_sinVenvPrevio(proyecto, ordenes):
    assert recrear_venv.main() == 0
    assert (proyecto / ".venv" / "nuevo").exists()


@pytest.mark.parametrize("paso", ["pip wheel", "--no-index", "pip check", "import flask"])
def test_recrear_siFallaQuedaElDeAntes(proyecto, ordenes, paso, capsys):
    _venvViejo(proyecto)
    ordenes.falla = paso
    assert recrear_venv.main() == 1
    assert (proyecto / ".venv" / "viejo").exists() and not (proyecto / ".venv" / "nuevo").exists()
    assert "fallo simulado" in capsys.readouterr().out


def test_recrear_recuperaUnIntentoCortadoAMedias(proyecto, ordenes):
    recrear_venv.ANTERIOR.mkdir(parents=True)
    (recrear_venv.ANTERIOR / "viejo").touch()
    ordenes.falla = "pip wheel"
    assert recrear_venv.main() == 1
    assert (proyecto / ".venv" / "viejo").exists()


def test_recrear_seNiegaEnDockerYDesdeUnVenv(proyecto, ordenes, monkeypatch, capsys):
    monkeypatch.setattr(sys, "prefix", str(proyecto / ".venv"))
    assert recrear_venv.main() == 1
    (proyecto / "no-docker").touch()
    assert recrear_venv.main() == 1
    salida = capsys.readouterr().out
    assert "Python del sistema" in salida and "Docker" in salida and not ordenes


def test_recrear_avisaSiElPythonEsDemasiadoNuevo(ordenes, monkeypatch, capsys):
    monkeypatch.setattr(recrear_venv, "VERSION_MAXIMA_PROBADA", (3, 1))
    ordenes.falla = "pip wheel"
    assert recrear_venv.main() == 1
    assert "mas nuevo que los probados" in capsys.readouterr().out


def test_estado_venvRoto(proyecto):
    python = recrear_venv.pythonDeVenv(proyecto / ".venv")
    assert entorno_python._estadoVenv()["error"] == "No existe"
    python.parent.mkdir(parents=True)
    python.write_text("no es un ejecutable")
    python.chmod(0o755)
    estado = entorno_python._estadoVenv()
    assert estado["existe"] and not estado["funciona"] and estado["error"]


def test_buscarInterpretes_probadosPrimeroYSinVenvNiAntiguos(monkeypatch):
    pythons = {"a": [[3, 15, 3], "a", False], "b": [[3, 12, 1], "b", False], "c": [[3, 13, 9], "c", False],
               "venv": [[3, 11, 0], "v", True], "viejo": [[3, 9, 0], "d", False], "repetido": [[3, 13, 0], "e", False]}
    monkeypatch.setattr(recrear_venv, "VERSION_MAXIMA_PROBADA", (3, 13))
    monkeypatch.setattr(entorno_python, "_rutasCandidatas", lambda: [*pythons, "roto"])
    monkeypatch.setattr(entorno_python, "_consultar", lambda ruta: (pythons.get(ruta), ""))
    assert [(uno.version, uno.probado) for uno in entorno_python.buscarInterpretes()] == [("3.13.9", True), ("3.12.1", True), ("3.15.3", False)]


def test_rutaLanzador_leeLaSalidaDePy():
    salida = " -V:3.15[-64] *   C:\\Users\\Ana Lopez\\Python\\python.exe\n -V:3.13          D:\\py313\\python3.13.exe\n"
    assert entorno_python._RUTA_LANZADOR.findall(salida) == ["C:\\Users\\Ana Lopez\\Python\\python.exe", "D:\\py313\\python3.13.exe"]


def _esperarFin():
    limite = time.monotonic() + 20
    while entorno_python.gestor.progreso()["enMarcha"]:
        assert time.monotonic() < limite, "no termina"
        time.sleep(0.05)
    return entorno_python.gestor.progreso()


@pytest.fixture
def conInterprete(monkeypatch, proyecto):
    """El panel solo ve el Python de los tests y lanza un script inofensivo."""
    guion = proyecto / "guion.py"
    monkeypatch.setattr(entorno_python, "RUTA_GUION", guion)
    monkeypatch.setattr(entorno_python, "buscarInterpretes", lambda: [entorno_python.Interprete("3.13.9", sys.executable, True)])
    return guion


@pytest.mark.parametrize("codigo, correcta", [("print('hecho')", True), ("print('hecho'); raise SystemExit(1)", False)])
def test_ruta_recrearYProgreso(cliente, conInterprete, codigo, correcta):
    conInterprete.write_text(codigo)
    respuesta = cliente.post("/api/dev/entorno/recrear", json={"version": "3.13.9"}, environ_base=LOCAL)
    assert respuesta.status_code == 202
    _esperarFin()
    progreso = cliente.get("/api/dev/entorno/progreso", environ_base=LOCAL).get_json()
    assert progreso["correcta"] is correcta and "hecho" in progreso["salida"]


def test_ruta_soloUnaALaVez(cliente, conInterprete, proyecto):
    conInterprete.write_text(f"import os,time\nwhile not os.path.exists({str(proyecto / 'fin')!r}): time.sleep(0.05)")
    assert cliente.post("/api/dev/entorno/recrear", json={"version": "3.13.9"}, environ_base=LOCAL).status_code == 202
    segunda = cliente.post("/api/dev/entorno/recrear", json={"version": "3.13.9"}, environ_base=LOCAL)
    (proyecto / "fin").touch()
    _esperarFin()
    assert segunda.status_code == 409 and "Ya se esta" in segunda.get_json()["error"]


@pytest.mark.parametrize("cuerpo, estado", [(None, 400), ([], 400), ({"version": 3}, 400), ({"version": "C:\\mal.exe"}, 409)])
def test_ruta_versionNoValida(cliente, conInterprete, cuerpo, estado):
    assert cliente.post("/api/dev/entorno/recrear", json=cuerpo, environ_base=LOCAL).status_code == estado
    assert entorno_python.gestor.progreso() == {"enMarcha": False, "correcta": None, "salida": ""}


def test_ruta_bloqueadaEnDocker(cliente, conInterprete, proyecto):
    (proyecto / "no-docker").touch()
    respuesta = cliente.post("/api/dev/entorno/recrear", json={"version": "3.13.9"}, environ_base=LOCAL)
    assert respuesta.status_code == 409 and "Docker" in respuesta.get_json()["error"]


def test_ruta_estado(cliente, conInterprete):
    estado = cliente.get("/api/dev/entorno", environ_base=LOCAL).get_json()
    assert estado["venv"]["error"] == "No existe" and estado["interpretes"][0]["version"] == "3.13.9"
    assert "recrear_venv.py" in estado["comando"]


def test_rutas_cerradasDesdeLaRed(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    for ruta in ("/api/dev/entorno", "/api/dev/entorno/progreso"):
        assert cliente.get(ruta, environ_base=REMOTO).status_code == 401
    assert cliente.post("/api/dev/entorno/recrear", json={"version": "3.13.9"}, environ_base=REMOTO).status_code == 401


def test_guion_seEjecutaSinPaquetes():
    # -I -S: sin site-packages, como un Python recien instalado
    codigo = f"import runpy; runpy.run_path({recrear_venv.__file__!r}, run_name='prueba')"
    assert subprocess.run([sys.executable, "-I", "-S", "-c", codigo], timeout=60).returncode == 0
