import json
import time
from datetime import datetime

import pytest

import actualizador
from version import VERSION


class ConsultorFalso:
    """Sustituto de ConsultorVersionRemota: devuelve lo que se le diga y apunta si se forzo."""

    def __init__(self, **respuesta):
        self.respuesta = {"publicada": None, "error": None, "novedades": [], "comprobado": None, **respuesta}
        self.forzado = None

    def consultar(self, forzar=False):
        self.forzado = forzar
        return self.respuesta


@pytest.fixture
def repoActualizable(monkeypatch):
    monkeypatch.setattr(actualizador, "estadoRepositorio", lambda: {"puedeAplicar": True, "motivo": "", "rama": "main"})
    monkeypatch.setattr(actualizador.Config, "permitirAplicarActualizacion", True)


@pytest.mark.parametrize(
    "remota,instalada,esperado",
    [
        ("1.0.1", "1.0.0", True),
        ("1.1.0", "1.0.9", True),
        ("1.10.0", "1.9.0", True),  # comparacion numerica, no alfabetica
        ("1.0.0", "1.0.0", False),
        ("0.9.0", "1.0.0", False),
        ("2.0", "1.9.9", True),
        ("", "1.0.0", False),
    ],
)
def test_esMasNueva(remota, instalada, esperado):
    assert actualizador.esMasNueva(remota, instalada) is esperado


def test_comprobarActualizacion_detectaVersionNueva(repoActualizable):
    novedades = [{"version": "99.0.0", "fecha": "2026-01-15", "texto": "- Novedades"}]
    consultor = ConsultorFalso(publicada="99.0.0", novedades=novedades, comprobado="2026-01-15T10:00:00")

    info = actualizador.comprobarActualizacion(consultor=consultor)

    assert info["versionInstalada"] == VERSION
    assert info["versionDisponible"] == "99.0.0"
    assert info["hayActualizacion"] is True
    assert info["publicada"] == "2026-01-15"
    assert info["novedades"] == novedades
    assert "## v99.0.0 - 2026-01-15" in info["notas"]
    assert info["puedeAplicar"] is True
    assert info["error"] is None
    assert consultor.forzado is False


def test_comprobarActualizacion_pasaElForzado(repoActualizable):
    consultor = ConsultorFalso(publicada=VERSION)

    actualizador.comprobarActualizacion(forzar=True, consultor=consultor)

    assert consultor.forzado is True


def test_comprobarActualizacion_versionAlDia(repoActualizable):
    info = actualizador.comprobarActualizacion(consultor=ConsultorFalso(publicada=VERSION))

    assert info["hayActualizacion"] is False
    assert info["versionDisponible"] == VERSION
    assert info["notas"] == ""


def test_comprobarActualizacion_sinVersionPublicada(repoActualizable):
    consultor = ConsultorFalso(error="GitHub no encuentra el repositorio o la rama configurados.")

    info = actualizador.comprobarActualizacion(consultor=consultor)

    assert info["hayActualizacion"] is False
    assert info["versionDisponible"] is None
    assert "no encuentra" in info["error"]
    assert info["versionInstalada"] == VERSION


def test_comprobarActualizacion_errorConVersionConocida(repoActualizable):
    # un corte de red no borra lo que ya se sabia: sigue habiendo version nueva
    info = actualizador.comprobarActualizacion(consultor=ConsultorFalso(publicada="99.0.0", error="sin red"))

    assert info["hayActualizacion"] is True
    assert info["error"] == "sin red"


def test_comprobarActualizacion_aplicarDesactivadoEnConfig(monkeypatch):
    monkeypatch.setattr(actualizador, "estadoRepositorio", lambda: {"puedeAplicar": True, "motivo": "", "rama": "main"})
    monkeypatch.setattr(actualizador.Config, "permitirAplicarActualizacion", False)

    info = actualizador.comprobarActualizacion(consultor=ConsultorFalso(publicada="99.0.0"))

    assert info["hayActualizacion"] is True
    assert info["puedeAplicar"] is False
    assert "permitirAplicar" in info["motivoNoAplicar"]


def test_estadoRepositorio_rechazaCambiosSinConfirmar(monkeypatch):
    monkeypatch.setattr(actualizador.shutil, "which", lambda nombre: "/usr/bin/git")
    monkeypatch.setattr(actualizador.Path, "exists", lambda self: True)
    monkeypatch.setattr(actualizador, "_git", lambda *args, **kwargs: (True, "M app.py" if args[0] == "status" else "main"))

    estado = actualizador.estadoRepositorio()

    assert estado["puedeAplicar"] is False
    assert "cambios locales" in estado["motivo"]


def test_estadoRepositorio_sinGitInstalado(monkeypatch):
    monkeypatch.setattr(actualizador.shutil, "which", lambda nombre: None)

    estado = actualizador.estadoRepositorio()

    assert estado["puedeAplicar"] is False
    assert "git no esta instalado" in estado["motivo"]


def test_aplicarActualizacion_traeLosCambiosYPideReinicio(monkeypatch, repoActualizable):
    comandos = []

    def gitFalso(*args, **kwargs):
        comandos.append(args)
        if args[0] == "rev-parse":
            return True, "bbbbbbb" if comandos.count(args) > 1 else "aaaaaaa"
        if args[0] == "pull":
            return True, "Updating aaaaaaa..bbbbbbb"
        if args[0] == "log":
            return True, "bbbbbbb un cambio\nccccccc otro cambio"
        return True, ""

    monkeypatch.setattr(actualizador, "_git", gitFalso)
    monkeypatch.setattr(actualizador, "recargarHerramientas", lambda: {"totalHerramientas": 65})

    resultado = actualizador.aplicarActualizacion()

    assert ("pull", "--ff-only") in comandos
    assert resultado["aplicado"] is True
    assert resultado["error"] is None
    assert resultado["commitAnterior"] == "aaaaaaa"
    assert resultado["commitNuevo"] == "bbbbbbb"
    assert len(resultado["cambios"]) == 2
    # el proceso sigue con el codigo viejo cargado: la version nueva solo entra al reiniciar
    assert resultado["requiereReinicio"] is True
    assert resultado["catalogo"]["totalHerramientas"] == 65


def test_aplicarActualizacion_sinNadaQueTraer(monkeypatch, repoActualizable):
    monkeypatch.setattr(actualizador, "_git", lambda *args, **kwargs: (True, "aaaaaaa" if args[0] == "rev-parse" else "Already up to date."))

    resultado = actualizador.aplicarActualizacion()

    assert resultado["aplicado"] is False
    assert resultado["error"] is None
    assert resultado["requiereReinicio"] is False
    assert resultado["catalogo"] is None


def test_aplicarActualizacion_pullQueFalla(monkeypatch, repoActualizable):
    def gitFalso(*args, **kwargs):
        if args[0] == "pull":
            return False, "fatal: Not possible to fast-forward, aborting."
        return True, "aaaaaaa"

    monkeypatch.setattr(actualizador, "_git", gitFalso)
    resultado = actualizador.aplicarActualizacion()

    assert resultado["aplicado"] is False
    assert "fast-forward" in resultado["error"]
    assert resultado["commitNuevo"] == resultado["commitAnterior"]


def test_aplicarActualizacion_seNiegaSiNoSePuede(monkeypatch):
    monkeypatch.setattr(actualizador.Config, "permitirAplicarActualizacion", True)
    monkeypatch.setattr(
        actualizador,
        "estadoRepositorio",
        lambda: {"puedeAplicar": False, "motivo": "git no esta instalado en el servidor.", "rama": None},
    )

    # ValueError: las rutas lo traducen a un 400 con el motivo, no a un 500
    with pytest.raises(ValueError, match="git no esta instalado"):
        actualizador.aplicarActualizacion()


def test_aplicarActualizacion_desactivadaEnConfig(monkeypatch):
    monkeypatch.setattr(actualizador.Config, "permitirAplicarActualizacion", False)

    with pytest.raises(ValueError, match="permitirAplicar"):
        actualizador.aplicarActualizacion()


# --- Actualizacion completa: senial + vigilante en el host ---------------------------------


@pytest.fixture
def canalTemporal(monkeypatch, tmp_path):
    """Redirige el canal de senial a un directorio temporal, para no tocar data/tmp/ de verdad."""
    datos = tmp_path / "data" / "tmp"
    monkeypatch.setattr(actualizador, "RUTA_DATOS", datos)
    monkeypatch.setattr(actualizador, "RUTA_SOLICITADA", datos / "actualizacion.solicitada.json")
    monkeypatch.setattr(actualizador, "RUTA_ESTADO", datos / "actualizacion.estado.json")
    monkeypatch.setattr(actualizador, "RUTA_LATIDO", datos / "vigilante.latido")
    monkeypatch.setattr(actualizador, "RUTA_FASE", datos / "actualizacion.fase")
    return datos


def test_panelActualizacion_sinNadaPedidoTodaviaMuestraReposo(canalTemporal):
    panel = actualizador.panelActualizacion()

    assert panel == {
        "enMarcha": False,
        "solicitadaHaceSegundos": None,
        "vigilanteVisto": False,
        "ultimoResultado": None,
        "fase": None,
    }


def test_solicitarActualizacion_dejaLaSenial(canalTemporal):
    resultado = actualizador.solicitarActualizacion()

    assert resultado["aceptada"] is True
    assert resultado["enMarcha"] is True
    assert actualizador.RUTA_SOLICITADA.exists()
    contenido = json.loads(actualizador.RUTA_SOLICITADA.read_text(encoding="utf-8"))
    assert contenido["versionInstalada"] == VERSION


def test_solicitarActualizacion_yaEnMarchaNoDejaOtraSenial(canalTemporal):
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "en_marcha",
        "actualizadoEn": datetime.now().isoformat(timespec="seconds"),
    })

    resultado = actualizador.solicitarActualizacion()

    assert resultado["aceptada"] is False
    assert resultado["enMarcha"] is True
    assert not actualizador.RUTA_SOLICITADA.exists()


def test_solicitarActualizacion_enMarchaExpiradaSePuedeVolverAPedir(canalTemporal):
    antigua = datetime.fromtimestamp(time.time() - actualizador.ESPERA_MAXIMA_SEGUNDOS - 60)
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "en_marcha",
        "actualizadoEn": antigua.isoformat(timespec="seconds"),
    })

    resultado = actualizador.solicitarActualizacion()

    assert resultado["aceptada"] is True
    assert actualizador.RUTA_SOLICITADA.exists()


def test_panelActualizacion_vigilanteVistoConLatidoReciente(canalTemporal):
    actualizador.RUTA_DATOS.mkdir(parents=True, exist_ok=True)
    actualizador.RUTA_LATIDO.touch()

    assert actualizador.panelActualizacion()["vigilanteVisto"] is True


def test_panelActualizacion_ultimoResultado(canalTemporal):
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "ok",
        "actualizadoEn": "2026-09-28T10:00:00",
        "salida": "Actualizacion correcta",
    })

    panel = actualizador.panelActualizacion()

    assert panel["enMarcha"] is False
    assert panel["ultimoResultado"] == {
        "estado": "ok",
        "actualizadoEn": "2026-09-28T10:00:00",
        "salida": "Actualizacion correcta",
    }


def test_panelActualizacion_solicitudSinConsumirCuentaComoEnMarcha(canalTemporal):
    actualizador._escribirJsonAtomico(actualizador.RUTA_SOLICITADA, {
        "solicitadaEn": datetime.now().isoformat(timespec="seconds"),
        "versionInstalada": VERSION,
    })

    panel = actualizador.panelActualizacion()

    assert panel["enMarcha"] is True
    assert panel["solicitadaHaceSegundos"] is not None


def _escribirFase(fase, detalle=""):
    actualizador._escribirJsonAtomico(actualizador.RUTA_FASE, {
        "fase": fase,
        "momento": "2026-12-09T10:00:00+01:00",
        "detalle": detalle,
    })


def _vigilanteTrabajando():
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "en_marcha",
        "actualizadoEn": datetime.now().isoformat(timespec="seconds"),
    })


def test_panelActualizacion_faseEnCursoMientrasElVigilanteTrabaja(canalTemporal):
    _vigilanteTrabajando()
    _escribirFase("construyendo", "2.1.0")

    panel = actualizador.panelActualizacion()

    assert panel["enMarcha"] is True
    assert panel["fase"] == {
        "fase": "construyendo",
        "momento": "2026-12-09T10:00:00+01:00",
        "detalle": "2.1.0",
    }


def test_panelActualizacion_faseVolviendoSeExpone(canalTemporal):
    _vigilanteTrabajando()
    _escribirFase("volviendo", "2.0.0")

    assert actualizador.panelActualizacion()["fase"]["fase"] == "volviendo"


def test_panelActualizacion_faseDeOtraVezSinVigilanteTrabajandoSeIgnora(canalTemporal):
    # pedida pero sin recoger: el "correcta" que queda es de la actualizacion anterior
    actualizador._escribirJsonAtomico(actualizador.RUTA_SOLICITADA, {
        "solicitadaEn": datetime.now().isoformat(timespec="seconds"),
        "versionInstalada": VERSION,
    })
    _escribirFase("correcta", "2.0.0")

    panel = actualizador.panelActualizacion()

    assert panel["enMarcha"] is True
    assert panel["fase"] is None


def test_panelActualizacion_faseConActualizacionTerminadaSeIgnora(canalTemporal):
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "ok",
        "actualizadoEn": "2026-12-09T10:05:00",
        "salida": "",
    })
    _escribirFase("correcta", "2.0.0")

    assert actualizador.panelActualizacion()["fase"] is None


@pytest.mark.parametrize("contenido", [
    '{"fase": "borrando-todo", "momento": "", "detalle": ""}',
    '["construyendo"]',
    '{"fase": "constru',
    "",
])
def test_panelActualizacion_faseDesconocidaOCorruptaSeIgnora(canalTemporal, contenido):
    _vigilanteTrabajando()
    actualizador.RUTA_FASE.write_text(contenido, encoding="utf-8")

    assert actualizador.panelActualizacion()["fase"] is None


def test_panelActualizacion_faseSinCamposOpcionales(canalTemporal):
    _vigilanteTrabajando()
    actualizador.RUTA_FASE.write_text('{"fase": "descargando"}', encoding="utf-8")

    assert actualizador.panelActualizacion()["fase"] == {"fase": "descargando", "momento": "", "detalle": ""}


def test_solicitarActualizacion_borraLaFaseAnterior(canalTemporal):
    _escribirFase("correcta", "2.0.0")

    resultado = actualizador.solicitarActualizacion()

    assert resultado["aceptada"] is True
    assert not actualizador.RUTA_FASE.exists()


def test_solicitarActualizacion_sinFaseAnteriorNoFalla(canalTemporal):
    assert actualizador.solicitarActualizacion()["aceptada"] is True


def test_solicitarActualizacion_trasOtraAntiguaCuentaComoEnMarcha(canalTemporal):
    """La hora de la actualizacion anterior no puede hacer que la nueva se de por perdida."""
    antigua = datetime.fromtimestamp(time.time() - actualizador.ESPERA_MAXIMA_SEGUNDOS - 60)
    actualizador._escribirJsonAtomico(actualizador.RUTA_ESTADO, {
        "estado": "ok",
        "solicitadaEn": antigua.isoformat(timespec="seconds"),
        "actualizadoEn": antigua.isoformat(timespec="seconds"),
    })

    resultado = actualizador.solicitarActualizacion()

    assert resultado["aceptada"] is True
    assert resultado["enMarcha"] is True
    assert resultado["solicitadaHaceSegundos"] < 60
    assert actualizador.solicitarActualizacion()["aceptada"] is False
