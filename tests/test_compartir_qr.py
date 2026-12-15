"""Tests de Compartir por QR (Descargas): almacen de cifrados, rutas y codificador QR en JS."""

import io
import json
import os
import shutil
import subprocess
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import tls
from app import app, limiter
from categories.descargas import compartidos
from config import Config

RAIZ = Path(__file__).resolve().parent.parent
QR_JS = RAIZ / "static" / "js" / "qr.js"


class RelojFalso:
    """Reloj controlable para probar la caducidad sin esperar."""

    def __init__(self, ahora: float = 1_000_000.0):
        self.ahora = ahora

    def __call__(self) -> float:
        return self.ahora


def _cifrarComoElNavegador(contenido: bytes, nombre: str = "foto.jpg") -> tuple[bytes, bytes]:
    """Reproduce el formato de cifrado-compartido.js: IV || AES-GCM(len || cabecera || datos)."""
    clave = AESGCM.generate_key(bit_length=256)
    cabecera = json.dumps({"nombre": nombre, "tipo": "image/jpeg", "tamano": len(contenido)}).encode()
    claro = len(cabecera).to_bytes(4, "big") + cabecera + contenido
    iv = os.urandom(12)
    return iv + AESGCM(clave).encrypt(iv, claro, None), clave


def _descifrarComoElNavegador(cifrado: bytes, clave: bytes) -> tuple[dict, bytes]:
    claro = AESGCM(clave).decrypt(cifrado[:12], cifrado[12:], None)
    largo = int.from_bytes(claro[:4], "big")
    return json.loads(claro[4:4 + largo]), claro[4 + largo:]


@pytest.fixture
def reloj() -> RelojFalso:
    return RelojFalso()


@pytest.fixture
def almacen(tmp_path, reloj, monkeypatch) -> compartidos.AlmacenCompartidos:
    """Almacen en un directorio temporal, el mismo que usan las rutas durante el test."""
    almacenTemporal = compartidos.AlmacenCompartidos(tmp_path / "compartidos", reloj)
    monkeypatch.setattr(compartidos, "almacen", almacenTemporal)
    return almacenTemporal


@pytest.fixture
def cliente(almacen):
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _crear(almacen, contenido=b"x" * 100, segundos=600, descargas=1, maxTotal=10_000, maxActivos=5):
    return almacen.crear(io.BytesIO(contenido), segundos, descargas, maxTotal, maxActivos)


def _subir(cliente, contenido: bytes, **campos):
    datos = {"archivo": (io.BytesIO(contenido), "cifrado.bin"), **campos}
    return cliente.post("/descargas/api/compartir-qr", data=datos, content_type="multipart/form-data")


# --- almacen ----------------------------------------------------------------------------


def test_crearGuardaElCifradoYDevuelveToken(almacen):
    compartido, token = _crear(almacen, b"abc" * 20)

    assert compartidos.idValido(compartido.id)
    assert almacen.rutaDatos(compartido.id).read_bytes() == b"abc" * 20
    assert compartido.tamano == 60
    assert token and token not in (almacen.directorio / f"{compartido.id}.json").read_text()


def test_crearRechazaUnContenidoDemasiadoCorto(almacen):
    with pytest.raises(ValueError):
        _crear(almacen, b"x" * (compartidos.TAMANO_MINIMO_CIFRADO - 1))
    assert not list(almacen.directorio.glob("*"))


def test_crearRespetaElMaximoDeActivos(almacen):
    _crear(almacen, maxActivos=1)
    with pytest.raises(compartidos.CapacidadAgotada):
        _crear(almacen, maxActivos=1)


def test_crearRespetaElTopeTotalYNoDejaRestos(almacen):
    _crear(almacen, b"x" * 600, maxTotal=1000)
    with pytest.raises(compartidos.CapacidadAgotada):
        _crear(almacen, b"x" * 600, maxTotal=1000)
    assert len(list(almacen.directorio.glob("*.bin"))) == 1


def test_unCompartidoCaducadoNoSeEntregaYSeBorra(almacen, reloj):
    compartido, _ = _crear(almacen, segundos=60)
    reloj.ahora += 60

    with pytest.raises(compartidos.CompartidoNoEncontrado):
        almacen.consultar(compartido.id)
    assert not almacen.rutaDatos(compartido.id).exists()


def test_losCaducadosNoCuentanParaElMaximo(almacen, reloj):
    _crear(almacen, segundos=60, maxActivos=1)
    reloj.ahora += 61
    _crear(almacen, maxActivos=1)
    assert almacen.purgar() == 1


def test_reservarDescargaDescuentaYAvisaDeLaUltima(almacen):
    compartido, _ = _crear(almacen, descargas=2)

    assert almacen.reservarDescarga(compartido.id)[1] is False
    assert almacen.reservarDescarga(compartido.id)[1] is True
    with pytest.raises(compartidos.CompartidoNoEncontrado):
        almacen.reservarDescarga(compartido.id)


def test_descargasIlimitadasNoSeAgotan(almacen):
    compartido, _ = _crear(almacen, descargas=None)
    for _ in range(10):
        assert almacen.reservarDescarga(compartido.id)[1] is False
    assert almacen.consultar(compartido.id).descargasRestantes is None


def test_unSoloUsoNoSeEntregaDosVecesAunqueLleguenAlaVez(almacen):
    compartido, _ = _crear(almacen, descargas=1)
    entregas = []

    def intentar():
        try:
            almacen.reservarDescarga(compartido.id)
            entregas.append(True)
        except compartidos.CompartidoNoEncontrado:
            pass

    hilos = [threading.Thread(target=intentar) for _ in range(8)]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join()
    assert len(entregas) == 1


def test_borrarExigeElTokenCorrecto(almacen):
    compartido, token = _crear(almacen)

    assert almacen.borrar(compartido.id, "otro") is False
    assert almacen.borrar(compartido.id, "") is False
    assert almacen.borrar(compartido.id, token) is True
    with pytest.raises(compartidos.CompartidoNoEncontrado):
        almacen.consultar(compartido.id)


@pytest.mark.parametrize("idMalo", ["", "..", "../../etc/passwd", "a" * 21, "a" * 23, "a/b" + "c" * 19])
def test_idsNoValidosNoTocanElDisco(almacen, idMalo):
    assert not compartidos.idValido(idMalo)
    with pytest.raises(compartidos.CompartidoNoEncontrado):
        almacen.consultar(idMalo)
    assert almacen.borrar(idMalo, "token") is False


def test_metadatosRotosSeDescartan(almacen):
    compartido, _ = _crear(almacen)
    (almacen.directorio / f"{compartido.id}.json").write_text("{roto", encoding="utf-8")

    with pytest.raises(compartidos.CompartidoNoEncontrado):
        almacen.consultar(compartido.id)
    assert almacen.purgar() == 0


@pytest.mark.parametrize("caducidad, descargas", [("1 semana", "1"), ("1 hora", "7"), ("1 hora", "0")])
def test_resolverOpcionesRechazaValoresFueraDeLista(caducidad, descargas):
    with pytest.raises(ValueError):
        compartidos.resolverOpciones(caducidad, descargas)


def test_resolverOpcionesAplicaLosValoresPorDefecto():
    assert compartidos.resolverOpciones(None, None) == (3600, 1)
    assert compartidos.resolverOpciones("24 horas", "ilimitadas") == (86400, None)


# --- rutas ------------------------------------------------------------------------------


def test_herramientaRegistradaConSuIcono(cliente):
    respuesta = cliente.get("/descargas/compartir-qr")
    html = respuesta.get_data(as_text=True)

    assert respuesta.status_code == 200
    assert "js/qr.js" in html and "js/cifrado-compartido.js" in html and "js/compartir-qr.js" in html
    assert (RAIZ / "static" / "img" / "herramientas" / "descargas" / "compartir-qr.svg").is_file()


def test_idaYVueltaCifradoDeExtremoAExtremo(cliente):
    original = os.urandom(5000)
    cifrado, clave = _cifrarComoElNavegador(original, "vacaciones.jpg")

    creado = _subir(cliente, cifrado, caducidad="10 minutos", descargas="1")
    assert creado.status_code == 200
    datos = creado.get_json()
    assert datos["descargasRestantes"] == 1
    assert datos["rutaRecogida"] == f"/descargas/compartido/{datos['id']}"
    assert datos["origenHttps"] is None
    assert "vacaciones" not in json.dumps(datos)

    pagina = cliente.get(datos["rutaRecogida"])
    assert pagina.status_code == 200
    assert pagina.headers["Cache-Control"] == "no-store"
    assert "js/compartido.js" in pagina.get_data(as_text=True)

    descarga = cliente.post(f"/descargas/api/compartido/{datos['id']}/datos")
    assert descarga.status_code == 200
    assert descarga.headers["Cache-Control"] == "no-store"
    cabecera, contenido = _descifrarComoElNavegador(descarga.data, clave)
    descarga.close()
    assert cabecera["nombre"] == "vacaciones.jpg"
    assert contenido == original


def test_trasLaUltimaDescargaDesapareceDelDisco(cliente, almacen):
    datos = _subir(cliente, b"y" * 64).get_json()

    descarga = cliente.post(f"/descargas/api/compartido/{datos['id']}/datos")
    descarga.close()

    assert not almacen.rutaDatos(datos["id"]).exists()
    assert cliente.post(f"/descargas/api/compartido/{datos['id']}/datos").status_code == 404
    assert cliente.get(datos["rutaRecogida"]).status_code == 404


def test_verLaPaginaNoGastaDescargas(cliente):
    datos = _subir(cliente, b"y" * 64).get_json()
    for _ in range(3):
        assert cliente.get(datos["rutaRecogida"]).status_code == 200
    assert cliente.post(f"/descargas/api/compartido/{datos['id']}/datos").status_code == 200


def test_losDatosNoSeEntreganPorGet(cliente):
    datos = _subir(cliente, b"y" * 64).get_json()
    assert cliente.get(f"/descargas/api/compartido/{datos['id']}/datos").status_code == 405


def test_subidaSinArchivoOConOpcionesNoValidas(cliente):
    sinArchivo = cliente.post("/descargas/api/compartir-qr", data={"caducidad": "1 hora"}, content_type="multipart/form-data")
    assert sinArchivo.status_code == 400
    assert _subir(cliente, b"y" * 64, caducidad="1 ano").status_code == 400
    assert _subir(cliente, b"corto").status_code == 400


def test_subidaConElAlmacenLlenoResponde503(cliente, monkeypatch):
    monkeypatch.setattr(Config, "compartirMaxActivos", 1)
    assert _subir(cliente, b"y" * 64).status_code == 200
    lleno = _subir(cliente, b"y" * 64)
    assert lleno.status_code == 503
    assert "espera" in lleno.get_json()["error"]


def test_borrarDesdeLaWeb(cliente):
    datos = _subir(cliente, b"y" * 64).get_json()
    ruta = f"/descargas/api/compartido/{datos['id']}/borrar"

    assert cliente.post(ruta, json={"token": "falso"}).status_code == 404
    assert cliente.post(ruta, json={}).status_code == 404
    assert cliente.post(ruta, json={"token": datos["tokenBorrado"]}).status_code == 200
    assert cliente.get(datos["rutaRecogida"]).status_code == 404


def test_paginaDeUnCompartidoInexistente(cliente):
    respuesta = cliente.get("/descargas/compartido/" + "a" * 22)
    assert respuesta.status_code == 404
    assert "ya no esta disponible" in respuesta.get_data(as_text=True)


def test_crearDesdeOtraWebSeRechaza(cliente):
    respuesta = cliente.post(
        "/descargas/api/compartir-qr",
        data={"archivo": (io.BytesIO(b"y" * 64), "cifrado.bin")},
        content_type="multipart/form-data",
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert respuesta.status_code == 403


@pytest.mark.parametrize(
    "host, esperado",
    [
        ("webstools.casa:8580", "https://webstools.casa:8543"),
        ("localhost:8580", "https://192.168.1.50:8543"),
        ("10.0.0.9:8580", "https://192.168.1.50:8543"),
    ],
)
def test_origenHttpsDelQr(cliente, monkeypatch, host, esperado):
    monkeypatch.setattr(tls, "httpsActivo", lambda: True)
    monkeypatch.setattr(tls, "leerEstado", lambda: {"nombres": ["192.168.1.50", "webstools.casa", "localhost"]})
    monkeypatch.setattr(tls, "ipLan", lambda: "192.168.1.50")
    monkeypatch.setattr(Config, "puertoHttps", 8543)
    monkeypatch.setattr(Config, "hostsPermitidos", frozenset({"webstools.casa"}))

    datos = cliente.post(
        "/descargas/api/compartir-qr",
        data={"archivo": (io.BytesIO(b"y" * 64), "cifrado.bin")},
        content_type="multipart/form-data",
        headers={"Host": host},
    ).get_json()
    assert datos["origenHttps"] == esperado


# --- codificador QR del navegador -------------------------------------------------------


@pytest.mark.skipif(shutil.which("node") is None, reason="hace falta Node.js para ejecutar qr.js")
@pytest.mark.parametrize(
    "texto",
    [
        "a",
        "https://192.168.1.50:8543/descargas/compartido/AbCdEfGhIjKlMnOpQrStUv#k=" + "Q" * 43,
        "x" * 300,
        "x" * 666,
        "enlace con ñ y €",
    ],
)
def test_qrJsSeLeeConUnLectorReal(texto, tmp_path):
    pyzbar = pytest.importorskip("pyzbar.pyzbar")
    from PIL import Image

    script = (
        "const { generarQr } = require(process.argv[1]);"
        "process.stdout.write(JSON.stringify(generarQr(process.argv[2])));"
    )
    salida = subprocess.run(
        ["node", "-e", script, str(QR_JS), texto], capture_output=True, text=True, timeout=30, check=True
    ).stdout
    qr = json.loads(salida)

    escala, margen = 4, 4
    lado = (qr["tamano"] + margen * 2) * escala
    imagen = Image.new("L", (lado, lado), 255)
    for y, fila in enumerate(qr["modulos"]):
        for x, oscuro in enumerate(fila):
            if oscuro:
                imagen.paste(0, ((x + margen) * escala, (y + margen) * escala, (x + margen + 1) * escala, (y + margen + 1) * escala))

    leidos = pyzbar.decode(imagen)
    assert leidos and leidos[0].data.decode("utf-8") == texto


@pytest.mark.skipif(shutil.which("node") is None, reason="hace falta Node.js para ejecutar qr.js")
def test_qrJsRechazaTextosQueNoCaben():
    script = "const { generarQr } = require(process.argv[1]); generarQr('x'.repeat(667));"
    resultado = subprocess.run(["node", "-e", script, str(QR_JS)], capture_output=True, text=True, timeout=30)
    assert resultado.returncode != 0
    assert "admite como mucho" in resultado.stderr


# --- restos en disco --------------------------------------------------------------------


class FlujoCortado(io.BytesIO):
    """Entrega un bloque y falla, como una subida interrumpida o un disco lleno."""

    def read(self, *argumentos):
        if self.tell():
            raise OSError("cortado")
        return super().read(10)


def test_unaSubidaCortadaNoDejaRestos(almacen):
    with pytest.raises(OSError):
        almacen.crear(FlujoCortado(b"x" * 100), 600, 1, 10_000, 5)
    assert not list(almacen.directorio.glob("*"))


def test_purgarRetiraLosCifradosSinMetadatos(almacen):
    compartido, _ = _crear(almacen)
    huerfano = almacen.directorio / f"{'a' * 22}.bin"
    huerfano.write_bytes(b"x" * 100)

    assert almacen.purgar() == 1
    assert not huerfano.exists()
    assert almacen.rutaDatos(compartido.id).exists()
