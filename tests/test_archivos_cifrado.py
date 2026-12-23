"""Tests de Cifrar / Descifrar Archivo: formato, errores y ruta completa por el sandbox."""

import io

import pytest

from app import app, limiter
from categories.archivos import cifrado

URL = "/archivos/api/cifrar-archivo"


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def scryptRapido(monkeypatch):
    monkeypatch.setattr(cifrado, "SCRYPT_N", 2**4)


def _enviar(cliente, contenido=b"datos", nombre="a.txt", **campos):
    return cliente.post(URL, data={"archivo": (io.BytesIO(contenido), nombre), **campos}, content_type="multipart/form-data")


@pytest.mark.parametrize("contenido", [b"x", b"\x00\xff" * 5000, b"WTSC" * 20], ids=["unByte", "binario", "conLaFirma"])
def test_idaYVuelta(scryptRapido, contenido):
    nombreCifrado, datos = cifrado.cifrarArchivo(contenido, "informe año.pdf", "clave", "clave")

    assert nombreCifrado == "informe año.pdf.cifrado"
    assert "informe".encode() not in datos
    assert cifrado.descifrarArchivo(datos, "clave") == ("informe año.pdf", contenido)


def test_cifrarDosVecesDaResultadosDistintos(scryptRapido):
    assert cifrado.cifrarArchivo(b"x", "a", "c", "c")[1] != cifrado.cifrarArchivo(b"x", "a", "c", "c")[1]


def test_descifrar_contrasenaIncorrecta(scryptRapido):
    _, datos = cifrado.cifrarArchivo(b"x", "a.txt", "clave", "clave")
    with pytest.raises(ValueError, match="incorrecta"):
        cifrado.descifrarArchivo(datos, "otra")


def test_descifrar_contrasenaConTildeDescompuesta(scryptRapido):
    _, datos = cifrado.cifrarArchivo(b"x", "a.txt", "canci\u00f3n", "canci\u00f3n")
    assert cifrado.descifrarArchivo(datos, "cancio\u0301n")[1] == b"x"


def test_descifrar_cualquierByteAlteradoSeRechaza(scryptRapido):
    _, datos = cifrado.cifrarArchivo(b"contenido", "a.txt", "clave", "clave")
    for posicion in range(len(datos)):
        alterado = bytearray(datos)
        alterado[posicion] ^= 1
        with pytest.raises(ValueError):
            cifrado.descifrarArchivo(bytes(alterado), "clave")


def test_descifrar_archivoTruncadoOAjeno(scryptRapido):
    _, datos = cifrado.cifrarArchivo(b"contenido", "a.txt", "clave", "clave")
    with pytest.raises(ValueError, match="incompleto"):
        cifrado.descifrarArchivo(datos[:20], "clave")
    with pytest.raises(ValueError, match="no se cifro"):
        cifrado.descifrarArchivo(b"%PDF-1.7", "clave")
    with pytest.raises(ValueError, match="incorrecta"):
        cifrado.descifrarArchivo(datos[:-1], "clave")


def test_descifrar_nombreConRutaSeQuedaEnElNombreBase(scryptRapido, monkeypatch):
    with monkeypatch.context() as parche:
        parche.setattr(cifrado, "_nombreSeguro", lambda nombre: nombre)
        _, datos = cifrado.cifrarArchivo(b"x", "../../etc/passwd", "clave", "clave")
    assert cifrado.descifrarArchivo(datos, "clave")[0] == "passwd"


def test_ruta_idaYVuelta(cliente):
    respuesta = _enviar(cliente, b"secreto", "notas año.txt", operacion="Cifrar", contrasena="clave", confirmacion="clave")
    assert respuesta.status_code == 200
    assert "filename*=UTF-8''notas%20a%C3%B1o.txt.cifrado" in respuesta.headers["Content-Disposition"]
    assert b"secreto" not in respuesta.data

    # al descifrar no hace falta repetir la contrasena, y manda el nombre guardado
    respuesta = _enviar(cliente, respuesta.data, "renombrado.bin", operacion="Descifrar", contrasena="clave")
    assert respuesta.status_code == 200
    assert respuesta.data == b"secreto"
    assert "filename*=UTF-8''notas%20a%C3%B1o.txt;" in respuesta.headers["Content-Disposition"]


@pytest.mark.parametrize("campos, mensaje", [
    ({"operacion": "Cifrar"}, "Falta la contrasena"),
    ({"operacion": "Cifrar", "contrasena": "a"}, "Repite la contrasena"),
    ({"operacion": "Cifrar", "contrasena": "a", "confirmacion": "b"}, "no coinciden"),
    ({"operacion": "Descifrar", "contrasena": "a"}, "no se cifro"),
    ({"operacion": "Otra", "contrasena": "a"}, "Operacion"),
    ({"contrasena": "a"}, "Repite la contrasena"),
])
def test_ruta_erroresControlados(cliente, campos, mensaje):
    respuesta = _enviar(cliente, **campos)
    assert respuesta.status_code == 400
    assert mensaje in respuesta.get_json()["error"]


def test_ruta_sinArchivo(cliente):
    respuesta = cliente.post(URL, data={"operacion": "Cifrar"}, content_type="multipart/form-data")
    assert respuesta.status_code == 400
