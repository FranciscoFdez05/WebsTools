"""Tests de los formatos compatibles de Cifrar / Descifrar Archivo y del codigo de ejemplo.

Los archivos fijos los crearon OpenSSL, GnuPG, 7-Zip y pyrage: comprueban que se lee lo que
escriben otros programas, no solo lo propio.
"""

import base64
import io
import re
import zipfile

import pytest

from app import app, limiter
from categories.archivos import cifrado, cifrado_age, cifrado_openpgp, cifrado_zip, ejemplos_cifrado
from categories.archivos.cifrado_comun import (
    FORMATO_AGE,
    FORMATO_OPENPGP,
    FORMATO_OPENSSL_128,
    FORMATO_OPENSSL_256,
    FORMATO_WEBSTOOLS,
    FORMATO_ZIP,
    FORMATOS,
)

URL = "/archivos/api/cifrar-archivo"
CLAVE = "clave larga 123"
CONTENIDO = b"hola desde otro programa\n" * 4
COMPATIBLES = [formato for formato in FORMATOS if formato != FORMATO_WEBSTOOLS]
ARCHIVOS_DE_OTROS = {
    "gpg": (
        "jA0ECQMK35xAcun64q7g0lYBHg5A8doXosFRABRc953Imtk+ABU8rAaiF9IOsyFccXLqVGMgn041qvnLO0t0/i+vbP9Jsusl+rR+p4QCW3K+2ghQ7pMZxX8o+TmDvASLpHJyP+aqig==",
        {},
    ),
    "gpgBzip2Armadura": (
        "LS0tLS1CRUdJTiBQR1AgTUVTU0FHRS0tLS0tCgpqQTBFQ1FNS3luYUNMdmErRHduZzBva0JhSlM4YWxkbE5EeTNDc2RWNmUzNVRnaTZ5OUlMUzZlNzlCd3N1MmRrCjJIdWNrZ29rVHIy"
        "bENLZUZ0RHRIaGhwaWZDVEp6L3lVb0pOcjJWRE15MDVWR2o3SC9mN2ZodkxRcElZNzRva0oKbDVCMzQ5Wmd0V2pUMDlZbkhuek1wWXBWSG80NWJQVksyTXI2UGtXcGxhd3BZMm1CNzJ2"
        "MmR4dTFmZkRBclNmWgp4Q09zWE5RK0lwQkZ2QT09Cj13bjJGCi0tLS0tRU5EIFBHUCBNRVNTQUdFLS0tLS0K",
        {},
    ),
    "opensslAes256": (
        "U2FsdGVkX18muKeGzSB0VQcFuhts2Q/qwbjwQDEd8QXuhjGtHmAA1odSSO0vc0XzQNh7PZzXwDLivvtbpy8U/QhSyVTY8Mj2LHDxZq7teoBTMeBZeBng9+79+IfRX6uvSCEufRjpjY3a"
        "Re7F3vKh5SayN04hqoX1pMDZ+Us09qo=",
        {},
    ),
    "opensslAes128Base64": (
        "VTJGc2RHVmtYMThlblFjK1ZMQXpGajNzTnQrb1dtM214dkNyamRWYkZGaTFVaTdLL2Z4Q2dXdDRybTdXMXRidA0KSjFkZC9KemlkQlVxRFRwQ3NXdVI3M1pvQ1hzZDh6TDhKTlJYbW04"
        "b0hSS2ZsRVpxNENYclhVSlZuUlp6UUsreQ0KcDMrRHZpMnMvejRYS0VXb1hqV3FZUGRXU290cFNFczg2QUloUHZZR0txQT0NCg==",
        {"formato": FORMATO_OPENSSL_128, "iteraciones": "10000"},
    ),
    "sieteZipAes256": (
        "UEsDBDMAAQBjALGGnl0AAAAAQgAAAGQAAAAIAAsAaG9sYS50eHQBmQcAAgBBRQMIAHaEcBBJjkPdTcxI9HcyKpJ6ghJKuV62xa3nvuqoKeDjut/t2+u2vapAbFqGXCBaSuUqwidB+7EZ"
        "xvqopzlBT//5x1BLAQI/ADMAAQBjALGGnl0AAAAAQgAAAGQAAAAIAC8AAAAAAAAAIAAAAAAAAABob2xhLnR4dAoAIAAAAAAAAQAYABgjD+x1mN0BAAAAAAAAAAAAAAAAAAAAAAGZBwAC"
        "AEFFAwgAUEsFBgAAAAABAAEAZQAAAHMAAAAAAA==",
        {},
    ),
    "sieteZipAntiguo": (
        "UEsDBBQAAQAIALGGnl0HZ6CiMgAAAGQAAAAIAAAAaG9sYS50eHQPZyJF28CRS9skiaRdoAT4JFdORJk+wIZvplSKPZKAbSrKYBkC4pZIZBuIBM8bFyEOqVBLAQI/ABQAAQAIALGGnl0H"
        "Z6CiMgAAAGQAAAAIACQAAAAAAAAAIAAAAAAAAABob2xhLnR4dAoAIAAAAAAAAQAYAFsSUux1mN0BAAAAAAAAAAAAAAAAAAAAAFBLBQYAAAAAAQABAFoAAABYAAAAAAA=",
        {},
    ),
    "ageArmadura": (
        "LS0tLS1CRUdJTiBBR0UgRU5DUllQVEVEIEZJTEUtLS0tLQ0KWVdkbExXVnVZM0o1Y0hScGIyNHViM0puTDNZeENpMCtJSE5qY25sd2RDQkNjakZ3Y0V0cWEyOW1hbkl4TmtGaA0KTlZk"
        "aFlXZEJJREU0Q25CbU9FOUxPVVIxTlhSNU5FOTFiamhSVlhsblNUSkhiMmhMZGpoalIwaE1hVTltU21GSQ0KVkRRMU5tc0tMUzB0SUVGT2RVSlJaRFp2TWxwV01IQnZWbGQ2VGpoa2RG"
        "ZHBZMkV4VW1GR1ppOUVlWGhKV25sMw0KYWtrMUsxVUtBUUh6eDVRV3FSZHBHdmtWWnJzTmJjdjZUYklnUlpwQXZIK1lFeHM0Nys4MnpiaGxpRkZhbVRRTA0Kcks1dkpKTDlZZUIycWlE"
        "V3dueVF4TzB4SDlXMFZpTzZHNTlQaXpURWpZWTlVUmJSUXE1MmR1UjEwSVN3TEVKNw0KdW1MNDEwR1VMSVNKemVqSG1Odllvc2FCNVZ6KzNSK2dpcWVmdG9MQVVXY0l0NWpad0ZicTJZ"
        "OWsNCi0tLS0tRU5EIEFHRSBFTkNSWVBURUQgRklMRS0tLS0tDQo=",
        {},
    ),
}


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture(autouse=True)
def derivacionRapida(monkeypatch):
    monkeypatch.setattr(cifrado, "SCRYPT_N", 2**4)
    monkeypatch.setattr(cifrado_age, "LOG_N", 4)
    monkeypatch.setattr(cifrado_openpgp, "CONTADOR_S2K", 0)


def _cifrar(formato, contenido=CONTENIDO, nombre="informe año.txt", **opciones):
    return cifrado.cifrarArchivo(contenido, nombre, CLAVE, CLAVE, formato, **opciones)


@pytest.mark.parametrize("contenido", [b"x", bytes(range(256)) * 1000, b"a" * 65536, b"a" * 65537], ids=["unByte", "binario", "bloqueJusto", "bloqueYUno"])
@pytest.mark.parametrize("formato", FORMATOS)
def test_idaYVuelta(formato, contenido):
    nombreCifrado, datos = _cifrar(formato, contenido, iteraciones=1000)
    nombre, claro = cifrado.descifrarArchivo(datos, CLAVE, nombreCifrado, formato, 1000)

    assert (nombre, claro) == ("informe año.txt", contenido)
    assert contenido == b"x" or contenido not in datos


@pytest.mark.parametrize("formato", COMPATIBLES)
def test_contrasenaIncorrecta(formato):
    # OpenSSL no autentica: con la clave mala el relleno cuadra por azar 1 de cada 256 veces
    for _ in range(3):
        try:
            _, claro = cifrado.descifrarArchivo(_cifrar(formato)[1], "otra", "", formato)
        except ValueError as error:
            assert "incorrecta" in str(error)
            return
        assert formato.startswith("OpenSSL") and claro != CONTENIDO
    pytest.fail("acepta una contrasena incorrecta")


@pytest.mark.parametrize("formato", [FORMATO_OPENPGP, FORMATO_AGE])
def test_cualquierByteAlteradoSeRechaza(formato):
    _, datos = _cifrar(formato, b"contenido")
    for posicion in range(len(datos)):
        alterado = bytearray(datos)
        alterado[posicion] ^= 1
        try:
            _, claro = cifrado.descifrarArchivo(bytes(alterado), CLAVE)
        except ValueError:
            continue
        # el byte de version de un SKESK o similar no cambia el contenido; darlo distinto si seria grave
        assert claro == b"contenido", posicion


@pytest.mark.parametrize("formato", COMPATIBLES)
def test_truncadoEnCualquierPuntoSeRechaza(formato):
    _, datos = _cifrar(formato, b"contenido", iteraciones=1000)
    for fin in range(1, len(datos)):
        try:
            _, claro = cifrado.descifrarArchivo(datos[:fin], CLAVE, "", formato, 1000)
        except ValueError:
            continue
        assert formato.startswith("OpenSSL") and claro != b"contenido", fin


@pytest.mark.parametrize("programa", ARCHIVOS_DE_OTROS)
def test_leeArchivosDeOtrosProgramas(programa):
    archivo, opciones = ARCHIVOS_DE_OTROS[programa]
    assert cifrado.descifrarArchivo(base64.b64decode(archivo), CLAVE, "hola.txt.enc", **opciones) == ("hola.txt", CONTENIDO)


def test_zip_seLeeConZipfileYNoDelataElCrc():
    entrada = zipfile.ZipFile(io.BytesIO(_cifrar(FORMATO_ZIP)[1])).infolist()[0]

    assert entrada.filename == "informe año.txt"
    assert (entrada.compress_type, entrada.CRC, entrada.file_size) == (99, 0, len(CONTENIDO))


def test_zip_sinCifrar():
    memoria = io.BytesIO()
    with zipfile.ZipFile(memoria, "w") as comprimido:
        comprimido.writestr("a.txt", "x")
    with pytest.raises(ValueError, match="no esta cifrado"):
        cifrado.descifrarArchivo(memoria.getvalue(), CLAVE)


def test_zip_bombaSeRechaza(monkeypatch):
    monkeypatch.setattr(cifrado_zip, "MAX_BYTES_DESCOMPRIMIDOS", 1000)
    with pytest.raises(ValueError, match="demasiado grande"):
        cifrado.descifrarArchivo(_cifrar(FORMATO_ZIP, bytes(5000))[1], CLAVE)


def test_zip_conRutaSeQuedaEnElNombreBase():
    datos = cifrado_zip.cifrar(b"x", CLAVE.encode(), "../../etc/passwd")
    assert cifrado.descifrarArchivo(datos, CLAVE)[0] == "passwd"


def test_openpgp_paraClavePublica():
    paquete = cifrado_openpgp._paquete(cifrado_openpgp.PAQUETE_CLAVE_PUBLICA, b"\x03" + bytes(20))
    with pytest.raises(ValueError, match="clave publica"):
        cifrado.descifrarArchivo(paquete, CLAVE)


def test_age_paraClavePublicaODemasiadaMemoria():
    with pytest.raises(ValueError, match="clave publica"):
        cifrado.descifrarArchivo(cifrado_age.FIRMA + b"-> X25519 abc\nabc\n--- abc\n", CLAVE)
    exigente = re.sub(rb"(-> scrypt \S+) \d+", rb"\1 30", _cifrar(FORMATO_AGE)[1], count=1)
    with pytest.raises(ValueError, match="memoria"):
        cifrado.descifrarArchivo(exigente, CLAVE)


@pytest.mark.parametrize("iteraciones", ["", "abc", "0", "-5", "999999999", "9" * 5000, None])
def test_iteracionesNoValidas(iteraciones):
    with pytest.raises(ValueError, match="iteraciones"):
        _cifrar(FORMATO_OPENSSL_256, iteraciones=iteraciones)


def test_formatoNoValido():
    with pytest.raises(ValueError, match="Formato"):
        _cifrar("rot13")


def test_nombreSinExtensionConocida():
    assert cifrado._nombreSinExtension("copia.bin") == "descifrado-copia.bin"
    assert cifrado._nombreSinExtension("../nota.txt.AGE") == "nota.txt"


@pytest.mark.parametrize("formato", COMPATIBLES)
def test_ruta_idaYVuelta(cliente, formato):
    campos = {"formato": formato, "contrasena": CLAVE, "iteraciones": "2000"}
    respuesta = cliente.post(URL, data={**campos, "operacion": "Cifrar", "confirmacion": CLAVE, "archivo": (io.BytesIO(b"secreto"), "nota.txt")})
    assert respuesta.status_code == 200
    extension = re.search(r"\((.+)\)", formato)[1]
    assert f"nota.txt{extension};" in respuesta.headers["Content-Disposition"]

    respuesta = cliente.post(URL, data={**campos, "operacion": "Descifrar", "archivo": (io.BytesIO(respuesta.data), f"nota.txt{extension}")})
    assert (respuesta.status_code, respuesta.data) == (200, b"secreto")
    assert "UTF-8''nota.txt;" in respuesta.headers["Content-Disposition"]


@pytest.mark.parametrize("formato", FORMATOS)
def test_ejemplos_todosExistenYSinMarcas(formato):
    for lenguaje in ejemplos_cifrado._EJEMPLOS[formato].requisitos:
        codigo = ejemplos_cifrado.obtenerEjemplo(formato, lenguaje, 12345)["codigo"]
        assert codigo and not re.search(r"@[A-Z_]+@", codigo)
        assert ("12345" in codigo) == formato.startswith("OpenSSL")


def test_ejemplos_ningunoSobra():
    usados = {
        f"{coleccion.prefijo}.{ejemplos_cifrado.EXTENSIONES[lenguaje]}"
        for coleccion in ejemplos_cifrado._EJEMPLOS.values() for lenguaje in coleccion.requisitos
    }
    assert {ruta.name for ruta in ejemplos_cifrado.CARPETA_EJEMPLOS.iterdir() if ruta.is_file()} == usados


@pytest.mark.parametrize("formato", [formato for formato in FORMATOS if "Python" in ejemplos_cifrado._EJEMPLOS[formato].requisitos])
def test_ejemplos_pythonCompila(formato):
    compile(ejemplos_cifrado.obtenerEjemplo(formato, "Python")["codigo"], "descifrar.py", "exec")


def test_ruta_verCodigoNoPideArchivoNiContrasena(cliente):
    respuesta = cliente.post(URL, data={"operacion": "Ver codigo", "formato": FORMATO_OPENSSL_128, "lenguaje": "PHP"})
    assert respuesta.status_code == 200
    assert "BYTES_CLAVE = 16" in respuesta.get_json()["codigo"]


@pytest.mark.parametrize("campos, mensaje", [
    ({"formato": FORMATO_WEBSTOOLS, "lenguaje": "PHP"}, "Disponibles: Python"),
    ({"formato": FORMATO_AGE, "lenguaje": "../../app"}, "Disponibles"),
    ({"formato": "otro"}, "Formato no valido"),
    ({"formato": FORMATO_OPENSSL_256, "iteraciones": "abc"}, "iteraciones"),
])
def test_ruta_verCodigoErrores(cliente, campos, mensaje):
    respuesta = cliente.post(URL, data={"operacion": "Ver codigo", **campos})
    assert respuesta.status_code == 400
    assert mensaje in respuesta.get_json()["error"]
