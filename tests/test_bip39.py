import base64
import hashlib
import os
import unicodedata

import pytest

from app import app, limiter
from categories.criptografia import bip39

# vectores oficiales de trezor/python-mnemonic (vectors.json), con passphrase "TREZOR"
VECTORES_TREZOR = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth useful legal winner thank year wave sausage worth title",
        "bc09fca1804f7e69da93c2f2028eb238c227f2e9dda30cd63699232578480a4021b146ad717fbb7e451ce9eb835f43620bf5c514db0f8add49f5d121449d3e87",
    ),
    (
        "68a79eaca2324873eacc50cb9c6eca8cc68ea5d936f98787c60c7ebc74e6ce7c",
        "hamster diagram private dutch cause delay private meat slide toddler razor book happy fancy gospel tennis maple dilemma loan word shrug inflict delay length",
        "64c87cde7e12ecf6704ab95bb1408bef047c22db4cc7491c4271d170a1b213d20b385bc1588d9c7b38f1b39d415665b8a9030c9ec653d75e65f847d8fc1fc440",
    ),
    (
        "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
        "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
        "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
    ),
]

SHA256_DICCIONARIOS = {
    "bip39_english.txt": "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda",
    "bip39_spanish.txt": "46846a5a0139d1e3cb77293e521c2865f7bcdb82c44e8d0a06a2cd0ecba48c0b",
}


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.mark.parametrize("nombreArchivo,sha256Esperado", SHA256_DICCIONARIOS.items())
def test_diccionarios_coincidenConLosOficiales(nombreArchivo, sha256Esperado):
    ruta = os.path.join(os.path.dirname(bip39.__file__), nombreArchivo)
    # se normalizan los saltos de linea: git puede convertirlos a CRLF al hacer checkout en Windows
    with open(ruta, "rb") as archivo:
        contenido = archivo.read().replace(b"\r\n", b"\n")
    assert hashlib.sha256(contenido).hexdigest() == sha256Esperado


def test_obtenerPalabras_idiomaNoSoportado():
    with pytest.raises(ValueError):
        bip39.obtenerPalabras("klingon")


def test_obtenerPalabras_espanolSeMuestraEnNfc():
    palabras = bip39.obtenerPalabras("espanol")
    assert palabras[0] == "ábaco"
    assert unicodedata.is_normalized("NFC", palabras[0])


@pytest.mark.parametrize("entropiaHex,fraseEsperada,semillaEsperada", VECTORES_TREZOR)
def test_vectoresOficiales(entropiaHex, fraseEsperada, semillaEsperada):
    frase = bip39.entropiaAFrase(bytes.fromhex(entropiaHex))
    assert frase == fraseEsperada
    assert bip39.calcularSemilla(frase, "TREZOR").hex() == semillaEsperada


def test_entropiaAFrase_longitudInvalida():
    with pytest.raises(ValueError):
        bip39.entropiaAFrase(b"\x00" * 15)


def test_calcularSemilla_noDependeDeLaCodificacionUnicode():
    # la misma palabra compuesta (NFC) o descompuesta (NFD) tiene que dar la misma semilla
    frase = "ábaco abdomen"
    assert bip39.calcularSemilla(unicodedata.normalize("NFC", frase)) == bip39.calcularSemilla(unicodedata.normalize("NFD", frase))


# los valores 1, 3, 7, 24 y 2048 salen de la captura de referencia y de los extremos del diccionario
@pytest.mark.parametrize("numero,puntos", [
    (1, [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (3, [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (7, [1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
    (24, [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0]),
    (2048, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
])
def test_numeroAPuntos(numero, puntos):
    assert bip39.numeroAPuntos(numero) == puntos


@pytest.mark.parametrize("numeroPalabras,bits", [(12, 128), (15, 160), (18, 192), (21, 224), (24, 256)])
def test_generarFrases_longitudes(numeroPalabras, bits):
    resultado = bip39.generarFrases(numeroPalabras)
    frase = resultado["frases"][0]
    assert resultado["entropiaBits"] == bits
    assert len(frase["frase"].split()) == numeroPalabras
    assert len(frase["entropiaHex"]) == bits // 4
    assert bip39.entropiaAFrase(bytes.fromhex(frase["entropiaHex"])) == frase["frase"]
    assert bip39.leerPuntos(" ".join(str(p["numero"]) for p in frase["palabras"]))["checksumValido"] is True


def test_generarFrases_cantidadDaFrasesDistintas():
    frases = bip39.generarFrases(12, 10)["frases"]
    assert [frase["numero"] for frase in frases] == list(range(1, 11))
    assert len({frase["frase"] for frase in frases}) == 10


def test_generarFrases_palabrasCoincidenConSusPuntos():
    for palabra in bip39.generarFrases(24)["frases"][0]["palabras"]:
        assert sum(punto << bit for bit, punto in enumerate(palabra["puntos"])) == palabra["numero"]
        assert bip39.obtenerPalabras("ingles")[palabra["numero"] - 1] == palabra["palabra"]


def test_generarFrases_aporteCambiaElResultado():
    generadorFijo = lambda numeroBytes: b"\x07" * numeroBytes
    base = bip39.generarFrases(generadorAleatorio=generadorFijo)
    repetida = bip39.generarFrases(generadorAleatorio=generadorFijo)
    conAporte = bip39.generarFrases(aportes={"usuario": "3 1 4 1 5 9"}, generadorAleatorio=generadorFijo)
    assert base["frases"][0]["frase"] == repetida["frases"][0]["frase"]
    assert base["frases"][0]["frase"] != conAporte["frases"][0]["frase"]


def test_generarFrases_lecturaNuevaDelGeneradorPorFrase():
    lecturas = []

    def generadorContado(numeroBytes):
        lecturas.append(numeroBytes)
        return os.urandom(numeroBytes)

    bip39.generarFrases(cantidad=3, aportes={"usuario": "mismo aporte"}, generadorAleatorio=generadorContado)
    assert len(lecturas) == 3


def test_generarFrases_aportesNoSeReparten():
    # sin el prefijo de longitud, "ab"+"c" y "a"+"bc" alimentarian al hash con los mismos bytes
    primero = bip39._mezclarEntropia(b"s", [b"ab", b"c"], 16)
    segundo = bip39._mezclarEntropia(b"s", [b"a", b"bc"], 16)
    assert primero != segundo


def test_generarFrases_soloDeclaraLasFuentesUsadas():
    assert bip39.generarFrases()["fuentesEntropia"] == [bip39.FUENTE_SISTEMA]
    fuentes = bip39.generarFrases(aportes={"movimiento": "1:2:3", "navegador": ""})["fuentesEntropia"]
    assert fuentes == [bip39.FUENTE_SISTEMA, bip39.FUENTES_EXTERNAS["movimiento"]]


def test_generarFrases_passphraseCambiaSemillaYDerivados():
    generadorFijo = lambda numeroBytes: b"\x07" * numeroBytes
    sinPassphrase = bip39.generarFrases(generadorAleatorio=generadorFijo)["frases"][0]
    conPassphrase = bip39.generarFrases(passphrase="secreto", generadorAleatorio=generadorFijo)["frases"][0]
    assert sinPassphrase["frase"] == conPassphrase["frase"]
    assert sinPassphrase["semillaHex"] != conPassphrase["semillaHex"]
    assert sinPassphrase["contrasena"] != conPassphrase["contrasena"]
    assert sinPassphrase["claveHex"] != conPassphrase["claveHex"]


@pytest.mark.parametrize("argumentos", [
    {"numeroPalabras": 13},
    {"numeroPalabras": "doce"},
    {"numeroPalabras": None},
    {"cantidad": 0},
    {"cantidad": 11},
    {"idioma": "klingon"},
    {"idioma": 5},
    {"passphrase": 5},
    {"aportes": {"usuario": 5}},
])
def test_generarFrases_parametrosInvalidos(argumentos):
    with pytest.raises(ValueError):
        bip39.generarFrases(**argumentos)


def test_derivarSecretos_formatoYDeterminismo():
    semilla = bip39.calcularSemilla(VECTORES_TREZOR[0][1], "TREZOR")
    secretos = bip39.derivarSecretos(semilla)
    assert secretos == bip39.derivarSecretos(semilla)
    assert len(secretos["contrasena"]) == 24
    assert bytes.fromhex(secretos["claveHex"]) == base64.b64decode(secretos["claveBase64"])
    assert len(secretos["claveHex"]) == 64
    assert secretos["contrasena"] != base64.urlsafe_b64encode(bytes.fromhex(secretos["claveHex"])[:18]).decode("ascii")


def test_leerPuntos_fraseValida():
    numeros = " ".join(["1"] * 11 + ["4"])
    resultado = bip39.leerPuntos(numeros)
    assert resultado["frase"] == VECTORES_TREZOR[0][1]
    assert resultado["checksumValido"] is True
    assert resultado["numeroPalabras"] == 12


def test_leerPuntos_checksumInvalido():
    resultado = bip39.leerPuntos(" ".join(["1"] * 12))
    assert resultado["frase"] == " ".join(["abandon"] * 12)
    assert resultado["checksumValido"] is False


def test_leerPuntos_fraseIncompletaTraduceSinChecksum():
    resultado = bip39.leerPuntos("1, 2;3")
    assert resultado["frase"] == "abandon ability able"
    assert resultado["checksumValido"] is None


def test_leerPuntos_ultimaPalabraDelDiccionario():
    assert bip39.leerPuntos("2048")["frase"] == "zoo"


def test_leerPuntos_espanol():
    assert bip39.leerPuntos("1", "espanol")["frase"] == "ábaco"


@pytest.mark.parametrize("numeros,textoError", [
    ("", "al menos una"),
    ("   ", "al menos una"),
    ("1 0 3", "Palabra 2"),
    ("1 2049", "Palabra 2"),
    ("1 dos", "Palabra 2"),
    ("-1", "Palabra 1"),
    ("1.5", "Palabra 1"),
    ("٣", "Palabra 1"),
    (" ".join(["1"] * 25), "como maximo"),
])
def test_leerPuntos_numerosInvalidos(numeros, textoError):
    with pytest.raises(ValueError, match=textoError):
        bip39.leerPuntos(numeros)


def test_leerPuntos_tipoInvalido():
    with pytest.raises(ValueError):
        bip39.leerPuntos(5)


@pytest.mark.parametrize("slug", ["generar-bip39", "leer-puntos-bip39"])
def test_paginasDeHerramientas(cliente, slug):
    respuesta = cliente.get(f"/criptografia/{slug}")
    html = respuesta.get_data(as_text=True)
    assert respuesta.status_code == 200
    assert "js/bip39.js" in html
    assert "avisoBip39" in html


def test_soloElLectorMuestraElDiccionario(cliente):
    assert "panelDiccionarioBip39" in cliente.get("/criptografia/leer-puntos-bip39").get_data(as_text=True)
    assert "panelDiccionarioBip39" not in cliente.get("/criptografia/generar-bip39").get_data(as_text=True)


def test_apiGenerar_noSeCacheaYDevuelveLasFrasesPedidas(cliente):
    respuesta = cliente.post("/criptografia/api/generar-bip39", json={
        "numeroPalabras": "24",
        "cantidad": "2",
        "idioma": "espanol",
        "entropiaExtra": "6 6 1",
        "entropiaNavegador": "abcd",
        "entropiaMovimiento": "1:2:3",
        "passphrase": "x",
    })
    datos = respuesta.get_json()
    assert respuesta.status_code == 200
    assert respuesta.headers["Cache-Control"] == "no-store"
    assert len(datos["frases"]) == 2
    assert len(datos["frases"][0]["palabras"]) == 24
    assert len(datos["fuentesEntropia"]) == 4
    assert datos["frases"][0]["frase"].split()[0] in bip39.obtenerPalabras("espanol")


def test_apiGenerar_valoresPorDefecto(cliente):
    datos = cliente.post("/criptografia/api/generar-bip39", json={}).get_json()
    assert datos["numeroPalabras"] == 12
    assert datos["idioma"] == "ingles"
    assert len(datos["frases"]) == 1


def test_apiGenerar_parametroInvalido(cliente):
    respuesta = cliente.post("/criptografia/api/generar-bip39", json={"numeroPalabras": 13})
    assert respuesta.status_code == 400
    assert "error" in respuesta.get_json()


def test_apiGenerar_tipoInvalidoNoDaError500(cliente):
    respuesta = cliente.post("/criptografia/api/generar-bip39", json={"entropiaExtra": 5})
    assert respuesta.status_code == 400


def test_apiLeerPuntos(cliente):
    respuesta = cliente.post("/criptografia/api/leer-puntos-bip39", json={"numeros": " ".join(["1"] * 11 + ["4"])})
    datos = respuesta.get_json()
    assert respuesta.status_code == 200
    assert respuesta.headers["Cache-Control"] == "no-store"
    assert datos["checksumValido"] is True
    assert datos["frase"] == VECTORES_TREZOR[0][1]


def test_apiLeerPuntos_invalido(cliente):
    respuesta = cliente.post("/criptografia/api/leer-puntos-bip39", json={"numeros": "4000"})
    assert respuesta.status_code == 400


def test_rutaPalabras(cliente):
    respuesta = cliente.get("/criptografia/bip39-palabras/ingles")
    palabras = respuesta.get_json()["palabras"]
    assert respuesta.status_code == 200
    assert len(palabras) == 2048
    assert palabras[0] == "abandon"


def test_rutaPalabras_idiomaInexistente(cliente):
    respuesta = cliente.get("/criptografia/bip39-palabras/klingon")
    assert respuesta.status_code == 404
    assert "error" in respuesta.get_json()
