import pytest

from app import app, limiter
from categories.texto import ascii_art, logic


@pytest.mark.parametrize("formato", logic.FORMATOS_SOPORTADOS)
def test_codificar_decodificar_reversible(formato):
    original = "Hola Mundo 123"
    codificado = logic.codificar(original, formato)["resultado"]
    decodificado = logic.decodificar(codificado, formato)["resultado"]
    assert decodificado == original


def test_codificar_formato_invalido():
    with pytest.raises(ValueError):
        logic.codificar("texto", "formato-inexistente")


def test_decodificar_base64_invalida():
    with pytest.raises(ValueError):
        logic.decodificar("no es base64 valido!!", "base64")


def test_decodificarJwt():
    token = (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
        ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0"
        ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    )
    resultado = logic.decodificarJwt(token)
    assert resultado["cabecera"]["alg"] == "HS256"
    assert resultado["cuerpo"]["name"] == "John Doe"


def test_decodificarJwt_formato_invalido():
    with pytest.raises(ValueError):
        logic.decodificarJwt("no-es-un-token")


def test_generarUuid_v4():
    resultado = logic.generarUuid("4")
    assert resultado["version"] == 4
    assert len(resultado["uuid"]) == 36


def test_generarUuid_v1():
    resultado = logic.generarUuid("1")
    assert resultado["version"] == 1


def test_generarUuid_version_invalida():
    with pytest.raises(ValueError):
        logic.generarUuid("5")


def test_generarContrasena_longitud():
    resultado = logic.generarContrasena(16, "si", "si", "si", "si")
    assert resultado["longitud"] == 16
    assert len(resultado["contrasena"]) == 16


def test_generarContrasena_sin_conjuntos():
    with pytest.raises(ValueError):
        logic.generarContrasena(16, "no", "no", "no", "no")


def test_generarContrasena_longitud_fuera_de_rango():
    with pytest.raises(ValueError):
        logic.generarContrasena(2, "si", "si", "no", "no")


def test_generarContrasena_solo_numeros():
    resultado = logic.generarContrasena(10, "no", "no", "si", "no")
    assert resultado["contrasena"].isdigit()


def test_generarPassphrase():
    resultado = logic.generarPassphrase(5, "-")
    assert resultado["numPalabras"] == 5
    assert len(resultado["passphrase"].split("-")) == 5


def test_generarPassphrase_fuera_de_rango():
    with pytest.raises(ValueError):
        logic.generarPassphrase(1, "-")


def test_comprobarFortalezaContrasena_debil():
    resultado = logic.comprobarFortalezaContrasena("123456")
    assert resultado["puntuacion"] <= 1


def test_comprobarFortalezaContrasena_vacia():
    with pytest.raises(ValueError):
        logic.comprobarFortalezaContrasena("")


def test_compararTextos_identicos():
    resultado = logic.compararTextos("hola\nmundo", "hola\nmundo")
    assert resultado["identicos"] is True
    assert resultado["similitud"] == 100.0


def test_compararTextos_diferentes():
    resultado = logic.compararTextos("hola\nmundo", "hola\npython")
    assert resultado["identicos"] is False
    assert "python" in resultado["diff"]


# --- Extractor de IoCs -----------------------------------------------------------------------

TEXTO_IOCS = (
    "Descarga desde hxxps://malo[.]example/a.php?x=1 (C2 en 203.0.113.7 y 2001:db8::5). "
    "Correo de soporte@corp.example.org; adjunto factura.pdf con MD5 44d88612fea8a8f36de82e1278abb02f "
    "y SHA256 " + "a" * 64 + ". Explota cve-2024-3094. Hora 10:30:00, version 1.2.3.4.5, IP mala 999.1.1.1"
)


def test_extraerIocs_encuentraCadaTipo():
    resultado = logic.extraerIocs(TEXTO_IOCS)
    assert resultado["urls"] == ["https://malo.example/a.php?x=1"]
    assert resultado["ipv4"] == ["203.0.113.7"]
    assert resultado["ipv6"] == ["2001:db8::5"]
    assert resultado["emails"] == ["soporte@corp.example.org"]
    assert resultado["md5"] == ["44d88612fea8a8f36de82e1278abb02f"]
    assert resultado["sha256"] == ["a" * 64]
    assert resultado["cves"] == ["CVE-2024-3094"]
    assert "malo.example" in resultado["dominios"]


def test_extraerIocs_descartaFalsosPositivos():
    resultado = logic.extraerIocs(TEXTO_IOCS)
    assert "factura.pdf" not in resultado["dominios"]
    assert "999.1.1.1" not in resultado["ipv4"]
    # una version con 5 numeros no es una IP, ni una hora una IPv6
    assert all(not ip.startswith("2.3.4") for ip in resultado["ipv4"])
    assert resultado["ipv6"] == ["2001:db8::5"]
    # un hash SHA256 no se cuenta ademas como MD5 o SHA1
    assert len(resultado["md5"]) == 1 and resultado["sha1"] == []


def test_extraerIocs_sinDuplicados():
    resultado = logic.extraerIocs("8.8.8.8 y otra vez 8.8.8.8")
    assert resultado["ipv4"] == ["8.8.8.8"]
    assert resultado["total"] == 1


def test_extraerIocs_textoVacio():
    with pytest.raises(ValueError):
        logic.extraerIocs("   ")


def test_extraerIocs_textoLargoSinSeparadoresEsLineal():
    import time

    inicio = time.perf_counter()
    logic.extraerIocs("a" * 300_000 + "." + "1" * 300_000)
    assert time.perf_counter() - inicio < 5


def test_defang():
    texto = logic.defang("ver https://evil.com/x, 1.2.3.4, a@b.com, informe.pdf")
    assert "hxxps://evil[.]com/x" in texto
    assert "1[.]2[.]3[.]4" in texto
    assert "a[@]b[.]com" in texto
    assert "informe.pdf" in texto


def test_refang():
    assert logic.refang("hxxps[:]//evil[.]com y user[at]mail(.)com") == "https://evil.com y user@mail.com"


def test_defangYRefangSonInversos():
    original = "https://evil.com/x y 10.0.0.1 y a@b.com"
    assert logic.refang(logic.defang(original)) == original


def test_procesarIocs_modos():
    assert logic.procesarIocs("evil.com", "defang")["resultado"] == "evil[.]com"
    assert logic.procesarIocs("evil[.]com", "refang")["resultado"] == "evil.com"
    with pytest.raises(ValueError):
        logic.procesarIocs("evil.com", "otro")
    with pytest.raises(ValueError):
        logic.procesarIocs("", "defang")


# --- Probador de regex -----------------------------------------------------------------------

def test_probarRegex_buscarConGrupos():
    resultado = logic.probarRegex(r"(?P<usuario>\w+)@(\w+)", "a@b y c@d")
    assert resultado["total"] == 2
    primera = resultado["coincidencias"][0]
    assert primera["texto"] == "a@b"
    assert primera["grupos"] == ["a", "b"]
    assert primera["gruposConNombre"] == {"usuario": "a"}
    assert (primera["inicio"], primera["fin"]) == (0, 3)


def test_probarRegex_flags():
    assert logic.probarRegex("^hola", "x\nHOLA", flags="im")["total"] == 1
    assert logic.probarRegex("^hola", "x\nHOLA")["total"] == 0


def test_probarRegex_reemplazarYDividir():
    assert logic.probarRegex(r"(\d)", "a1b2", accion="reemplazar", reemplazo=r"<\1>")["resultado"] == "a<1>b<2>"
    assert logic.probarRegex(r"[,;]", "a,b;c", accion="dividir")["trozos"] == ["a", "b", "c"]


def test_probarRegex_truncaCoincidencias():
    resultado = logic.probarRegex("a", "a" * (logic.MAX_COINCIDENCIAS_REGEX + 10))
    assert resultado["truncado"] is True
    assert resultado["total"] == logic.MAX_COINCIDENCIAS_REGEX


@pytest.mark.parametrize("patron, flags, accion, reemplazo", [
    ("(", "", "buscar", ""),
    ("a", "z", "buscar", ""),
    ("a", "", "otra", ""),
    ("", "", "buscar", ""),
    ("(a)", "", "reemplazar", r"\5"),
])
def test_probarRegex_entradasInvalidas(patron, flags, accion, reemplazo):
    with pytest.raises(ValueError):
        logic.probarRegex(patron, "aaa", flags, accion, reemplazo)


def test_probarRegex_retrocesoCatastroficoSeCorta():
    with pytest.raises(ValueError, match="tardo mas"):
        logic.probarRegex(r"(a+)+$", "a" * 60 + "b")


def test_probarRegex_limitesDeTamano():
    with pytest.raises(ValueError):
        logic.probarRegex("a" * (logic.MAX_CARACTERES_PATRON + 1), "a")
    with pytest.raises(ValueError):
        logic.probarRegex("a", "a" * (logic.MAX_CARACTERES_TEXTO_REGEX + 1))


# --- Texto a ASCII Art ---------------------------------------------------------------------------

def test_generarAsciiArt_dibujaConLaFuentePorDefecto():
    resultado = ascii_art.generarAsciiArt("HI")
    assert resultado["resultado"].split("\n")[0] == "██╗  ██╗██╗"
    assert len(resultado["resultado"].split("\n")) == 6
    assert resultado["omitidos"] == []


def test_generarAsciiArt_respetaLosSaltosDeLinea():
    unaLinea = ascii_art.generarAsciiArt("A")["resultado"].count("\n")
    assert ascii_art.generarAsciiArt("A\r\nA")["resultado"].count("\n") > unaLinea * 2


def test_generarAsciiArt_alineaALaDerecha():
    primeraLinea = ascii_art.generarAsciiArt("A", ancho="60", alineacion="derecha")["resultado"].split("\n")[0]
    assert primeraLinea.startswith(" " * 30)


def test_generarAsciiArt_parteLoQueNoCabeEnElAncho():
    resultado = ascii_art.generarAsciiArt("METADATA MANAGER", ancho=40)["resultado"]
    assert max(len(linea) for linea in resultado.split("\n")) <= 40


def test_generarAsciiArt_avisaDeLosCaracteresQueFaltan():
    assert ascii_art.generarAsciiArt("Año")["omitidos"] == ["ñ"]


@pytest.mark.parametrize("parametros", [
    {"texto": "  \n "},
    {"texto": "a" * (ascii_art.MAX_CARACTERES_TEXTO + 1)},
    {"texto": "\n".join("a" * (ascii_art.MAX_LINEAS_TEXTO + 1))},
    {"texto": "ñ"},
    {"texto": "a", "fuente": "../../etc/passwd"},
    {"texto": "a", "alineacion": "arriba"},
    {"texto": "a", "ancho": "ancho"},
    {"texto": "a", "ancho": ""},
    {"texto": "a", "ancho": ascii_art.ANCHO_MAXIMO + 1},
    {"texto": "W", "fuente": "Doh", "ancho": ascii_art.ANCHO_MINIMO},
])
def test_generarAsciiArt_rechazaEntradasNoValidas(parametros):
    with pytest.raises(ValueError):
        ascii_art.generarAsciiArt(**parametros)


def test_fuentesAsciiArt_excluyeLasLentas():
    assert ascii_art.FUENTES["ANSI Shadow"] == "ansi_shadow"
    assert not ascii_art.FUENTES_LENTAS & set(ascii_art.FUENTES.values())


@pytest.fixture
def cliente():
    # el limitador vive en el modulo app: sin resetear se heredaria el cupo de otros tests
    with app.app_context():
        limiter.reset()
    return app.test_client()


def test_apiTextoAscii(cliente):
    respuesta = cliente.post("/texto/api/texto-ascii", json={"texto": "Hola", "fuente": "Standard"})
    assert respuesta.status_code == 200
    assert "|_| |_|" in respuesta.get_json()["resultado"]

    assert cliente.post("/texto/api/texto-ascii", json={"texto": ""}).status_code == 400
