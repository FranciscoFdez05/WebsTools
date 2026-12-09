import json

import pytest

from app import app, limiter
from categories.json_prog import ascii_art, logic


def test_formatearJson():
    resultado = logic.formatearJson('{"b":1,"a":2}')
    assert '"b": 1' in resultado["resultado"]
    assert "\n" in resultado["resultado"]


def test_formatearJson_invalido():
    with pytest.raises(ValueError):
        logic.formatearJson("{no es json}")


def test_validarJson_valido():
    resultado = logic.validarJson('{"clave": "valor"}')
    assert resultado["valido"] is True
    assert resultado["error"] is None


def test_validarJson_invalido():
    resultado = logic.validarJson("{clave sin comillas}")
    assert resultado["valido"] is False
    assert resultado["error"] is not None


def test_minificarJson():
    resultado = logic.minificarJson('{\n  "a": 1,\n  "b": 2\n}')
    assert resultado["resultado"] == '{"a":1,"b":2}'


def test_beautifyXml():
    resultado = logic.beautifyXml("<root><a>1</a></root>")
    assert "<root>" in resultado["resultado"]
    assert "\n" in resultado["resultado"]


def test_beautifyXml_invalido():
    with pytest.raises(ValueError):
        logic.beautifyXml("<root><a></root>")


def test_beautifyXml_vacio():
    with pytest.raises(ValueError):
        logic.beautifyXml("")


def test_beautifyHtml():
    resultado = logic.beautifyHtml("<html><body><p>hola</p></body></html>")
    assert "<p>" in resultado["resultado"]


def test_beautifyHtml_vacio():
    with pytest.raises(ValueError):
        logic.beautifyHtml("")


def test_beautifyCss():
    resultado = logic.beautifyCss("body{color:red;}")
    assert "color: red" in resultado["resultado"]


def test_beautifyCss_vacio():
    with pytest.raises(ValueError):
        logic.beautifyCss("")


def test_beautifyJavascript():
    resultado = logic.beautifyJavascript("function f(){return 1;}")
    assert "function f()" in resultado["resultado"]


def test_beautifyJavascript_vacio():
    with pytest.raises(ValueError):
        logic.beautifyJavascript("")


def test_ofuscarJavascript_charcode():
    resultado = logic.ofuscarJavascript("alert(1)", "charcode")
    assert resultado["resultado"].startswith("eval(String.fromCharCode(")
    assert str(ord("a")) in resultado["resultado"]


def test_ofuscarJavascript_base64():
    resultado = logic.ofuscarJavascript("alert(1)", "base64")
    assert "atob(" in resultado["resultado"]


def test_ofuscarJavascript_hexadecimal():
    resultado = logic.ofuscarJavascript("ab", "hexadecimal")
    assert "\\x61\\x62" in resultado["resultado"]


def test_ofuscarJavascript_vacio():
    with pytest.raises(ValueError):
        logic.ofuscarJavascript("", "charcode")


def test_ofuscarJavascript_tecnica_invalida():
    with pytest.raises(ValueError):
        logic.ofuscarJavascript("alert(1)", "inexistente")


# --- Conversor de formatos -------------------------------------------------------------------

def test_convertirFormato_yamlAJson():
    resultado = logic.convertirFormato("a: 1\nb: [x, y]\nfecha: 2024-01-01", "yaml", "json")
    assert json.loads(resultado["resultado"]) == {"a": 1, "b": ["x", "y"], "fecha": "2024-01-01"}


def test_convertirFormato_jsonACsvConColumnasDispares():
    resultado = logic.convertirFormato('[{"a": 1, "b": {"c": 2}}, {"a": 3, "z": 1}]', "json", "csv")
    assert resultado["resultado"] == 'a,b,z\n1,"{""c"": 2}",\n3,,1\n'


def test_convertirFormato_csvConPuntoYComa():
    resultado = logic.convertirFormato("nombre;edad\nana;3\nluis;4", "csv", "json")
    assert json.loads(resultado["resultado"]) == [{"nombre": "ana", "edad": "3"}, {"nombre": "luis", "edad": "4"}]


def test_convertirFormato_tomlIdaYVuelta():
    toml = 'titulo = "x"\n\n[servidor]\npuerto = 8080\n'
    comoJson = logic.convertirFormato(toml, "toml", "json")["resultado"]
    assert logic.convertirFormato(comoJson, "json", "toml")["resultado"] == toml


def test_convertirFormato_clavesNoTextoDeYaml():
    resultado = logic.convertirFormato("2024-01-01: x\n1: y", "yaml", "json")
    assert json.loads(resultado["resultado"]) == {"2024-01-01": "x", "1": "y"}


@pytest.mark.parametrize("texto, origen, destino", [
    ('{"a": null}', "json", "toml"),
    ("[1, 2]", "json", "toml"),
    ("5", "json", "csv"),
    ("{no json", "json", "yaml"),
    ("a: [", "yaml", "json"),
    ("a = ", "toml", "json"),
    ("solo-cabecera", "csv", "json"),
    ("a: 1", "xml", "json"),
    ("", "json", "yaml"),
])
def test_convertirFormato_errores(texto, origen, destino):
    with pytest.raises(ValueError):
        logic.convertirFormato(texto, origen, destino)


def test_convertirFormato_yamlNoEjecutaEtiquetasPython():
    with pytest.raises(ValueError):
        logic.convertirFormato("!!python/object/apply:os.system ['echo hola']", "yaml", "json")


def test_convertirFormato_bombaDeAliasYaml():
    lineas = ["a: &a [x, x]"]
    anterior = "a"
    for nivel in range(9):
        lineas.append(f"b{nivel}: &b{nivel} [*{anterior}, *{anterior}]")
        anterior = f"b{nivel}"
    with pytest.raises(ValueError, match="alias"):
        logic.convertirFormato("\n".join(lineas), "yaml", "json")


def test_convertirFormato_pocosAliasSiSeAdmiten():
    resultado = logic.convertirFormato("base: &b {x: 1}\ncopia: *b", "yaml", "json")
    assert json.loads(resultado["resultado"]) == {"base": {"x": 1}, "copia": {"x": 1}}


def test_convertirFormato_anidamientoProfundo():
    with pytest.raises(ValueError):
        logic.convertirFormato("[" * 100_000 + "]" * 100_000, "json", "yaml")


# --- JSONPath --------------------------------------------------------------------------------

DOCUMENTO_JSONPATH = json.dumps({
    "tienda": {"libros": [{"t": "A", "p": 8}, {"t": "B", "p": 12}, {"t": "C"}], "bici": {"p": 19}},
})


@pytest.mark.parametrize("expresion, esperado", [
    ("$.tienda.libros[*].t", ["A", "B", "C"]),
    ("$..p", [8, 12, 19]),
    ("$.tienda.libros[?(@.p < 10)].t", ["A"]),
    ("$.tienda.libros[?(@.t == 'B')].p", [12]),
    ("$.tienda.libros[?(@.p)].t", ["A", "B"]),
    ("$.tienda.libros[-1].t", ["C"]),
    ("$.tienda.libros[0:2].t", ["A", "B"]),
    ("$.tienda.libros[0,2].t", ["A", "C"]),
    ("$['tienda']['bici'].p", [19]),
    ("$.no.existe", []),
])
def test_consultarJsonPath(expresion, esperado):
    resultado = logic.consultarJsonPath(DOCUMENTO_JSONPATH, expresion)
    assert [fila["valor"] for fila in resultado["resultados"]] == esperado


def test_consultarJsonPath_devuelveLaRuta():
    resultado = logic.consultarJsonPath(DOCUMENTO_JSONPATH, "$.tienda.libros[1].t")
    assert resultado["resultados"] == [{"ruta": '$["tienda"]["libros"][1]["t"]', "valor": "B"}]


@pytest.mark.parametrize("expresion", ["tienda", "$.", "$[", "$[?(@.p ~ 1)]", "$[1:2:3]", "$[x]", "$.a b"])
def test_consultarJsonPath_expresionesInvalidas(expresion):
    with pytest.raises(ValueError):
        logic.consultarJsonPath(DOCUMENTO_JSONPATH, expresion)


def test_consultarJsonPath_trunca():
    documento = json.dumps(list(range(logic.MAX_RESULTADOS_JSONPATH + 5)))
    resultado = logic.consultarJsonPath(documento, "$[*]")
    assert resultado["truncado"] is True
    assert len(resultado["resultados"]) == logic.MAX_RESULTADOS_JSONPATH


# --- Diff de JSON ----------------------------------------------------------------------------

def test_compararJson_detectaCadaTipo():
    resultado = logic.compararJson('{"a": 1, "b": [1, 2], "c": true}', '{"b": [1], "c": 1, "a": 1.0, "d": 2}')
    porRuta = {diferencia["ruta"]: diferencia for diferencia in resultado["diferencias"]}
    assert porRuta["$.b[1]"]["tipo"] == "eliminado"
    assert porRuta["$.d"]["tipo"] == "anadido"
    assert porRuta["$.c"] == {"tipo": "modificado", "ruta": "$.c", "antes": True, "despues": 1}
    # 1 y 1.0 son el mismo numero en JSON
    assert "$.a" not in porRuta
    assert (resultado["anadidos"], resultado["eliminados"], resultado["modificados"]) == (1, 1, 1)


def test_compararJson_iguales():
    assert logic.compararJson('{"a": 1, "b": 2}', '{"b":2,"a":1}')["iguales"] is True


def test_compararJson_invalido():
    with pytest.raises(ValueError, match="modificado"):
        logic.compararJson("{}", "{no")


# --- Formatear SQL ---------------------------------------------------------------------------

def test_formatearSql():
    resultado = logic.formatearSql("select a,b from t where x=1;update t set a=1")
    assert resultado["sentencias"] == 2
    assert resultado["resultado"].startswith("SELECT a,\n")
    assert "\nFROM t\nWHERE x=1" in resultado["resultado"]


def test_minificarSql():
    assert logic.formatearSql("select a,\n   b from t -- comentario", "minificar")["resultado"] == "select a, b from t"


@pytest.mark.parametrize("texto, modo", [("", "formatear"), ("select 1", "otro"), ("(" * 5000, "formatear")])
def test_formatearSql_errores(texto, modo):
    with pytest.raises(ValueError):
        logic.formatearSql(texto, modo)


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
    respuesta = cliente.post("/json-prog/api/texto-ascii", json={"texto": "Hola", "fuente": "Standard"})
    assert respuesta.status_code == 200
    assert "|_| |_|" in respuesta.get_json()["resultado"]

    assert cliente.post("/json-prog/api/texto-ascii", json={"texto": ""}).status_code == 400
