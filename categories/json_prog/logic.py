import base64
import csv
import functools
import io
import json
import re
import tomllib
import xml.dom.minidom
import xml.parsers.expat

import cssbeautifier
import jsbeautifier
import sqlparse
import sqlparse.exceptions
import tomli_w
import yaml
from bs4 import BeautifulSoup

TECNICAS_OFUSCACION_JS = ("charcode", "base64", "hexadecimal")

# los embellecedores sangran cada nivel, asi que la salida (y el tiempo) crece con el cuadrado
# de la profundidad: "<div>" * 150000 no terminaba en minutos y "[" * 50000 agotaba la memoria.
# Medido: 6000 niveles tardan ~0,3 s y 450 KB de JS plano ~4 s.
MAX_PROFUNDIDAD_BEAUTIFY = 1000
MAX_CARACTERES_BEAUTIFY = 500_000
APERTURAS_CODIGO = {"{": 1, "[": 1, "(": 1, "}": -1, "]": -1, ")": -1}
EXPRESION_ETIQUETA_HTML = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)[^>]*?(/?)>")
# elementos sin cierre: no abren un nivel aunque no lleven "/>"
ELEMENTOS_VACIOS_HTML = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
})


def _sinDesbordarLaPila(funcion):
    """Convierte el RecursionError de una entrada muy anidada en un ValueError con mensaje claro.

    Un JSON, XML o HTML con miles de niveles agota la pila del parser y llegaba como un 500.
    """
    @functools.wraps(funcion)
    def envuelta(*argumentos, **claves):
        try:
            return funcion(*argumentos, **claves)
        except RecursionError:
            raise ValueError("El contenido esta demasiado anidado para procesarlo")
        except MemoryError:
            raise ValueError("El contenido es demasiado grande o anidado para procesarlo")
    return envuelta


def _profundidadCodigo(texto: str) -> int:
    """Calcula la profundidad maxima de llaves, corchetes y parentesis.

    Es una aproximacion (no ignora los que van dentro de cadenas o comentarios): basta para
    acotar el coste, y un falso positivo exige mas de MAX_PROFUNDIDAD_BEAUTIFY niveles.

    Args:
        texto: Codigo JavaScript o CSS.

    Returns:
        Profundidad maxima alcanzada.
    """
    profundidad = maxima = 0
    for caracter in texto:
        cambio = APERTURAS_CODIGO.get(caracter)
        if cambio:
            profundidad = max(profundidad + cambio, 0)
            maxima = max(maxima, profundidad)
    return maxima


def _profundidadHtml(texto: str) -> int:
    """Calcula la profundidad maxima aproximada de etiquetas HTML abiertas.

    Args:
        texto: Documento o fragmento HTML.

    Returns:
        Profundidad maxima alcanzada, sin contar elementos vacios ni autocerrados.
    """
    profundidad = maxima = 0
    for cierre, nombre, autocierre in EXPRESION_ETIQUETA_HTML.findall(texto):
        if cierre:
            profundidad = max(profundidad - 1, 0)
        elif not autocierre and nombre.lower() not in ELEMENTOS_VACIOS_HTML:
            profundidad += 1
            maxima = max(maxima, profundidad)
    return maxima


def _comprobarCosteBeautify(texto: str, profundidad: int) -> None:
    """Rechaza entradas cuyo embellecido bloquearia el servidor.

    Args:
        texto: Entrada del usuario.
        profundidad: Profundidad de anidamiento ya calculada.

    Raises:
        ValueError: Si el texto supera MAX_CARACTERES_BEAUTIFY o MAX_PROFUNDIDAD_BEAUTIFY.
    """
    if len(texto) > MAX_CARACTERES_BEAUTIFY:
        raise ValueError(f"El contenido supera el maximo de {MAX_CARACTERES_BEAUTIFY} caracteres para formatearlo")
    if profundidad > MAX_PROFUNDIDAD_BEAUTIFY:
        raise ValueError(f"El contenido tiene mas de {MAX_PROFUNDIDAD_BEAUTIFY} niveles de anidamiento y no se puede formatear")


@_sinDesbordarLaPila
def formatearJson(textoJson, indentacion=4):
    # la sangria hace que la salida crezca con el cuadrado de la profundidad: 20 KB de "[" daban
    # 380 MB de respuesta y 1,2 GB de pico de memoria
    if _profundidadCodigo(textoJson) > MAX_PROFUNDIDAD_BEAUTIFY:
        raise ValueError(f"El JSON tiene mas de {MAX_PROFUNDIDAD_BEAUTIFY} niveles de anidamiento y no se puede formatear")
    try:
        datos = json.loads(textoJson)
        return {"resultado": json.dumps(datos, indent=indentacion, ensure_ascii=False, sort_keys=False)}
    except ValueError as error:
        # JSONDecodeError es un ValueError, igual que el limite de digitos de los enteros enormes
        raise ValueError(f"JSON invalido: {error}")


def validarJson(textoJson):
    try:
        json.loads(textoJson)
        return {"valido": True, "error": None}
    except ValueError as error:
        return {"valido": False, "error": str(error)}
    except RecursionError:
        return {"valido": False, "error": "El JSON esta demasiado anidado para procesarlo"}


@_sinDesbordarLaPila
def minificarJson(textoJson):
    try:
        datos = json.loads(textoJson)
        return {"resultado": json.dumps(datos, separators=(",", ":"), ensure_ascii=False)}
    except ValueError as error:
        raise ValueError(f"JSON invalido: {error}")


@_sinDesbordarLaPila
def beautifyXml(textoXml):
    if not textoXml.strip():
        raise ValueError("Indica un XML")
    try:
        dom = xml.dom.minidom.parseString(textoXml)
    except xml.parsers.expat.ExpatError as error:
        raise ValueError(f"XML invalido: {error}")
    lineas = [linea for linea in dom.toprettyxml(indent="  ").split("\n") if linea.strip()]
    return {"resultado": "\n".join(lineas)}


@_sinDesbordarLaPila
def beautifyHtml(textoHtml):
    if not textoHtml.strip():
        raise ValueError("Indica un HTML")
    _comprobarCosteBeautify(textoHtml, _profundidadHtml(textoHtml))
    sopa = BeautifulSoup(textoHtml, "html.parser")
    return {"resultado": sopa.prettify()}


@_sinDesbordarLaPila
def beautifyCss(textoCss):
    if not textoCss.strip():
        raise ValueError("Indica un CSS")
    _comprobarCosteBeautify(textoCss, _profundidadCodigo(textoCss))
    return {"resultado": cssbeautifier.beautify(textoCss)}


@_sinDesbordarLaPila
def beautifyJavascript(textoJs):
    if not textoJs.strip():
        raise ValueError("Indica un JavaScript")
    _comprobarCosteBeautify(textoJs, _profundidadCodigo(textoJs))
    return {"resultado": jsbeautifier.beautify(textoJs)}


def ofuscarJavascript(textoJs, tecnica="charcode"):
    if not textoJs.strip():
        raise ValueError("Indica un JavaScript")
    if tecnica not in TECNICAS_OFUSCACION_JS:
        raise ValueError(f"Tecnica no valida. Usa una de: {', '.join(TECNICAS_OFUSCACION_JS)}")

    if tecnica == "charcode":
        # fromCharCode trabaja con unidades UTF-16: un caracter fuera del BMP (emoji) va como su
        # par sustituto; con ord() se truncaba a 16 bits y el codigo decodificado salia corrupto
        unidades = textoJs.encode("utf-16-le", errors="surrogatepass")
        codigos = ",".join(str(int.from_bytes(unidades[i:i + 2], "little")) for i in range(0, len(unidades), 2))
        resultado = f"eval(String.fromCharCode({codigos}));"
    elif tecnica == "hexadecimal":
        escapado = "".join(f"\\x{byte:02x}" for byte in textoJs.encode("utf-8"))
        resultado = f'eval(decodeURIComponent(escape("{escapado}")));'
    else:  # base64
        codificado = base64.b64encode(textoJs.encode("utf-8")).decode("ascii")
        resultado = f'eval(decodeURIComponent(escape(atob("{codificado}"))));'

    return {"resultado": resultado}


# --- Conversor de formatos, JSONPath, diff de JSON y formateador SQL -------------------------

FORMATOS_DATOS = ("json", "yaml", "toml", "csv")
MODOS_SQL = ("formatear", "minificar")
MAX_CARACTERES_DATOS = 500_000
# cada alias de YAML apunta a un nodo ya definido; anidados, multiplican el tamano al
# serializar (9 niveles de 9 alias son mil millones de nodos, "billion laughs"). Con 10 alias el
# peor caso no pasa de unas decenas de veces la entrada
MAX_ALIAS_YAML = 10
MAX_RESULTADOS_JSONPATH = 1_000
MAX_DIFERENCIAS_JSON = 2_000
_OPERADORES_FILTRO = {
    "==": lambda a, b: a == b, "!=": lambda a, b: a != b,
    "<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b,
    "<": lambda a, b: a < b, ">": lambda a, b: a > b,
}
_FILTRO_JSONPATH = re.compile(r"^\?\(\s*@((?:\.[A-Za-z_$][\w$-]*)*)\s*(?:(==|!=|<=|>=|<|>)\s*(.+?))?\s*\)$")


class _SinAliasExcesivos(yaml.SafeLoader):
    """Cargador seguro de YAML que corta los documentos con demasiados alias."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            self._alias = getattr(self, "_alias", 0) + 1
            if self._alias > MAX_ALIAS_YAML:
                raise ValueError(f"El YAML usa mas de {MAX_ALIAS_YAML} alias (*referencias): se rechaza para evitar una expansion exponencial")
        return super().compose_node(parent, index)


def _comprobarTamanoDatos(texto: str) -> None:
    if not (texto or "").strip():
        raise ValueError("El contenido esta vacio")
    if len(texto) > MAX_CARACTERES_DATOS:
        raise ValueError(f"El contenido supera los {MAX_CARACTERES_DATOS} caracteres")


def _leerCsv(texto: str) -> list[dict]:
    try:
        dialecto = csv.Sniffer().sniff(texto[:5000], delimiters=",;\t|")
    except csv.Error:
        dialecto = csv.excel
    filas = list(csv.DictReader(io.StringIO(texto), dialect=dialecto))
    if not filas:
        raise ValueError("El CSV necesita una fila de cabecera y al menos una fila de datos")
    return filas


def _escribirCsv(datos: object) -> str:
    """Serializa una lista de objetos planos (o un objeto suelto) como CSV.

    Los valores anidados (listas u objetos) se escriben como JSON dentro de la celda.

    Raises:
        ValueError: Si los datos no son una lista de objetos.
    """
    filas = [datos] if isinstance(datos, dict) else datos
    if not isinstance(filas, list) or not filas or not all(isinstance(fila, dict) for fila in filas):
        raise ValueError("Para convertir a CSV los datos deben ser una lista de objetos (o un objeto)")
    # union de columnas en orden de aparicion: no todas las filas tienen por que traer todas
    columnas = list(dict.fromkeys(clave for fila in filas for clave in fila))
    salida = io.StringIO()
    escritor = csv.DictWriter(salida, fieldnames=columnas, lineterminator="\n")
    escritor.writeheader()
    for fila in filas:
        escritor.writerow({
            clave: json.dumps(valor, ensure_ascii=False, default=str) if isinstance(valor, (dict, list)) else valor
            for clave, valor in fila.items()
        })
    return salida.getvalue()


def _leerDatosEstructurados(texto: str, formato: str) -> object:
    try:
        if formato == "json":
            return json.loads(texto)
        if formato == "yaml":
            return yaml.load(texto, Loader=_SinAliasExcesivos)
        if formato == "toml":
            return tomllib.loads(texto)
        return _leerCsv(texto)
    except json.JSONDecodeError as error:
        raise ValueError(f"JSON no valido: {error}")
    except yaml.YAMLError as error:
        raise ValueError(f"YAML no valido: {error}")
    except tomllib.TOMLDecodeError as error:
        raise ValueError(f"TOML no valido: {error}")
    except csv.Error as error:
        raise ValueError(f"CSV no valido: {error}")


def _clavesATexto(datos: object) -> object:
    """Pasa a texto las claves que no lo son.

    YAML admite fechas, numeros o booleanos como clave; JSON y TOML solo texto, y json.dumps
    falla con una fecha.
    """
    if isinstance(datos, dict):
        return {clave if isinstance(clave, str) else str(clave): _clavesATexto(valor) for clave, valor in datos.items()}
    if isinstance(datos, list):
        return [_clavesATexto(valor) for valor in datos]
    return datos


def _serializar(datos: object, formato: str) -> str:
    if formato == "json":
        return json.dumps(datos, indent=2, ensure_ascii=False, default=str)
    if formato == "yaml":
        return yaml.safe_dump(datos, allow_unicode=True, sort_keys=False, default_flow_style=False)
    if formato == "toml":
        if not isinstance(datos, dict):
            raise ValueError("TOML necesita un objeto (clave: valor) en el nivel superior")
        return tomli_w.dumps(datos)
    return _escribirCsv(datos)


def _escribirDatosEstructurados(datos: object, formato: str) -> str:
    try:
        return _serializar(_clavesATexto(datos), formato)
    except (TypeError, yaml.YAMLError) as error:
        # TOML no tiene null y ningun formato admite cualquier tipo: es un limite del destino,
        # no un fallo del servidor
        raise ValueError(f"Estos datos no se pueden expresar en {formato.upper()}: {error}")


@_sinDesbordarLaPila
def convertirFormato(texto: str, origen: str, destino: str) -> dict:
    """Convierte datos entre JSON, YAML, TOML y CSV.

    Args:
        texto: Datos de entrada.
        origen: Formato de entrada.
        destino: Formato de salida.

    Returns:
        El texto convertido.

    Raises:
        ValueError: Si un formato no existe, la entrada no es valida o los datos no caben en el
            formato de destino (CSV necesita una lista de objetos; TOML, un objeto sin null).
    """
    if origen not in FORMATOS_DATOS or destino not in FORMATOS_DATOS:
        raise ValueError(f"Formato no valido. Usa uno de: {', '.join(FORMATOS_DATOS)}")
    _comprobarTamanoDatos(texto)
    datos = _leerDatosEstructurados(texto, origen)
    return {"origen": origen, "destino": destino, "resultado": _escribirDatosEstructurados(datos, destino)}


def _tokenizarJsonPath(expresion: str) -> list[tuple[str, object]]:
    """Divide una expresion JSONPath en pasos.

    Soporta ``$``, ``.clave``, ``['clave']``, ``[n]``, ``[-n]``, ``[a,b]``, ``[inicio:fin]``,
    ``*``, ``..`` (descenso recursivo) y filtros ``[?(@.campo op valor)]``.

    Returns:
        Lista de pasos (tipo, argumento).

    Raises:
        ValueError: Si la expresion no se entiende.
    """
    expresion = expresion.strip()
    if not expresion.startswith("$"):
        raise ValueError("La expresion debe empezar por $ (ej. $.usuarios[0].nombre)")
    pasos = []
    posicion = 1
    while posicion < len(expresion):
        if expresion.startswith("..", posicion):
            pasos.append(("recursivo", None))
            posicion += 2
            if posicion < len(expresion) and expresion[posicion] != "[":
                posicion = _leerClave(expresion, posicion, pasos)
        elif expresion[posicion] == ".":
            posicion = _leerClave(expresion, posicion + 1, pasos)
        elif expresion[posicion] == "[":
            cierre = _buscarCierreCorchete(expresion, posicion)
            pasos.append(_parsearSelector(expresion[posicion + 1:cierre].strip()))
            posicion = cierre + 1
        else:
            raise ValueError(f"Caracter inesperado en la posicion {posicion}: {expresion[posicion]!r}")
    return pasos


def _leerClave(expresion: str, posicion: int, pasos: list) -> int:
    coincidencia = re.compile(r"\*|[A-Za-z_$][\w$-]*").match(expresion, posicion)
    if not coincidencia:
        raise ValueError(f"Se esperaba un nombre de clave en la posicion {posicion}")
    pasos.append(("todos", None) if coincidencia.group(0) == "*" else ("clave", coincidencia.group(0)))
    return coincidencia.end()


def _buscarCierreCorchete(expresion: str, inicio: int) -> int:
    comilla = None
    for posicion in range(inicio + 1, len(expresion)):
        caracter = expresion[posicion]
        if comilla:
            if caracter == comilla:
                comilla = None
        elif caracter in "'\"":
            comilla = caracter
        elif caracter == "]":
            return posicion
    raise ValueError("Falta cerrar un corchete")


def _valorLiteral(texto: str) -> object:
    texto = texto.strip()
    if len(texto) >= 2 and texto[0] == texto[-1] and texto[0] in "'\"":
        return texto[1:-1]
    try:
        return json.loads(texto)
    except json.JSONDecodeError:
        raise ValueError(f"Valor no valido en el filtro: {texto!r} (usa comillas para los textos)")


def _parsearSelector(contenido: str) -> tuple[str, object]:
    if contenido == "*":
        return ("todos", None)
    filtro = _FILTRO_JSONPATH.match(contenido)
    if filtro:
        ruta = [parte for parte in filtro.group(1).split(".") if parte]
        valor = _valorLiteral(filtro.group(3)) if filtro.group(2) else None
        return ("filtro", (ruta, filtro.group(2), valor))
    if contenido.startswith("?"):
        raise ValueError("Filtro no valido: usa [?(@.campo == valor)] o [?(@.campo)]")
    if ":" in contenido:
        partes = contenido.split(":")
        if len(partes) != 2:
            raise ValueError("Rango no valido: usa [inicio:fin]")
        try:
            return ("rango", tuple(int(parte) if parte.strip() else None for parte in partes))
        except ValueError:
            raise ValueError(f"Rango no valido: [{contenido}]")
    elementos = []
    for parte in contenido.split(","):
        parte = parte.strip()
        if len(parte) >= 2 and parte[0] == parte[-1] and parte[0] in "'\"":
            elementos.append(parte[1:-1])
        else:
            try:
                elementos.append(int(parte))
            except ValueError:
                raise ValueError(f"Selector no valido: [{contenido}]")
    return ("seleccion", elementos)


def _hijos(nodo: object, ruta: str):
    if isinstance(nodo, dict):
        for clave, valor in nodo.items():
            yield f"{ruta}[{json.dumps(clave, ensure_ascii=False)}]", valor
    elif isinstance(nodo, list):
        for indice, valor in enumerate(nodo):
            yield f"{ruta}[{indice}]", valor


def _descendientes(nodo: object, ruta: str):
    yield ruta, nodo
    for rutaHijo, hijo in _hijos(nodo, ruta):
        yield from _descendientes(hijo, rutaHijo)


def _cumpleFiltro(nodo: object, ruta: list[str], operador: str | None, valor: object) -> bool:
    actual = nodo
    for clave in ruta:
        if not isinstance(actual, dict) or clave not in actual:
            return False
        actual = actual[clave]
    if operador is None:
        return True
    try:
        return _OPERADORES_FILTRO[operador](actual, valor)
    except TypeError:
        # comparar un texto con un numero no es un error del usuario: simplemente no cumple
        return False


def _aplicarPaso(nodos: list[tuple[str, object]], paso: tuple[str, object]) -> list[tuple[str, object]]:
    tipo, argumento = paso
    resultado = []
    for ruta, nodo in nodos:
        if tipo == "recursivo":
            resultado.extend(_descendientes(nodo, ruta))
        elif tipo == "todos":
            resultado.extend(_hijos(nodo, ruta))
        elif tipo == "clave" and isinstance(nodo, dict) and argumento in nodo:
            resultado.append((f"{ruta}[{json.dumps(argumento, ensure_ascii=False)}]", nodo[argumento]))
        elif tipo == "seleccion":
            for elemento in argumento:
                if isinstance(elemento, int) and isinstance(nodo, list) and -len(nodo) <= elemento < len(nodo):
                    indice = elemento % len(nodo)
                    resultado.append((f"{ruta}[{indice}]", nodo[indice]))
                elif isinstance(elemento, str) and isinstance(nodo, dict) and elemento in nodo:
                    resultado.append((f"{ruta}[{json.dumps(elemento, ensure_ascii=False)}]", nodo[elemento]))
        elif tipo == "rango" and isinstance(nodo, list):
            inicio, fin = argumento
            for indice in range(len(nodo))[slice(inicio, fin)]:
                resultado.append((f"{ruta}[{indice}]", nodo[indice]))
        elif tipo == "filtro":
            rutaCampo, operador, valor = argumento
            resultado.extend((rutaHijo, hijo) for rutaHijo, hijo in _hijos(nodo, ruta) if _cumpleFiltro(hijo, rutaCampo, operador, valor))
    return resultado


@_sinDesbordarLaPila
def consultarJsonPath(textoJson: str, expresion: str) -> dict:
    """Evalua una expresion JSONPath sobre un JSON.

    Args:
        textoJson: Documento JSON.
        expresion: Expresion JSONPath (ej. ``$.tienda.libros[?(@.precio < 10)].titulo``).

    Returns:
        Numero de resultados y, para cada uno, su ruta exacta y su valor.

    Raises:
        ValueError: Si el JSON o la expresion no son validos.
    """
    _comprobarTamanoDatos(textoJson)
    try:
        documento = json.loads(textoJson)
    except json.JSONDecodeError as error:
        raise ValueError(f"JSON no valido: {error}")
    nodos = [("$", documento)]
    for paso in _tokenizarJsonPath(expresion or ""):
        nodos = _aplicarPaso(nodos, paso)
        if len(nodos) > MAX_RESULTADOS_JSONPATH * 10:
            # el descenso recursivo sobre un documento grande puede generar millones de nodos
            raise ValueError("La consulta genera demasiados nodos intermedios; acota la expresion")
    return {
        "total": len(nodos),
        "truncado": len(nodos) > MAX_RESULTADOS_JSONPATH,
        "resultados": [{"ruta": ruta, "valor": valor} for ruta, valor in nodos[:MAX_RESULTADOS_JSONPATH]],
    }


def _compararJson(antes: object, despues: object, ruta: str, diferencias: list[dict]) -> None:
    if len(diferencias) >= MAX_DIFERENCIAS_JSON:
        return
    if isinstance(antes, dict) and isinstance(despues, dict):
        for clave in antes.keys() - despues.keys():
            diferencias.append({"tipo": "eliminado", "ruta": f"{ruta}.{clave}", "antes": antes[clave]})
        for clave in despues.keys() - antes.keys():
            diferencias.append({"tipo": "anadido", "ruta": f"{ruta}.{clave}", "despues": despues[clave]})
        for clave in antes.keys() & despues.keys():
            _compararJson(antes[clave], despues[clave], f"{ruta}.{clave}", diferencias)
    elif isinstance(antes, list) and isinstance(despues, list):
        for indice in range(max(len(antes), len(despues))):
            if indice >= len(despues):
                diferencias.append({"tipo": "eliminado", "ruta": f"{ruta}[{indice}]", "antes": antes[indice]})
            elif indice >= len(antes):
                diferencias.append({"tipo": "anadido", "ruta": f"{ruta}[{indice}]", "despues": despues[indice]})
            else:
                _compararJson(antes[indice], despues[indice], f"{ruta}[{indice}]", diferencias)
    # en Python True == 1, pero en JSON un booleano y un numero son valores distintos; 1 y 1.0
    # si son el mismo numero
    elif isinstance(antes, bool) is not isinstance(despues, bool) or antes != despues:
        diferencias.append({"tipo": "modificado", "ruta": ruta, "antes": antes, "despues": despues})


@_sinDesbordarLaPila
def compararJson(textoA: str, textoB: str) -> dict:
    """Diferencias estructurales entre dos JSON, sin importar el orden de las claves.

    Las listas se comparan posicion a posicion.

    Args:
        textoA: JSON original.
        textoB: JSON modificado.

    Returns:
        Si son iguales, el recuento por tipo y la lista de diferencias con su ruta.

    Raises:
        ValueError: Si alguno de los dos no es JSON valido.
    """
    documentos = []
    for nombre, texto in (("original", textoA), ("modificado", textoB)):
        _comprobarTamanoDatos(texto)
        try:
            documentos.append(json.loads(texto))
        except json.JSONDecodeError as error:
            raise ValueError(f"JSON {nombre} no valido: {error}")
    diferencias = []
    _compararJson(documentos[0], documentos[1], "$", diferencias)
    diferencias.sort(key=lambda diferencia: diferencia["ruta"])
    return {
        "iguales": not diferencias,
        "anadidos": sum(1 for diferencia in diferencias if diferencia["tipo"] == "anadido"),
        "eliminados": sum(1 for diferencia in diferencias if diferencia["tipo"] == "eliminado"),
        "modificados": sum(1 for diferencia in diferencias if diferencia["tipo"] == "modificado"),
        "truncado": len(diferencias) >= MAX_DIFERENCIAS_JSON,
        "diferencias": diferencias,
    }


def formatearSql(textoSql: str, modo: str = "formatear") -> dict:
    """Formatea o minifica una consulta SQL (cualquier dialecto habitual).

    Args:
        textoSql: Una o varias sentencias SQL.
        modo: ``formatear`` (sangrado y palabras clave en mayusculas) o ``minificar``.

    Returns:
        El SQL resultante y el numero de sentencias.

    Raises:
        ValueError: Si el modo no existe, el SQL esta vacio o es demasiado grande.
    """
    if modo not in MODOS_SQL:
        raise ValueError(f"Modo no valido. Usa uno de: {', '.join(MODOS_SQL)}")
    if not (textoSql or "").strip():
        raise ValueError("Escribe una consulta SQL")
    _comprobarCosteBeautify(textoSql, _profundidadCodigo(textoSql))
    try:
        if modo == "formatear":
            resultado = sqlparse.format(textoSql, reindent=True, keyword_case="upper", indent_width=4)
        else:
            resultado = sqlparse.format(textoSql, strip_comments=True, strip_whitespace=True)
    except sqlparse.exceptions.SQLParseError as error:
        raise ValueError(f"No se pudo procesar el SQL: {error}")
    return {"resultado": resultado.strip(), "sentencias": len([s for s in sqlparse.split(textoSql) if s.strip()])}
