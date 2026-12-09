import base64
import binascii
import difflib
import html
import ipaddress
import json
import logging
import math
import os
import random
import re
import secrets
import string
import subprocess
import sys
import time
import urllib.parse
import uuid

import zxcvbn

logger = logging.getLogger(__name__)

# zxcvbn crece de forma superlineal con la longitud (400 caracteres repetitivos ~10 s): se
# analiza solo el comienzo, que es donde esta la informacion util para puntuar una contrasena
LONGITUD_MAXIMA_ANALISIS = 100
# difflib es cuadratico con muchas lineas repetidas: 100 000 lineas (700 KB) tardaban 65 s con el
# GIL tomado. Con estos topes el peor caso medido queda por debajo de 0,1 s.
MAX_LINEAS_COMPARACION = 5000
MAX_CARACTERES_COMPARACION = 200_000

FORMATOS_SOPORTADOS = ("base64", "url", "html", "hex", "binario", "ascii")
VERSIONES_UUID_SOPORTADAS = ("1", "4")
SIMBOLOS_CONTRASENA = "!@#$%^&*()-_=+[]{}"

# wordlist reducida estilo diceware, embebida para no depender de descargas externas
PALABRAS_PASSPHRASE = (
    "abanico", "abrazo", "acero", "acido", "actor", "agenda", "agosto", "aguila", "aire", "alba",
    "alce", "aldea", "alga", "amigo", "ancla", "andar", "anillo", "arbol", "arco", "arena",
    "arpa", "arroz", "astro", "athon", "avion", "azul", "bache", "baile", "banco", "barco",
    "barro", "base", "bello", "besar", "beso", "bicho", "bloque", "boda", "bolsa", "bomba",
    "borde", "bosque", "botella", "brazo", "brillo", "bruma", "buho", "burro", "cable", "cabra",
    "cactus", "cafe", "caja", "calor", "calle", "cama", "campo", "canal", "canela", "cansado",
    "capa", "capital", "carbon", "carga", "carne", "carro", "casa", "cebra", "cedro", "celda",
    "cena", "centro", "cerca", "cereza", "cero", "cesta", "chispa", "cielo", "cima", "cinta",
    "circo", "clavo", "clima", "cobre", "coche", "codigo", "cofre", "cohete", "cola", "collar",
    "color", "coma", "conejo", "copa", "corcho", "coro", "corona", "correa", "corte", "costa",
    "cresta", "cristal", "cruz", "cuadro", "cubo", "cuento", "cuerda", "cueva", "curva", "danza",
    "dardo", "dedo", "delfin", "desierto", "dia", "diamante", "disco", "dolar", "dragon", "duna",
    "eco", "eje", "elefante", "enano", "enero", "escudo", "esfera", "espejo", "estrella", "faro",
    "flauta", "flecha", "flor", "fresa", "fuego", "fuente", "galleta", "ganso", "garra", "gato",
    "gaviota", "gema", "gigante", "girasol", "globo", "golpe", "grano", "grieta", "grillo", "grupo",
)


def generarUuid(version):
    version = str(version).strip()
    if version not in VERSIONES_UUID_SOPORTADAS:
        raise ValueError(f"Version de UUID no soportada: {version}. Usa 1 o 4")
    identificador = uuid.uuid1() if version == "1" else uuid.uuid4()
    return {"version": int(version), "uuid": str(identificador)}


def _esAfirmativo(valor):
    return str(valor).strip().lower() in ("si", "true", "1", "yes", "on")


def generarContrasena(longitud, incluirMayusculas, incluirMinusculas, incluirNumeros, incluirSimbolos):
    try:
        longitud = int(longitud)
    except (TypeError, ValueError):
        raise ValueError("Longitud invalida")
    if not (4 <= longitud <= 128):
        raise ValueError("La longitud debe estar entre 4 y 128")

    conjuntos = []
    if _esAfirmativo(incluirMayusculas):
        conjuntos.append(string.ascii_uppercase)
    if _esAfirmativo(incluirMinusculas):
        conjuntos.append(string.ascii_lowercase)
    if _esAfirmativo(incluirNumeros):
        conjuntos.append(string.digits)
    if _esAfirmativo(incluirSimbolos):
        conjuntos.append(SIMBOLOS_CONTRASENA)
    if not conjuntos:
        raise ValueError("Selecciona al menos un tipo de caracter")
    if longitud < len(conjuntos):
        raise ValueError("La longitud debe ser al menos igual al numero de tipos de caracter seleccionados")

    charsetCompleto = "".join(conjuntos)
    # se garantiza al menos un caracter de cada conjunto elegido, el resto se rellena y se mezcla
    caracteres = [secrets.choice(conjunto) for conjunto in conjuntos]
    caracteres += [secrets.choice(charsetCompleto) for _ in range(longitud - len(conjuntos))]
    random.SystemRandom().shuffle(caracteres)

    return {"contrasena": "".join(caracteres), "longitud": longitud}


def generarPassphrase(numPalabras, separador):
    try:
        numPalabras = int(numPalabras)
    except (TypeError, ValueError):
        raise ValueError("Numero de palabras invalido")
    if not (3 <= numPalabras <= 12):
        raise ValueError("El numero de palabras debe estar entre 3 y 12")
    separador = separador if separador else "-"

    palabras = [secrets.choice(PALABRAS_PASSPHRASE) for _ in range(numPalabras)]
    entropiaBits = round(numPalabras * math.log2(len(PALABRAS_PASSPHRASE)), 2)
    return {"passphrase": separador.join(palabras), "numPalabras": numPalabras, "entropiaBits": entropiaBits}


def comprobarFortalezaContrasena(contrasena):
    if not contrasena:
        raise ValueError("Indica una contrasena")
    # se usa la libreria zxcvbn (puerto puro Python de la libreria de Dropbox)
    resultado = zxcvbn.zxcvbn(contrasena[:LONGITUD_MAXIMA_ANALISIS])
    return {
        "puntuacion": resultado["score"],
        "tiempoCrackeoOffline": resultado["crack_times_display"]["offline_fast_hashing_1e10_per_second"],
        "tiempoCrackeoOnline": resultado["crack_times_display"]["online_no_throttling_10_per_second"],
        "advertencia": resultado["feedback"]["warning"] or None,
        "sugerencias": resultado["feedback"]["suggestions"],
        "analizadaParcialmente": len(contrasena) > LONGITUD_MAXIMA_ANALISIS,
    }


def compararTextos(textoA, textoB):
    if textoA is None or textoB is None:
        raise ValueError("Indica ambos textos a comparar")
    for nombre, texto in (("primer", textoA), ("segundo", textoB)):
        if len(texto) > MAX_CARACTERES_COMPARACION:
            raise ValueError(f"El {nombre} texto supera el maximo de {MAX_CARACTERES_COMPARACION} caracteres para comparar")
        if texto.count("\n") >= MAX_LINEAS_COMPARACION:
            raise ValueError(f"El {nombre} texto supera el maximo de {MAX_LINEAS_COMPARACION} lineas para comparar")

    diferencias = list(difflib.unified_diff(textoA.splitlines(), textoB.splitlines(), lineterm=""))
    similitud = round(difflib.SequenceMatcher(None, textoA, textoB).ratio() * 100, 2)
    return {"diff": "\n".join(diferencias), "similitud": similitud, "identicos": textoA == textoB}


def codificar(texto, formato):
    formato = formato.lower()
    if formato not in FORMATOS_SOPORTADOS:
        raise ValueError(f"Formato no soportado: {formato}")

    if formato == "base64":
        resultado = base64.b64encode(texto.encode("utf-8")).decode("ascii")
    elif formato == "url":
        resultado = urllib.parse.quote(texto)
    elif formato == "html":
        resultado = html.escape(texto)
    elif formato == "hex":
        resultado = texto.encode("utf-8").hex()
    elif formato == "binario":
        resultado = " ".join(format(byte, "08b") for byte in texto.encode("utf-8"))
    elif formato == "ascii":
        resultado = " ".join(str(byte) for byte in texto.encode("utf-8"))

    return {"entrada": texto, "formato": formato, "resultado": resultado}


def decodificar(texto, formato):
    formato = formato.lower()
    if formato not in FORMATOS_SOPORTADOS:
        raise ValueError(f"Formato no soportado: {formato}")

    try:
        if formato == "base64":
            resultado = base64.b64decode(texto).decode("utf-8")
        elif formato == "url":
            resultado = urllib.parse.unquote(texto)
        elif formato == "html":
            resultado = html.unescape(texto)
        elif formato == "hex":
            resultado = bytes.fromhex(texto.replace(" ", "")).decode("utf-8")
        elif formato == "binario":
            bytesDatos = bytes(int(grupo, 2) for grupo in texto.split())
            resultado = bytesDatos.decode("utf-8")
        elif formato == "ascii":
            bytesDatos = bytes(int(codigo) for codigo in texto.split())
            resultado = bytesDatos.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"No se pudo decodificar como {formato}: {error}")

    return {"entrada": texto, "formato": formato, "resultado": resultado}


def _decodificarSegmentoJwt(segmento):
    relleno = "=" * (-len(segmento) % 4)
    datosDecodificados = base64.urlsafe_b64decode(segmento + relleno)
    return json.loads(datosDecodificados)


def decodificarJwt(token):
    token = token.strip()
    if not token:
        raise ValueError("Indica un token JWT")

    partes = token.split(".")
    if len(partes) != 3:
        raise ValueError("El token JWT debe tener 3 partes separadas por puntos")

    try:
        cabecera = _decodificarSegmentoJwt(partes[0])
        cuerpo = _decodificarSegmentoJwt(partes[1])
    except (ValueError, json.JSONDecodeError, binascii.Error) as error:
        raise ValueError(f"No se pudo decodificar el token: {error}")

    return {"cabecera": cabecera, "cuerpo": cuerpo, "firma": partes[2]}


# --- Extractor de IoCs y probador de regex ---------------------------------------------------

MODOS_IOC = ("extraer", "defang", "refang")
ACCIONES_REGEX = ("buscar", "reemplazar", "dividir")
RUTA_PROCESO_REGEX = os.path.join(os.path.dirname(__file__), "regex_proceso.py")
PLAZO_REGEX_SEGUNDOS = 3
MAX_CARACTERES_PATRON = 2_000
MAX_CARACTERES_TEXTO_REGEX = 200_000
MAX_COINCIDENCIAS_REGEX = 1_000

# todos los cuantificadores acotados y con lookbehind/lookahead que impiden empezar o acabar a
# mitad de una secuencia: con "+" sin limite, un texto largo sin separadores hacia que findall
# reintentase desde cada posicion y el coste fuese cuadratico (ver recon.EXPRESION_EMAILS_EN_TEXTO)
_ETIQUETA = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
_DOMINIO = rf"(?:{_ETIQUETA}\.){{1,8}}[A-Za-z]{{2,24}}"
EXPRESIONES_IOC = {
    "urls": re.compile(r"(?<![A-Za-z0-9])(?:https?|ftp)://[^\s<>\"'`]{1,2000}", re.IGNORECASE),
    "emails": re.compile(rf"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{{1,64}}@{_DOMINIO}(?![A-Za-z0-9-])"),
    "ipv4": re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9.]?\d)"),
    "ipv6": re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"),
    "dominios": re.compile(rf"(?<![A-Za-z0-9.@-]){_DOMINIO}(?![A-Za-z0-9-]|\.[A-Za-z0-9])"),
    "sha512": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{128}(?![0-9A-Fa-f])"),
    "sha256": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])"),
    "sha1": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{40}(?![0-9A-Fa-f])"),
    "md5": re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{32}(?![0-9A-Fa-f])"),
    "cves": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
}
# terminaciones que la expresion de dominios confunde con un TLD en nombres de archivo o
# codigo ("informe.pdf", "config.json"); un IoC real casi nunca acaba asi
EXTENSIONES_NO_DOMINIO = frozenset({
    "exe", "dll", "sys", "bat", "ps1", "vbs", "js", "py", "sh", "txt", "log", "pdf", "doc", "docx",
    "xls", "xlsx", "ppt", "pptx", "zip", "rar", "gz", "tar", "png", "jpg", "jpeg", "gif", "json",
    "xml", "yml", "yaml", "html", "htm", "php", "asp", "aspx", "jsp", "css", "csv", "tmp", "bin",
    "dat", "ini", "cfg", "conf", "md", "msi", "lnk", "iso", "img",
})
# variantes de defang habituales en informes de amenazas: hxxp, [.], (.), {.}, [dot], [@], [at]
_REFANG = (
    (re.compile(r"\bhxxp(s?)(\[:\]|:)//", re.IGNORECASE), r"http\1://"),
    (re.compile(r"\bfxp(\[:\]|:)//", re.IGNORECASE), "ftp://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.IGNORECASE), "."),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
)


def refang(texto: str) -> str:
    """Devuelve los IoCs desactivados (hxxp, [.], [@]...) a su forma original.

    Args:
        texto: Texto con indicadores desactivados.

    Returns:
        El texto con URLs, dominios, IPs y emails utilizables.
    """
    for expresion, reemplazo in _REFANG:
        texto = expresion.sub(reemplazo, texto)
    return texto


def _defangIndicador(indicador: str) -> str:
    desactivado = re.sub(r"^http", "hxxp", indicador, flags=re.IGNORECASE)
    desactivado = re.sub(r"^ftp", "fxp", desactivado, flags=re.IGNORECASE)
    return desactivado.replace(".", "[.]").replace("@", "[@]")


def _esIpValida(texto: str, version: int) -> bool:
    try:
        return ipaddress.ip_address(texto).version == version
    except ValueError:
        return False


def _esDominioProbable(dominio: str) -> bool:
    return dominio.rsplit(".", 1)[-1].lower() not in EXTENSIONES_NO_DOMINIO


def _filtrarIoc(tipo: str, valor: str) -> bool:
    if tipo == "ipv4":
        return _esIpValida(valor, 4)
    if tipo == "ipv6":
        # "::" suelto o "a:b" tambien son IPv6 validas, pero en un texto casi siempre son otra cosa
        return len(valor) > 2 and _esIpValida(valor, 6)
    if tipo == "dominios":
        return _esDominioProbable(valor)
    return True


def extraerIocs(texto: str) -> dict:
    """Extrae indicadores de compromiso de un texto (log, informe, correo...).

    Antes se hace refang, asi que tambien encuentra los indicadores ya desactivados. Las IPs
    se validan, y los dominios que en realidad son nombres de archivo se descartan. Los
    dominios incluyen los de las URLs, para poder volcarlos tal cual a una lista de bloqueo.

    Args:
        texto: Texto libre.

    Returns:
        Listas sin duplicados (en orden de aparicion) por tipo de indicador y el total.

    Raises:
        ValueError: Si el texto esta vacio.
    """
    if not (texto or "").strip():
        raise ValueError("Pega un texto del que extraer indicadores")
    limpio = refang(texto)
    indicadores = {}
    for tipo, expresion in EXPRESIONES_IOC.items():
        valores = (valor.rstrip(".,;:)]}'\"") if tipo == "urls" else valor for valor in expresion.findall(limpio))
        indicadores[tipo] = list(dict.fromkeys(valor for valor in valores if _filtrarIoc(tipo, valor)))

    indicadores["cves"] = list(dict.fromkeys(cve.upper() for cve in indicadores["cves"]))
    return {"total": sum(len(valores) for valores in indicadores.values()), **indicadores}


def defang(texto: str) -> str:
    """Desactiva URLs, dominios, IPs y emails de un texto para compartirlo sin enlaces vivos.

    Args:
        texto: Texto con indicadores.

    Returns:
        El texto con hxxp://, [.] y [@] en cada indicador; el resto queda igual.
    """
    tipos = ("urls", "emails", "ipv4", "dominios")
    # una sola pasada con todas las expresiones: sustituir tipo a tipo volveria a desactivar
    # lo ya desactivado (el dominio de una URL)
    combinada = re.compile("|".join(f"(?P<{tipo}>{EXPRESIONES_IOC[tipo].pattern})" for tipo in tipos), re.IGNORECASE)

    def sustituir(coincidencia: re.Match) -> str:
        valor = coincidencia.group(0)
        if coincidencia.lastgroup == "ipv4" and not _esIpValida(valor, 4):
            return valor
        if coincidencia.lastgroup == "dominios" and not _esDominioProbable(valor):
            return valor
        return _defangIndicador(valor)

    return combinada.sub(sustituir, refang(texto))


def procesarIocs(texto: str, modo: str = "extraer") -> dict:
    """Punto de entrada de la herramienta: extrae, desactiva o reactiva indicadores.

    Args:
        texto: Texto de entrada.
        modo: ``extraer``, ``defang`` o ``refang``.

    Returns:
        Los indicadores encontrados o el texto transformado.

    Raises:
        ValueError: Si el modo no existe o el texto esta vacio.
    """
    if modo not in MODOS_IOC:
        raise ValueError(f"Modo no valido. Usa uno de: {', '.join(MODOS_IOC)}")
    if modo == "extraer":
        return extraerIocs(texto)
    if not (texto or "").strip():
        raise ValueError("Pega un texto a transformar")
    return {"modo": modo, "resultado": defang(texto) if modo == "defang" else refang(texto)}


def probarRegex(patron: str, texto: str, flags: str = "", accion: str = "buscar", reemplazo: str = "") -> dict:
    """Prueba una expresion regular en un proceso aparte con plazo maximo.

    Args:
        patron: Expresion regular de Python.
        texto: Texto sobre el que aplicarla.
        flags: Letras de flags (i, m, s, x, a).
        accion: ``buscar``, ``reemplazar`` o ``dividir``.
        reemplazo: Texto de reemplazo (admite \\1 y \\g<nombre>).

    Returns:
        El resultado de la accion y el tiempo empleado.

    Raises:
        ValueError: Si los datos no son validos, la expresion no compila o supera el plazo.
    """
    if not patron:
        raise ValueError("Escribe una expresion regular")
    if len(patron) > MAX_CARACTERES_PATRON:
        raise ValueError(f"La expresion supera los {MAX_CARACTERES_PATRON} caracteres")
    if len(texto or "") > MAX_CARACTERES_TEXTO_REGEX:
        raise ValueError(f"El texto supera los {MAX_CARACTERES_TEXTO_REGEX} caracteres")
    if accion not in ACCIONES_REGEX:
        raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_REGEX)}")

    peticion = json.dumps({
        "patron": patron, "texto": texto or "", "flags": flags or "", "accion": accion,
        "reemplazo": reemplazo or "", "maxCoincidencias": MAX_COINCIDENCIAS_REGEX,
    })
    inicio = time.perf_counter()
    try:
        # -I: sin site-packages del usuario ni el directorio actual en sys.path
        proceso = subprocess.run(
            [sys.executable, "-I", RUTA_PROCESO_REGEX], input=peticion, capture_output=True,
            text=True, encoding="utf-8", timeout=PLAZO_REGEX_SEGUNDOS, check=False,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(
            f"La expresion tardo mas de {PLAZO_REGEX_SEGUNDOS} s y se detuvo: probablemente tiene "
            "retroceso catastrofico (cuantificadores anidados como (a+)+)"
        )
    try:
        resultado = json.loads(proceso.stdout)
    except json.JSONDecodeError:
        logger.error("El proceso de regex termino sin respuesta valida (codigo %s): %s", proceso.returncode, proceso.stderr[-500:])
        raise ValueError("La expresion no se pudo evaluar (el proceso termino sin respuesta)")
    if "error" in resultado:
        raise ValueError(resultado["error"])
    resultado["milisegundos"] = round((time.perf_counter() - inicio) * 1000, 1)
    return resultado
