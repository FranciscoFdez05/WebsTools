"""Analisis de PDF sospechosos y visor hexadecimal.

El analisis de PDF sigue la idea de pdfid (Didier Stevens): en vez de interpretar el documento
(que es justo lo que explota un PDF malicioso), se cuentan en los bytes crudos las palabras
clave que dan capacidades peligrosas: JavaScript, acciones automaticas al abrir, lanzamiento de
programas, archivos incrustados o formularios que envian datos. Los nombres se normalizan antes
de contarlos porque ``/J#61vaScript`` es ``/JavaScript`` escrito para esquivar filtros.
"""

import itertools
import re

PALABRAS_PDF = {
    "/JS": "Codigo JavaScript",
    "/JavaScript": "Codigo JavaScript",
    "/OpenAction": "Accion automatica al abrir el documento",
    "/AA": "Acciones automaticas (al abrir paginas, campos...)",
    "/Launch": "Ejecuta un programa o abre un archivo externo",
    "/EmbeddedFile": "Archivo incrustado",
    "/RichMedia": "Contenido multimedia (Flash)",
    "/XFA": "Formulario XFA (historicamente explotado)",
    "/AcroForm": "Formulario interactivo",
    "/SubmitForm": "Envia datos del formulario a un servidor",
    "/ImportData": "Importa datos de un archivo",
    "/GoToR": "Abre otro documento remoto",
    "/GoToE": "Abre un documento incrustado",
    "/URI": "Enlaces a direcciones web",
    "/ObjStm": "Flujos de objetos (pueden ocultar otros objetos)",
    "/Encrypt": "Documento cifrado",
    "/JBIG2Decode": "Filtro JBIG2 (asociado a exploits historicos)",
}
# las que por si solas justifican tratar el PDF con cuidado
PALABRAS_PELIGROSAS = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch", "/EmbeddedFile", "/RichMedia", "/XFA", "/SubmitForm", "/ImportData", "/GoToE")
MAX_URLS_PDF = 200
MAX_NOMBRES_OFUSCADOS = 10_000
MAX_FRAGMENTOS_JS = 20
LONGITUD_FRAGMENTO_JS = 400
# una palabra clave cuenta solo como nombre completo: /JS no debe contar dentro de /JSON
_PALABRAS_COMPILADAS = {
    palabra: re.compile(re.escape(palabra.encode("ascii")) + rb"(?![A-Za-z0-9#_.\-])") for palabra in PALABRAS_PDF
}
_NOMBRE_CON_ESCAPES = re.compile(rb"/[A-Za-z0-9_.\-]{0,63}#[0-9A-Fa-f]{2}[A-Za-z0-9#_.\-]{0,60}")
_ESCAPE_NOMBRE = re.compile(rb"#([0-9A-Fa-f]{2})")
# cadena literal tras un nombre: "(...)" hasta el primer ")" no escapado, con longitud acotada
_CADENA_PDF = re.compile(rb"\s{0,10}\((.{1,2000}?)(?<!\\)\)", re.DOTALL)
# cuantas apariciones de /URI o /JS se examinan como mucho: sin tope, 32 MB de "/JS (" sin cerrar
# obligarian a recorrer 2000 bytes desde cada una
MAX_APARICIONES_EXAMINADAS = 500
# cuantificadores acotados: con \d+ una tira larga de digitos hacia la busqueda cuadratica
_OBJETO_PDF = re.compile(rb"(?<!\d)\d{1,10}\s{1,5}\d{1,5}\s{1,5}obj\b")

BYTES_POR_LINEA_HEX = 16
BYTES_POR_DEFECTO_HEX = 1024
MAX_BYTES_HEX = 16 * 1024


def _normalizarNombre(nombre: bytes) -> tuple[bytes, bool]:
    """Decodifica los escapes ``#xx`` de un nombre PDF e indica si los habia."""
    if b"#" not in nombre:
        return nombre, False
    return _ESCAPE_NOMBRE.sub(lambda coincidencia: bytes([int(coincidencia.group(1), 16)]), nombre), True


def _cadenasTras(datos: bytes, marcador: bytes, maximo: int) -> list[str]:
    """Cadenas literales que siguen a un nombre (``/URI (http://...)``), sin duplicados."""
    cadenas = []
    posicion = datos.find(marcador)
    examinadas = 0
    while posicion != -1 and examinadas < MAX_APARICIONES_EXAMINADAS and len(cadenas) < maximo:
        coincidencia = _CADENA_PDF.match(datos, posicion + len(marcador))
        if coincidencia:
            cadenas.append(coincidencia.group(1).decode("latin-1", errors="replace"))
        examinadas += 1
        posicion = datos.find(marcador, posicion + 1)
    return list(dict.fromkeys(cadenas))


def _contarPalabras(datos: bytes) -> tuple[dict[str, int], int]:
    # cada palabra se cuenta con una busqueda en C; recorrer en Python todos los nombres del PDF
    # tardaba 9 s con 30 MB de nombres. Solo los que llevan escapes #xx pasan por Python
    conteo = {palabra: len(expresion.findall(datos)) for palabra, expresion in _PALABRAS_COMPILADAS.items()}
    ofuscados = 0
    # pasado este numero la conclusion (PDF ofuscado) no cambia, y millones de "/#41" tardaban 20 s
    for coincidencia in itertools.islice(_NOMBRE_CON_ESCAPES.finditer(datos), MAX_NOMBRES_OFUSCADOS):
        clave = _normalizarNombre(coincidencia.group(0))[0].decode("latin-1")
        if clave in conteo:
            conteo[clave] += 1
            ofuscados += 1
    return conteo, ofuscados


def analizarPdf(datos: bytes) -> dict:
    """Busca en un PDF las capacidades que suele usar un documento malicioso.

    No ejecuta ni renderiza el PDF: solo cuenta palabras clave en los bytes. El contenido de
    los flujos comprimidos no se descomprime, asi que un JavaScript dentro de un /ObjStm solo
    se ve como "flujo de objetos" y una puntuacion limpia no garantiza que el PDF sea inocuo.

    Args:
        datos: Bytes del PDF.

    Returns:
        Recuento por palabra clave, URLs y fragmentos de JavaScript visibles, estructura
        (objetos, revisiones, datos tras el final) y una valoracion del riesgo.

    Raises:
        ValueError: Si el archivo esta vacio o no es un PDF.
    """
    if not datos:
        raise ValueError("El archivo esta vacio")
    inicioCabecera = datos.find(b"%PDF-", 0, 1024)
    if inicioCabecera == -1:
        raise ValueError("No es un PDF: falta la cabecera %PDF- en el primer KB")
    version = datos[inicioCabecera + 5:inicioCabecera + 8].decode("latin-1", errors="replace")
    conteo, ofuscados = _contarPalabras(datos)
    ultimoFinal = datos.rfind(b"%%EOF")
    restoTrasFinal = datos[ultimoFinal + 5:].strip() if ultimoFinal != -1 else b""

    urls = _cadenasTras(datos, b"/URI", MAX_URLS_PDF)
    fragmentosJs = [fragmento[:LONGITUD_FRAGMENTO_JS] for fragmento in _cadenasTras(datos, b"/JS", MAX_FRAGMENTOS_JS)]
    encontradas = {palabra: total for palabra, total in conteo.items() if total}
    peligrosas = [palabra for palabra in PALABRAS_PELIGROSAS if conteo[palabra]]
    avisos = [f"{palabra}: {PALABRAS_PDF[palabra]}" for palabra in peligrosas]
    if ofuscados:
        avisos.append(f"{ofuscados} nombres escritos con escapes #xx para esquivar filtros")
    if inicioCabecera > 0:
        avisos.append(f"La cabecera %PDF- empieza en el byte {inicioCabecera}: puede ser un archivo poliglota")
    if len(restoTrasFinal) > 0:
        avisos.append(f"{len(restoTrasFinal)} bytes despues del ultimo %%EOF (datos anexados)")

    accionAutomatica = conteo["/OpenAction"] or conteo["/AA"]
    codigo = conteo["/JS"] or conteo["/JavaScript"] or conteo["/Launch"]
    if codigo and accionAutomatica or conteo["/Launch"] or ofuscados:
        riesgo = "alto"
    elif peligrosas:
        riesgo = "medio"
    else:
        riesgo = "bajo"
    return {
        "version": version,
        "tamano": len(datos),
        "objetos": sum(1 for _ in _OBJETO_PDF.finditer(datos)),
        "flujos": datos.count(b"endstream"),
        "revisiones": datos.count(b"%%EOF"),
        "riesgo": riesgo,
        "avisos": avisos,
        "palabrasClave": encontradas,
        "urls": urls,
        "fragmentosJavaScript": fragmentosJs,
        "nota": "Analisis estatico de los bytes: no se descomprimen los flujos, asi que un riesgo bajo no garantiza que sea inocuo.",
    }


def _leerDesplazamiento(texto: object) -> int:
    valor = str(texto if texto is not None else "").strip().lower()
    if not valor:
        return 0
    try:
        return int(valor, 16) if valor.startswith("0x") else int(valor)
    except ValueError:
        raise ValueError("El desplazamiento debe ser un numero decimal o hexadecimal (ej. 512 o 0x200)")


def volcadoHexadecimal(datos: bytes, desplazamiento: object = 0, longitud: object = BYTES_POR_DEFECTO_HEX) -> dict:
    """Volcado hexadecimal al estilo ``hexdump -C`` de una parte del archivo.

    Args:
        datos: Bytes del archivo.
        desplazamiento: Byte desde el que empezar (decimal o 0x...).
        longitud: Bytes a mostrar (hasta MAX_BYTES_HEX).

    Returns:
        El volcado como texto, el rango mostrado y el desplazamiento de la siguiente pagina.

    Raises:
        ValueError: Si el archivo esta vacio o el rango no es valido.
    """
    if not datos:
        raise ValueError("El archivo esta vacio")
    inicio = _leerDesplazamiento(desplazamiento)
    try:
        cantidad = int(str(longitud).strip() or BYTES_POR_DEFECTO_HEX)
    except ValueError:
        raise ValueError("La longitud debe ser un numero")
    if not 1 <= cantidad <= MAX_BYTES_HEX:
        raise ValueError(f"La longitud debe estar entre 1 y {MAX_BYTES_HEX} bytes")
    if not 0 <= inicio < len(datos):
        raise ValueError(f"El desplazamiento debe estar entre 0 y {len(datos) - 1}")

    trozo = datos[inicio:inicio + cantidad]
    lineas = []
    for posicion in range(0, len(trozo), BYTES_POR_LINEA_HEX):
        bloque = trozo[posicion:posicion + BYTES_POR_LINEA_HEX]
        hexadecimal = " ".join(f"{byte:02x}" for byte in bloque)
        # hexdump -C separa las dos mitades de 8 bytes con un espacio extra
        if len(bloque) > 8:
            hexadecimal = hexadecimal[:23] + " " + hexadecimal[23:]
        texto = "".join(chr(byte) if 32 <= byte < 127 else "." for byte in bloque)
        lineas.append(f"{inicio + posicion:08x}  {hexadecimal:<48}  |{texto}|")
    fin = inicio + len(trozo)
    return {
        "tamanoArchivo": len(datos),
        "desde": inicio,
        "hasta": fin - 1,
        "siguienteDesplazamiento": fin if fin < len(datos) else None,
        "volcado": "\n".join(lineas),
    }
