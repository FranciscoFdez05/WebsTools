from flask import Blueprint, jsonify, render_template

from entrada import leerDatos

from . import ascii_art, logic

textoBp = Blueprint("texto", __name__, url_prefix="/texto")

TOOLS = {
    "codificar": {
        "nombre": "Codificar Texto",
        "descripcion": "Codifica texto a Base64, URL Encode, HTML Encode, Hex, Binario o ASCII",
        "detalle": "Convierte un texto a Base64, URL Encode, HTML Encode, hexadecimal, binario o codigos ASCII.",
        "casosUso": [
            "Preparar parametros para una URL",
            "Escapar texto para insertarlo en HTML",
            "Codificar datos para cabeceras o payloads de prueba",
        ],
        "icono": '<path d="M3 16l3.5-9 3.5 9M4.3 13h4.4"/><path d="M11.5 11.5h4M13.5 9.5l2 2-2 2"/><path d="M18.5 7v9M21.5 7v9"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "formato", "tipo": "select", "etiqueta": "Formato", "opciones": list(logic.FORMATOS_SOPORTADOS)},
        ],
    },
    "decodificar": {
        "nombre": "Decodificar Texto",
        "descripcion": "Decodifica texto desde Base64, URL Encode, HTML Encode, Hex, Binario o ASCII",
        "detalle": "Devuelve a texto legible algo codificado en Base64, URL Encode, HTML Encode, hexadecimal, binario o ASCII.",
        "casosUso": [
            "Leer el contenido de un parametro codificado",
            "Entender un payload sospechoso en Base64",
            "Resolver retos de codificacion de un CTF",
        ],
        "icono": '<path d="M2.5 7v9M5.5 7v9"/><path d="M8 11.5h4M10 9.5l2 2-2 2"/><path d="M14 16l3.5-9 3.5 9M15.3 13h4.4"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto codificado"},
            {"nombre": "formato", "tipo": "select", "etiqueta": "Formato", "opciones": list(logic.FORMATOS_SOPORTADOS)},
        ],
    },
    "jwt-decoder": {
        "nombre": "JWT Decoder",
        "descripcion": "Decodifica la cabecera y el cuerpo de un token JWT sin verificar la firma",
        "detalle": "Decodifica la cabecera y el cuerpo de un token JWT para leer sus datos de un vistazo, sin verificar la firma.",
        "casosUso": [
            "Ver que usuario, roles o permisos lleva un token",
            "Consultar la fecha de caducidad de un token",
            "Depurar rapidamente una autenticacion",
        ],
        "icono": '<rect x="2" y="4" width="5.5" height="7" rx="1"/><rect x="9.25" y="4" width="5.5" height="7" rx="1"/><rect x="16.5" y="4" width="5.5" height="7" rx="1"/><path d="M4 15h16M4 19h10"/>',
        "campos": [{"nombre": "token", "tipo": "textarea", "etiqueta": "Token JWT"}],
    },
    "generar-uuid": {
        "nombre": "Generador de UUID",
        "descripcion": "Genera un identificador UUID version 1 o version 4",
        "detalle": "Genera identificadores unicos UUID: version 4, totalmente aleatorio, o version 1, basado en la marca de tiempo.",
        "casosUso": [
            "Claves primarias de una base de datos",
            "Identificadores de peticiones, sesiones o archivos",
            "Datos de prueba para una API",
        ],
        "icono": '<path d="M7 4c-2 0-2 1-2 3v2.5L3.5 12 5 14.5V17c0 2 0 3 2 3"/><path d="M17 4c2 0 2 1 2 3v2.5l1.5 2.5-1.5 2.5V17c0 2 0 3-2 3"/><path d="M8.5 12h2M13.5 12h2"/>',
        "campos": [{"nombre": "version", "tipo": "select", "etiqueta": "Version", "opciones": list(logic.VERSIONES_UUID_SOPORTADAS)}],
    },
    "generar-contrasena": {
        "nombre": "Generador de Contrasenas",
        "descripcion": "Genera una contrasena aleatoria con longitud y conjuntos de caracteres configurables",
        "detalle": "Genera una contrasena aleatoria segura eligiendo la longitud y los tipos de caracteres: mayusculas, minusculas, numeros y simbolos.",
        "casosUso": [
            "Crear la contrasena de una cuenta nueva",
            "Generar credenciales para servicios o bases de datos",
            "Cumplir politicas de contrasena exigentes",
        ],
        "icono": '<rect x="2" y="7" width="20" height="10" rx="2"/><path d="M6.5 10v4M4.8 11l3.4 2M4.8 13l3.4-2M12 10v4M10.3 11l3.4 2M10.3 13l3.4-2M17.5 10v4"/>',
        "campos": [
            {"nombre": "longitud", "tipo": "text", "etiqueta": "Longitud (4-128)"},
            {"nombre": "incluirMayusculas", "tipo": "select", "etiqueta": "Incluir mayusculas", "opciones": ["si", "no"]},
            {"nombre": "incluirMinusculas", "tipo": "select", "etiqueta": "Incluir minusculas", "opciones": ["si", "no"]},
            {"nombre": "incluirNumeros", "tipo": "select", "etiqueta": "Incluir numeros", "opciones": ["si", "no"]},
            {"nombre": "incluirSimbolos", "tipo": "select", "etiqueta": "Incluir simbolos", "opciones": ["si", "no"]},
        ],
    },
    "generar-passphrase": {
        "nombre": "Generador de Passphrase",
        "descripcion": "Genera una passphrase estilo diceware a partir de una wordlist embebida",
        "detalle": "Genera una frase de contrasena tipo diceware a partir de palabras aleatorias: larga, segura y mas facil de recordar que una cadena de simbolos.",
        "casosUso": [
            "Contrasena maestra de un gestor de contrasenas",
            "Frase para cifrar un disco o una copia de seguridad",
            "Credenciales que hay que teclear a mano a menudo",
        ],
        "icono": '<rect x="3" y="3" width="12" height="12" rx="2"/><path d="M15 9h4a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-8a2 2 0 0 1-2-2v-4"/><g fill="currentColor" stroke="none"><circle cx="6.5" cy="6.5" r="1.1"/><circle cx="9" cy="9" r="1.1"/><circle cx="11.5" cy="11.5" r="1.1"/><circle cx="14" cy="18" r="1.1"/><circle cx="18" cy="14" r="1.1"/></g>',
        "campos": [
            {"nombre": "numPalabras", "tipo": "text", "etiqueta": "Numero de palabras (3-12)"},
            {"nombre": "separador", "tipo": "text", "etiqueta": "Separador (por defecto '-')"},
        ],
    },
    "comprobar-fortaleza": {
        "nombre": "Comprobar Fortaleza de Contrasena",
        "descripcion": "Analiza la fortaleza de una contrasena con la libreria zxcvbn",
        "detalle": "Analiza una contrasena con zxcvbn, que tiene en cuenta palabras comunes, patrones de teclado y fechas, y estima cuanto tardaria en romperse con sugerencias para mejorarla.",
        "casosUso": [
            "Elegir una contrasena realmente robusta",
            "Concienciar a usuarios sobre contrasenas debiles",
            "Comprobar si una contrasena aprobada por una politica es facil de adivinar",
        ],
        "icono": '<path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l4-5"/><circle cx="12" cy="17" r="1.2"/><path d="M7 21h10"/>',
        "campos": [{"nombre": "contrasena", "tipo": "text", "etiqueta": "Contrasena"}],
    },
    "comparar-textos": {
        "nombre": "Comparador de Textos (Diff)",
        "descripcion": "Compara dos textos y muestra las diferencias linea a linea",
        "detalle": "Compara dos textos y marca linea a linea lo que se ha anadido, eliminado o mantenido.",
        "casosUso": [
            "Ver que ha cambiado entre dos versiones de un archivo de configuracion",
            "Revisar cambios en un contrato o documento",
            "Comparar salidas de un programa",
        ],
        "icono": '<rect x="3" y="3" width="8" height="18" rx="1.5"/><rect x="13" y="3" width="8" height="18" rx="1.5"/><path d="M5.5 8h3M15.5 8h3M17 6.5v3M5.5 13h3M15.5 13h3M5.5 17h3M15.5 17h2"/>',
        "campos": [
            {"nombre": "textoA", "tipo": "textarea", "etiqueta": "Texto A"},
            {"nombre": "textoB", "tipo": "textarea", "etiqueta": "Texto B"},
        ],
    },
    "extraer-iocs": {
        "nombre": "Extractor de IoCs",
        "descripcion": "Extrae IPs, dominios, URLs, emails, hashes y CVEs de un texto, y los desactiva (defang) o reactiva (refang)",
        "detalle": "Busca indicadores de compromiso en un log, un informe o un correo: IPv4 e IPv6 validadas, dominios, URLs, emails, hashes MD5/SHA1/SHA256/SHA512 y CVEs, sin duplicados. Reconoce tambien los ya desactivados (hxxp, [.]) y puede convertir un texto a formato defang para compartirlo sin enlaces vivos, o al reves.",
        "casosUso": [
            "Sacar los indicadores de un informe de amenazas para cargarlos en el SIEM",
            "Compartir un analisis de phishing sin enlaces clicables",
            "Recuperar las URLs reales de un informe ya desactivado",
        ],
        "icono": '<path d="M4 4h10l4 4v6"/><path d="M14 4v4h4"/><path d="M4 4v16h7"/><path d="M7 10h6M7 13h4"/><circle cx="17" cy="17" r="3.5"/><path d="M17 15.3v1.9M17 18.6v.1"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto", "requerido": True},
            {"nombre": "modo", "tipo": "select", "etiqueta": "Accion", "opciones": list(logic.MODOS_IOC)},
        ],
    },
    "probador-regex": {
        "nombre": "Probador de Regex",
        "descripcion": "Prueba una expresion regular: coincidencias, grupos, reemplazo y division",
        "detalle": "Aplica una expresion regular de Python a un texto y muestra cada coincidencia con su posicion y sus grupos, o el resultado de reemplazar o dividir. Se ejecuta en un proceso aparte con un plazo de pocos segundos, asi que una expresion con retroceso catastrofico se detiene en vez de colgar el servidor.",
        "casosUso": [
            "Afinar una expresion para filtrar logs o validar formularios",
            "Comprobar grupos de captura antes de usarlos en un script",
            "Detectar expresiones vulnerables a ReDoS",
        ],
        "icono": '<path d="M5 7c-2 3-2 7 0 10M19 7c2 3 2 7 0 10"/><path d="M12 7v6M9.4 8.5l5.2 3M9.4 11.5l5.2-3"/><circle cx="9" cy="16.5" r="1" fill="currentColor"/>',
        "campos": [
            {"nombre": "patron", "tipo": "text", "etiqueta": "Expresion regular", "placeholder": r"(\d{1,3}\.){3}\d{1,3}", "requerido": True},
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto de prueba"},
            {"nombre": "flags", "tipo": "text", "etiqueta": "Flags (i = ignorar mayusculas, m = multilinea, s = punto incluye salto, x = verbose)"},
            {"nombre": "accion", "tipo": "select", "etiqueta": "Accion", "opciones": list(logic.ACCIONES_REGEX)},
            {"nombre": "reemplazo", "tipo": "text", "etiqueta": "Reemplazo", "ayuda": r"Solo para reemplazar; admite \1 y \g<nombre>"},
        ],
    },
    "texto-ascii": {
        "nombre": "Texto a ASCII Art",
        "descripcion": "Convierte un texto en letras grandes de ASCII Art con la fuente que elijas",
        "detalle": "Dibuja el texto con una fuente FIGlet (ANSI Shadow, Doom, Slant, Standard y cientos mas), respetando los saltos de linea. Al cambiar de fuente el dibujo se regenera solo. Muchas fuentes no tienen la ñ ni las tildes: si falta algun caracter, el resultado lo indica.",
        "casosUso": [
            "Crear el banner de inicio de un script o una aplicacion de consola",
            "Poner un titulo vistoso en un README o en un mensaje de bienvenida (motd)",
            "Separar secciones en un archivo de codigo o de configuracion",
        ],
        "icono": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 16l3-8 3 8M8.1 13h3.8"/><path d="M15 16h3"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto", "placeholder": "METADATA\nMANAGER", "requerido": True},
            {"nombre": "fuente", "tipo": "select", "etiqueta": "Fuente", "opciones": list(ascii_art.FUENTES), "defecto": ascii_art.FUENTE_POR_DEFECTO},
            {"nombre": "alineacion", "tipo": "select", "etiqueta": "Alineacion", "opciones": list(ascii_art.ALINEACIONES)},
            {"nombre": "ancho", "tipo": "number", "etiqueta": "Ancho maximo en columnas", "ayuda": f"De {ascii_art.ANCHO_MINIMO} a {ascii_art.ANCHO_MAXIMO}", "defecto": ascii_art.ANCHO_POR_DEFECTO},
        ],
    },
}


@textoBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="texto", categoriaNombre="Texto", tools=TOOLS)


@textoBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="texto", categoriaNombre="Texto", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="texto", toolSlug=toolSlug, tool=tool)


@textoBp.route("/api/codificar", methods=["POST"])
def apiCodificar():
    datos = leerDatos()
    try:
        return jsonify(logic.codificar(datos.get("texto", ""), datos.get("formato", "base64")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/decodificar", methods=["POST"])
def apiDecodificar():
    datos = leerDatos()
    try:
        return jsonify(logic.decodificar(datos.get("texto", ""), datos.get("formato", "base64")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/jwt-decoder", methods=["POST"])
def apiJwtDecoder():
    datos = leerDatos()
    try:
        return jsonify(logic.decodificarJwt(datos.get("token", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/generar-uuid", methods=["POST"])
def apiGenerarUuid():
    datos = leerDatos()
    try:
        return jsonify(logic.generarUuid(datos.get("version", "4")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/generar-contrasena", methods=["POST"])
def apiGenerarContrasena():
    datos = leerDatos()
    try:
        return jsonify(logic.generarContrasena(
            datos.get("longitud", 16),
            datos.get("incluirMayusculas", "si"),
            datos.get("incluirMinusculas", "si"),
            datos.get("incluirNumeros", "si"),
            datos.get("incluirSimbolos", "no"),
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/generar-passphrase", methods=["POST"])
def apiGenerarPassphrase():
    datos = leerDatos()
    try:
        return jsonify(logic.generarPassphrase(datos.get("numPalabras", 5), datos.get("separador", "-")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/comprobar-fortaleza", methods=["POST"])
def apiComprobarFortaleza():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarFortalezaContrasena(datos.get("contrasena", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/comparar-textos", methods=["POST"])
def apiCompararTextos():
    datos = leerDatos()
    try:
        return jsonify(logic.compararTextos(datos.get("textoA", ""), datos.get("textoB", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/extraer-iocs", methods=["POST"])
def apiExtraerIocs():
    datos = leerDatos()
    try:
        return jsonify(logic.procesarIocs(datos.get("texto", ""), datos.get("modo", "extraer")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/probador-regex", methods=["POST"])
def apiProbadorRegex():
    datos = leerDatos()
    try:
        return jsonify(logic.probarRegex(
            datos.get("patron", ""), datos.get("texto", ""), datos.get("flags", ""),
            datos.get("accion", "buscar"), datos.get("reemplazo", ""),
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@textoBp.route("/api/texto-ascii", methods=["POST"])
def apiTextoAscii():
    datos = leerDatos()
    try:
        return jsonify(ascii_art.generarAsciiArt(
            datos.get("texto", ""),
            datos.get("fuente", ascii_art.FUENTE_POR_DEFECTO),
            datos.get("ancho", ascii_art.ANCHO_POR_DEFECTO),
            datos.get("alineacion", "izquierda"),
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
