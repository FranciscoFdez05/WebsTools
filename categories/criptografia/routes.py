from flask import Blueprint, Response, jsonify, render_template, request

from . import bip39, logic

criptografiaBp = Blueprint("criptografia", __name__, url_prefix="/criptografia")

TOOLS = {
    "generar-rsa": {
        "nombre": "Generar Claves RSA",
        "descripcion": "Genera un par de claves RSA (privada y publica) en formato PEM",
        "campos": [{"nombre": "tamano", "tipo": "select", "etiqueta": "Tamano de clave (bits)", "opciones": list(logic.TAMANOS_RSA)}],
    },
    "generar-aes": {
        "nombre": "Generar Clave AES",
        "descripcion": "Genera una clave AES aleatoria en Base64 y Hex",
        "campos": [{"nombre": "tamano", "tipo": "select", "etiqueta": "Tamano de clave (bits)", "opciones": list(logic.TAMANOS_AES)}],
    },
    "aes-cifrar": {
        "nombre": "Cifrar AES-GCM",
        "descripcion": "Cifra un texto con AES en modo GCM usando una clave Base64",
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "claveBase64", "tipo": "text", "etiqueta": "Clave AES (Base64)"},
        ],
    },
    "aes-descifrar": {
        "nombre": "Descifrar AES-GCM",
        "descripcion": "Descifra un texto cifrado con AES-GCM",
        "campos": [
            {"nombre": "claveBase64", "tipo": "text", "etiqueta": "Clave AES (Base64)"},
            {"nombre": "nonceBase64", "tipo": "text", "etiqueta": "Nonce (Base64)"},
            {"nombre": "textoCifradoBase64", "tipo": "textarea", "etiqueta": "Texto cifrado (Base64)"},
        ],
    },
    "rsa-cifrar": {
        "nombre": "Cifrar RSA",
        "descripcion": "Cifra un texto con una clave publica RSA (OAEP-SHA256)",
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "clavePublicaPem", "tipo": "textarea", "etiqueta": "Clave publica RSA (PEM)"},
        ],
    },
    "rsa-descifrar": {
        "nombre": "Descifrar RSA",
        "descripcion": "Descifra un texto con una clave privada RSA (OAEP-SHA256)",
        "campos": [
            {"nombre": "textoCifradoBase64", "tipo": "textarea", "etiqueta": "Texto cifrado (Base64)"},
            {"nombre": "clavePrivadaPem", "tipo": "textarea", "etiqueta": "Clave privada RSA (PEM)"},
        ],
    },
    "generar-hmac": {
        "nombre": "Generar HMAC",
        "descripcion": "Calcula el HMAC de un texto con una clave secreta",
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "claveSecreta", "tipo": "text", "etiqueta": "Clave secreta"},
            {"nombre": "algoritmo", "tipo": "select", "etiqueta": "Algoritmo", "opciones": list(logic.ALGORITMOS_HMAC)},
        ],
    },
    "jwt-inspector": {
        "nombre": "JWT Inspector",
        "descripcion": "Decodifica un token JWT y valida su firma si se aporta la clave o secreto",
        "campos": [
            {"nombre": "token", "tipo": "textarea", "etiqueta": "Token JWT"},
            {"nombre": "secretoOClavePublica", "tipo": "textarea", "etiqueta": "Secreto HMAC o clave publica RSA (opcional)"},
        ],
    },
    "generar-bip39": {
        "nombre": "Generador de Frases BIP39",
        "descripcion": "Genera frases BIP39 con entropia adicional, sus puntos, semilla, contrasena y clave",
        "campos": [
            {"nombre": "numeroPalabras", "tipo": "select", "etiqueta": "Palabras por frase", "opciones": list(bip39.PALABRAS_POR_FRASE)},
            {"nombre": "cantidad", "tipo": "select", "etiqueta": "Cantidad de frases", "opciones": list(bip39.CANTIDADES_FRASES)},
            {"nombre": "idioma", "tipo": "select", "etiqueta": "Idioma de las palabras", "opciones": list(bip39.IDIOMAS), "defecto": bip39.IDIOMA_POR_DEFECTO},
            {"nombre": "entropiaExtra", "tipo": "textarea", "etiqueta": "Entropia adicional (opcional: tiradas de dados, monedas o texto libre)"},
            {"nombre": "passphrase", "tipo": "text", "etiqueta": "Passphrase BIP39 (opcional: cambia la semilla, la contrasena y la clave)"},
        ],
    },
    "leer-puntos-bip39": {
        "nombre": "Lector de Puntos BIP39",
        "descripcion": "Rellena los puntos de cada palabra y obtiene la frase BIP39 y su validez",
        "campos": [
            {"nombre": "numeroPalabras", "tipo": "select", "etiqueta": "Palabras por frase", "opciones": list(bip39.PALABRAS_POR_FRASE)},
            {"nombre": "idioma", "tipo": "select", "etiqueta": "Idioma de las palabras", "opciones": list(bip39.IDIOMAS), "defecto": bip39.IDIOMA_POR_DEFECTO},
            {"nombre": "numeros", "tipo": "text", "etiqueta": "Numeros de palabra (se rellena con los puntos o se escribe a mano, de 1 a 2048)", "requerido": True},
        ],
    },
    "generar-certificado": {
        "nombre": "Generar Certificado Autofirmado",
        "descripcion": "Genera un certificado X.509 autofirmado junto con su clave privada",
        "campos": [
            {"nombre": "nombreComun", "tipo": "text", "etiqueta": "Nombre comun (CN)"},
            {"nombre": "diasValidez", "tipo": "text", "etiqueta": "Dias de validez"},
            {"nombre": "tamanoClave", "tipo": "select", "etiqueta": "Tamano de clave (bits)", "opciones": list(logic.TAMANOS_RSA)},
        ],
    },
}


@criptografiaBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="criptografia", categoriaNombre="Criptografia", tools=TOOLS)


@criptografiaBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="criptografia", categoriaNombre="Criptografia", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="criptografia", toolSlug=toolSlug, tool=tool)


@criptografiaBp.route("/api/generar-rsa", methods=["POST"])
def apiGenerarRsa():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.generarClaveRsa(datos.get("tamano", 2048)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/generar-aes", methods=["POST"])
def apiGenerarAes():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.generarClaveAes(datos.get("tamano", 256)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/aes-cifrar", methods=["POST"])
def apiAesCifrar():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.cifrarAes(datos.get("texto", ""), datos.get("claveBase64", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/aes-descifrar", methods=["POST"])
def apiAesDescifrar():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.descifrarAes(datos.get("claveBase64", ""), datos.get("nonceBase64", ""), datos.get("textoCifradoBase64", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/rsa-cifrar", methods=["POST"])
def apiRsaCifrar():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.cifrarRsa(datos.get("texto", ""), datos.get("clavePublicaPem", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/rsa-descifrar", methods=["POST"])
def apiRsaDescifrar():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.descifrarRsa(datos.get("textoCifradoBase64", ""), datos.get("clavePrivadaPem", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/generar-hmac", methods=["POST"])
def apiGenerarHmac():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.generarHmac(datos.get("texto", ""), datos.get("claveSecreta", ""), datos.get("algoritmo", "sha256")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/jwt-inspector", methods=["POST"])
def apiJwtInspector():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.inspeccionarJwt(datos.get("token", ""), datos.get("secretoOClavePublica", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


def _respuestaSinCache(datos: dict) -> Response:
    """Serializa un resultado con secretos e impide que el navegador o un proxy lo guarden."""
    respuesta = jsonify(datos)
    respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


@criptografiaBp.route("/api/generar-bip39", methods=["POST"])
def apiGenerarBip39() -> Response | tuple[Response, int]:
    """Genera frases BIP39 con los parametros y la entropia enviados por el cliente."""
    datos = request.get_json(silent=True) or request.form
    aportes = {
        "usuario": datos.get("entropiaExtra", ""),
        "navegador": datos.get("entropiaNavegador", ""),
        "movimiento": datos.get("entropiaMovimiento", ""),
    }
    try:
        return _respuestaSinCache(bip39.generarFrases(
            datos.get("numeroPalabras", 12),
            datos.get("cantidad", 1),
            datos.get("idioma", bip39.IDIOMA_POR_DEFECTO),
            aportes,
            datos.get("passphrase", ""),
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/leer-puntos-bip39", methods=["POST"])
def apiLeerPuntosBip39() -> Response | tuple[Response, int]:
    """Traduce los numeros de palabra de una rejilla de puntos a su frase BIP39."""
    datos = request.get_json(silent=True) or request.form
    try:
        return _respuestaSinCache(bip39.leerPuntos(datos.get("numeros", ""), datos.get("idioma", bip39.IDIOMA_POR_DEFECTO)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


# Fuera de /api/ a proposito: el diccionario es publico, no ejecuta ninguna herramienta y el
# lector lo necesita para traducir los puntos al vuelo sin gastar cupo del limitador
@criptografiaBp.route("/bip39-palabras/<idioma>")
def palabrasBip39(idioma: str) -> Response | tuple[Response, int]:
    """Devuelve el diccionario BIP39 de un idioma."""
    try:
        return jsonify({"idioma": idioma, "palabras": bip39.obtenerPalabras(idioma)})
    except ValueError as error:
        return jsonify({"error": str(error)}), 404


@criptografiaBp.route("/api/generar-certificado", methods=["POST"])
def apiGenerarCertificado():
    datos = request.get_json(silent=True) or request.form
    try:
        return jsonify(logic.generarCertificadoAutofirmado(datos.get("nombreComun", ""), datos.get("diasValidez", 365), datos.get("tamanoClave", 2048)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
