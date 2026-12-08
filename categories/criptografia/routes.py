from flask import Blueprint, Response, jsonify, render_template

from entrada import leerDatos

from . import bip39, logic

criptografiaBp = Blueprint("criptografia", __name__, url_prefix="/criptografia")

TOOLS = {
    "generar-rsa": {
        "nombre": "Generar Claves RSA",
        "descripcion": "Genera un par de claves RSA (privada y publica) en formato PEM",
        "detalle": "Genera un par de claves RSA: la privada, que debes guardar en secreto, y la publica, que puedes compartir. Ambas en formato PEM.",
        "casosUso": [
            "Obtener claves para Cifrar y Descifrar RSA",
            "Crear claves para firmar tokens o mensajes",
            "Montar entornos de prueba de criptografia asimetrica",
        ],
        "icono": '<circle cx="7" cy="6.5" r="3.5"/><path d="M7 10v11M7 15h2.5M7 18h2"/><circle cx="17" cy="6.5" r="3.5"/><path d="M17 10v11M17 15h-2.5M17 18h-2"/>',
        "campos": [{"nombre": "tamano", "tipo": "select", "etiqueta": "Tamano de clave (bits)", "opciones": list(logic.TAMANOS_RSA)}],
    },
    "generar-aes": {
        "nombre": "Generar Clave AES",
        "descripcion": "Genera una clave AES aleatoria en Base64 y Hex",
        "detalle": "Genera una clave AES aleatoria con un generador criptograficamente seguro y la muestra en Base64 y en hexadecimal.",
        "casosUso": [
            "Obtener la clave para Cifrar AES-GCM",
            "Crear la clave de cifrado de una aplicacion",
            "Rotar claves simetricas",
        ],
        "icono": '<circle cx="7.5" cy="15.5" r="4"/><path d="M10.3 12.7L18 5M15 8l2 2M13 10l1.5 1.5"/><path d="M19 13v5M16.5 15.5h5"/>',
        "campos": [{"nombre": "tamano", "tipo": "select", "etiqueta": "Tamano de clave (bits)", "opciones": list(logic.TAMANOS_AES)}],
    },
    "aes-cifrar": {
        "nombre": "Cifrar AES-GCM",
        "descripcion": "Cifra un texto con AES en modo GCM usando una clave Base64",
        "detalle": "Cifra un texto con AES-GCM usando una clave en Base64. Ademas de ocultar el contenido, GCM anade una etiqueta que detecta cualquier modificacion.",
        "casosUso": [
            "Proteger un secreto antes de guardarlo o enviarlo",
            "Probar el cifrado simetrico de tu propia aplicacion",
            "Generar datos cifrados de ejemplo",
        ],
        "icono": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><path d="M8.5 14.5h2.5V17H8.5zM13 14.5h2.5V17H13z"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "claveBase64", "tipo": "text", "etiqueta": "Clave AES (Base64)"},
        ],
    },
    "aes-descifrar": {
        "nombre": "Descifrar AES-GCM",
        "descripcion": "Descifra un texto cifrado con AES-GCM",
        "detalle": "Descifra un texto cifrado con AES-GCM con la misma clave. Si la clave es incorrecta o el texto se ha alterado, la verificacion falla en lugar de devolver basura.",
        "casosUso": [
            "Recuperar un secreto cifrado con Cifrar AES-GCM",
            "Comprobar que una clave AES es la correcta",
            "Depurar datos cifrados por otra aplicacion compatible",
        ],
        "icono": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.7"/><path d="M8.5 14.5h2.5V17H8.5zM13 14.5h2.5V17H13z"/>',
        "campos": [
            {"nombre": "claveBase64", "tipo": "text", "etiqueta": "Clave AES (Base64)"},
            {"nombre": "nonceBase64", "tipo": "text", "etiqueta": "Nonce (Base64)"},
            {"nombre": "textoCifradoBase64", "tipo": "textarea", "etiqueta": "Texto cifrado (Base64)"},
        ],
    },
    "rsa-cifrar": {
        "nombre": "Cifrar RSA",
        "descripcion": "Cifra un texto con una clave publica RSA (OAEP-SHA256)",
        "detalle": "Cifra un texto corto con la clave publica RSA del destinatario (OAEP-SHA256): solo quien tenga la clave privada podra leerlo.",
        "casosUso": [
            "Enviar una contrasena o clave a alguien de forma segura",
            "Probar un par de claves RSA recien generado",
            "Cifrar una clave simetrica para compartirla",
        ],
        "icono": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/><circle cx="12" cy="15" r="1.4"/><path d="M12 16.4V18"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "clavePublicaPem", "tipo": "textarea", "etiqueta": "Clave publica RSA (PEM)"},
        ],
    },
    "rsa-descifrar": {
        "nombre": "Descifrar RSA",
        "descripcion": "Descifra un texto con una clave privada RSA (OAEP-SHA256)",
        "detalle": "Descifra con tu clave privada RSA un texto que se cifro con tu clave publica (OAEP-SHA256).",
        "casosUso": [
            "Leer un secreto que te han enviado cifrado",
            "Verificar que la clave privada corresponde a la publica",
            "Depurar intercambios de claves en un desarrollo",
        ],
        "icono": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 7.6-1.7"/><circle cx="12" cy="15" r="1.4"/><path d="M12 16.4V18"/>',
        "campos": [
            {"nombre": "textoCifradoBase64", "tipo": "textarea", "etiqueta": "Texto cifrado (Base64)"},
            {"nombre": "clavePrivadaPem", "tipo": "textarea", "etiqueta": "Clave privada RSA (PEM)"},
        ],
    },
    "generar-hmac": {
        "nombre": "Generar HMAC",
        "descripcion": "Calcula el HMAC de un texto con una clave secreta",
        "detalle": "Calcula el HMAC de un mensaje con una clave secreta: una firma que demuestra que el mensaje no se ha alterado y que lo genero quien conoce la clave.",
        "casosUso": [
            "Firmar o verificar webhooks (GitHub, Stripe y similares)",
            "Depurar la autenticacion de una API que firma peticiones",
            "Comprobar la integridad de un mensaje",
        ],
        "icono": '<path d="M4 5h12M4 9h9M4 13h6"/><circle cx="14" cy="17" r="3"/><path d="M17 17h5M20 17v2.5"/>',
        "campos": [
            {"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto"},
            {"nombre": "claveSecreta", "tipo": "text", "etiqueta": "Clave secreta"},
            {"nombre": "algoritmo", "tipo": "select", "etiqueta": "Algoritmo", "opciones": list(logic.ALGORITMOS_HMAC)},
        ],
    },
    "jwt-inspector": {
        "nombre": "JWT Inspector",
        "descripcion": "Decodifica un token JWT y valida su firma si se aporta la clave o secreto",
        "detalle": "Decodifica la cabecera y el cuerpo de un token JWT y, si aportas el secreto (HS256/384/512) o la clave publica (RS256/384/512), verifica su firma.",
        "casosUso": [
            "Depurar la autenticacion de una API",
            "Comprobar si un token ha sido manipulado",
            "Revisar los permisos y el campo exp de un token",
        ],
        "icono": '<rect x="2" y="5" width="5.5" height="7" rx="1"/><rect x="9.25" y="5" width="5.5" height="7" rx="1"/><rect x="16.5" y="5" width="5.5" height="7" rx="1"/><path d="M8 17l3 3 5-5"/>',
        "campos": [
            {"nombre": "token", "tipo": "textarea", "etiqueta": "Token JWT"},
            {"nombre": "secretoOClavePublica", "tipo": "textarea", "etiqueta": "Secreto HMAC o clave publica RSA (opcional)"},
        ],
    },
    "generar-bip39": {
        "nombre": "Generador de Frases BIP39",
        "descripcion": "Genera frases BIP39 con entropia adicional, sus puntos, semilla, contrasena y clave",
        "detalle": "Genera una frase semilla BIP39 mezclando la aleatoriedad del sistema con entropia que aportas tu, y muestra los puntos de cada palabra, la semilla, la contrasena y la clave derivadas.",
        "casosUso": [
            "Crear la semilla de un monedero de criptomonedas",
            "Generar una frase de respaldo para una copia en papel o metal",
            "Estudiar como se deriva una semilla BIP39",
        ],
        "icono": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M6 8.5h4.5M13.5 8.5H18M6 12h4.5M13.5 12H18M6 15.5h4.5M13.5 15.5H18"/>',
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
        "detalle": "Reconstruye una frase BIP39 a partir de los puntos marcados de cada palabra y comprueba si la frase resultante es valida (checksum correcto).",
        "casosUso": [
            "Recuperar una semilla guardada en una placa de puntos",
            "Verificar una copia de seguridad en metal",
            "Comprobar que no hay errores al transcribir una frase",
        ],
        "icono": '<rect x="3" y="4" width="18" height="16" rx="2"/><g fill="currentColor" stroke="none"><circle cx="7" cy="8.5" r="1.2"/><circle cx="15" cy="8.5" r="1.2"/><circle cx="11" cy="12" r="1.2"/><circle cx="17" cy="12" r="1.2"/><circle cx="7" cy="15.5" r="1.2"/><circle cx="13" cy="15.5" r="1.2"/></g><circle cx="11" cy="8.5" r="1.2"/><circle cx="7" cy="12" r="1.2"/><circle cx="17" cy="15.5" r="1.2"/>',
        "campos": [
            {"nombre": "numeroPalabras", "tipo": "select", "etiqueta": "Palabras por frase", "opciones": list(bip39.PALABRAS_POR_FRASE)},
            {"nombre": "idioma", "tipo": "select", "etiqueta": "Idioma de las palabras", "opciones": list(bip39.IDIOMAS), "defecto": bip39.IDIOMA_POR_DEFECTO},
            {"nombre": "numeros", "tipo": "text", "etiqueta": "Numeros de palabra (se rellena con los puntos o se escribe a mano, de 1 a 2048)", "requerido": True},
        ],
    },
    "generar-certificado": {
        "nombre": "Generar Certificado Autofirmado",
        "descripcion": "Genera un certificado X.509 autofirmado junto con su clave privada",
        "detalle": "Crea un certificado X.509 autofirmado y su clave privada en PEM, listos para configurar HTTPS en un entorno de pruebas o en una red interna.",
        "casosUso": [
            "Activar HTTPS en un servidor de desarrollo",
            "Probar TLS en servicios de la red local",
            "Preparar certificados para laboratorios o pruebas de integracion",
        ],
        "icono": '<path d="M13 17H4.5A1.5 1.5 0 0 1 3 15.5v-10A1.5 1.5 0 0 1 4.5 4h15A1.5 1.5 0 0 1 21 5.5V10"/><path d="M7 8h7M7 11h4"/><circle cx="17.5" cy="14" r="2.8"/><path d="M15.7 16.2L15 21l2.5-1.3L20 21l-.7-4.8"/>',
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
    datos = leerDatos()
    try:
        return jsonify(logic.generarClaveRsa(datos.get("tamano", 2048)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/generar-aes", methods=["POST"])
def apiGenerarAes():
    datos = leerDatos()
    try:
        return jsonify(logic.generarClaveAes(datos.get("tamano", 256)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/aes-cifrar", methods=["POST"])
def apiAesCifrar():
    datos = leerDatos()
    try:
        return jsonify(logic.cifrarAes(datos.get("texto", ""), datos.get("claveBase64", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/aes-descifrar", methods=["POST"])
def apiAesDescifrar():
    datos = leerDatos()
    try:
        return jsonify(logic.descifrarAes(datos.get("claveBase64", ""), datos.get("nonceBase64", ""), datos.get("textoCifradoBase64", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/rsa-cifrar", methods=["POST"])
def apiRsaCifrar():
    datos = leerDatos()
    try:
        return jsonify(logic.cifrarRsa(datos.get("texto", ""), datos.get("clavePublicaPem", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/rsa-descifrar", methods=["POST"])
def apiRsaDescifrar():
    datos = leerDatos()
    try:
        return jsonify(logic.descifrarRsa(datos.get("textoCifradoBase64", ""), datos.get("clavePrivadaPem", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/generar-hmac", methods=["POST"])
def apiGenerarHmac():
    datos = leerDatos()
    try:
        return jsonify(logic.generarHmac(datos.get("texto", ""), datos.get("claveSecreta", ""), datos.get("algoritmo", "sha256")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@criptografiaBp.route("/api/jwt-inspector", methods=["POST"])
def apiJwtInspector():
    datos = leerDatos()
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
    datos = leerDatos(conservarTipos=True)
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
    datos = leerDatos(conservarTipos=True)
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
    datos = leerDatos()
    try:
        return jsonify(logic.generarCertificadoAutofirmado(datos.get("nombreComun", ""), datos.get("diasValidez", 365), datos.get("tamanoClave", 2048)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
