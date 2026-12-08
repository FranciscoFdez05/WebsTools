from flask import Blueprint, Response, jsonify, redirect, render_template, request, url_for

from entrada import leerDatos

from . import logic

utilidadesBp = Blueprint("utilidades", __name__, url_prefix="/utilidades")

# herramientas que vivian aqui y pasaron a la categoria Descargas: sus URLs antiguas redirigen
# para no romper marcadores, la lista de recientes ni las URLs de VLC ya copiadas
HERRAMIENTAS_MOVIDAS_A_DESCARGAS = frozenset({
    "descargador-video", "url-directa-video", "internet-downloader", "descargador-paginas-web",
})

TOOLS = {
    "timestamp-fecha": {
        "nombre": "Conversor Timestamp <-> Fecha",
        "descripcion": "Convierte un timestamp Unix a fecha ISO 8601 y viceversa",
        "detalle": "Convierte un timestamp Unix en una fecha legible ISO 8601 y una fecha en su timestamp.",
        "casosUso": [
            "Interpretar marcas de tiempo de logs",
            "Depurar campos de fecha en bases de datos o APIs",
            "Calcular el timestamp de una fecha concreta",
        ],
        "icono": '<rect x="3" y="5" width="13" height="13" rx="1.5"/><path d="M3 9h13M7 3v4M12 3v4"/><circle cx="17" cy="17" r="4"/><path d="M17 15v2l1.5 1"/>',
        "campos": [
            {"nombre": "timestampUnix", "tipo": "text", "etiqueta": "Timestamp Unix (segundos)"},
            {"nombre": "fechaIso", "tipo": "text", "etiqueta": "Fecha ISO 8601 (ej. 2026-07-29T12:00:00)"},
        ],
    },
    "unix-time": {
        "nombre": "Conversor Unix Time",
        "descripcion": "Convierte entre segundos y milisegundos Unix; en blanco usa la hora actual",
        "detalle": "Convierte entre segundos y milisegundos Unix. Si lo dejas en blanco, usa la hora actual.",
        "casosUso": [
            "Pasar timestamps de JavaScript (ms) a segundos",
            "Obtener la hora actual en formato Unix",
            "Corregir fechas desfasadas por mezclar unidades",
        ],
        "icono": '<circle cx="12" cy="13" r="8"/><path d="M10 2h4M12 2v3M12 13l3-3M19 6l1.5-1.5"/>',
        "campos": [
            {"nombre": "valor", "tipo": "text", "etiqueta": "Valor (vacio = ahora)"},
            {"nombre": "unidad", "tipo": "select", "etiqueta": "Unidad del valor", "opciones": ["segundos", "milisegundos"]},
        ],
    },
    "conversor-unidades": {
        "nombre": "Conversor de Unidades",
        "descripcion": "Convierte valores entre unidades de longitud, peso, datos o temperatura",
        "detalle": "Convierte valores entre unidades de longitud, peso, almacenamiento de datos y temperatura.",
        "casosUso": [
            "Pasar de pulgadas a centimetros",
            "Convertir GB a GiB al dimensionar discos",
            "Cambiar de grados Celsius a Fahrenheit",
        ],
        "icono": '<path d="M3 17L17 3l4 4L7 21z"/><path d="M7 13l2 2M10 10l2 2M13 7l2 2"/>',
        "campos": [
            {"nombre": "categoria", "tipo": "select", "etiqueta": "Categoria", "opciones": ["longitud", "peso", "datos", "temperatura"]},
            {"nombre": "valor", "tipo": "text", "etiqueta": "Valor"},
            {"nombre": "unidadOrigen", "tipo": "text", "etiqueta": "Unidad origen (ej. km, kg, gb, c)"},
            {"nombre": "unidadDestino", "tipo": "text", "etiqueta": "Unidad destino (ej. mi, lb, mb, f)"},
        ],
    },
    "generador-clave-api": {
        "nombre": "Generador de Claves API",
        "descripcion": "Genera una clave API aleatoria criptograficamente segura",
        "detalle": "Genera una clave API aleatoria con un generador criptograficamente seguro, lista para usar como secreto.",
        "casosUso": [
            "Crear el token de un servicio propio",
            "Generar el SECRET_KEY de una aplicacion web",
            "Rotar credenciales comprometidas",
        ],
        "icono": '<circle cx="7" cy="12" r="3.5"/><path d="M10.5 12H21M18 12v3M15 12v2"/><path d="M13 6.5h8M13 18h5"/>',
        "campos": [
            {"nombre": "longitudBytes", "tipo": "text", "etiqueta": "Longitud en bytes (8-128, por defecto 32)"},
            {"nombre": "formato", "tipo": "select", "etiqueta": "Formato", "opciones": list(logic.FORMATOS_CLAVE_API)},
        ],
    },
    "qr-generator": {
        "nombre": "QR Generator",
        "descripcion": "Genera un codigo QR a partir de un texto o URL y lo descarga como PNG",
        "detalle": "Genera un codigo QR con el texto o la URL que indiques y lo descarga como PNG.",
        "casosUso": [
            "Compartir la URL de una web en un cartel",
            "Pasar un texto largo al movil",
            "Etiquetar equipos o inventario",
        ],
        "icono": '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><path d="M14 14h3v3M21 14v.01M17 21h4v-4M14 21v.01M5.5 5.5h2v2h-2zM16.5 5.5h2v2h-2zM5.5 16.5h2v2h-2z"/>',
        "campos": [{"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto o URL"}],
    },
    "qr-reader": {
        "nombre": "QR Reader",
        "descripcion": "Lee el contenido de uno o varios codigos QR en una imagen",
        "detalle": "Lee el contenido de todos los codigos QR que aparecen en una imagen.",
        "casosUso": [
            "Ver a donde lleva un QR antes de abrirlo en el movil",
            "Extraer texto de capturas que contienen QR",
            "Analizar QR sospechosos (quishing)",
        ],
        "icono": '<path d="M3 8V5a2 2 0 0 1 2-2h3M16 3h3a2 2 0 0 1 2 2v3M21 16v3a2 2 0 0 1-2 2h-3M8 21H5a2 2 0 0 1-2-2v-3"/><path d="M7 7h3v3H7zM14 7h3v3h-3zM7 14h3v3H7zM14 14h3v3h-3z"/><path d="M2 12h20"/>',
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Imagen con codigo QR"}],
    },
    "lorem-ipsum": {
        "nombre": "Generador de Lorem Ipsum",
        "descripcion": "Genera parrafos de texto de relleno Lorem Ipsum",
        "detalle": "Genera los parrafos de texto de relleno Lorem Ipsum que necesites.",
        "casosUso": [
            "Maquetar una web antes de tener los textos",
            "Rellenar prototipos y disenos",
            "Datos de prueba para formularios o bases de datos",
        ],
        "icono": '<path d="M13 4v16M17 4v16M19 4H9.5a4 4 0 0 0 0 8H13"/>',
        "campos": [
            {"nombre": "numParrafos", "tipo": "text", "etiqueta": "Numero de parrafos (1-20)"},
            {"nombre": "numFrasesPorParrafo", "tipo": "text", "etiqueta": "Frases por parrafo (1-20)"},
        ],
    },
    "nombres-aleatorios": {
        "nombre": "Generador de Nombres Aleatorios",
        "descripcion": "Genera nombres y apellidos aleatorios",
        "detalle": "Genera nombres y apellidos ficticios aleatorios.",
        "casosUso": [
            "Datos de prueba para bases de datos",
            "Personajes o usuarios de ejemplo en demos",
            "Anonimizar capturas de pantalla",
        ],
        "icono": '<circle cx="8" cy="8" r="3"/><path d="M3 19c0-2.8 2.2-5 5-5s5 2.2 5 5"/><path d="M14 8h2.5l3.5 8H22M14 16h2.5L20 8h2"/>',
        "campos": [
            {"nombre": "cantidad", "tipo": "text", "etiqueta": "Cantidad (1-50)"},
            {"nombre": "genero", "tipo": "select", "etiqueta": "Genero", "opciones": ["aleatorio", "masculino", "femenino"]},
        ],
    },
    "generador-user-agent": {
        "nombre": "Generador de User-Agent",
        "descripcion": "Devuelve un User-Agent real de una lista curada por navegador",
        "detalle": "Devuelve un User-Agent real de una lista seleccionada por navegador.",
        "casosUso": [
            "Probar como responde una web a distintos navegadores",
            "Configurar scripts de scraping o pruebas",
            "Simular visitas desde movil o escritorio",
        ],
        "icono": '<rect x="2" y="3" width="20" height="13" rx="2"/><path d="M8 21h8M12 16v5"/><circle cx="12" cy="8" r="2"/><path d="M8.5 13.5c.6-1.3 1.9-2 3.5-2s2.9.7 3.5 2"/>',
        "campos": [
            {"nombre": "navegador", "tipo": "select", "etiqueta": "Navegador", "opciones": ["aleatorio", "chrome", "firefox", "safari", "edge"]},
        ],
    },
    "probador-api": {
        "nombre": "Probador de API",
        "descripcion": "Comprueba si una clave API es valida enviandola a un endpoint y muestra la respuesta",
        "detalle": "Envia una clave API a un endpoint y muestra el codigo de estado y la respuesta, para saber si la clave es valida.",
        "casosUso": [
            "Comprobar si una clave API sigue activa",
            "Verificar que una clave filtrada se ha revocado",
            "Depurar errores de autenticacion",
        ],
        "icono": '<path d="M9 2v5M15 2v5M6 7h12v4a6 6 0 0 1-12 0z"/><path d="M12 17v5"/>',
        "campos": [
            {"nombre": "url", "tipo": "text", "etiqueta": "URL del endpoint (ej. https://api.example.com/v1/me)"},
            {"nombre": "claveApi", "tipo": "text", "etiqueta": "Clave API"},
            {"nombre": "claveSecreta", "tipo": "text", "etiqueta": "Clave secreta (opcional, si el API la requiere)"},
            {
                "nombre": "ubicacionClave",
                "tipo": "select",
                "etiqueta": "Donde enviar la clave",
                "opciones": list(logic.UBICACIONES_CLAVE_API),
            },
            {"nombre": "metodo", "tipo": "select", "etiqueta": "Metodo HTTP", "opciones": list(logic.METODOS_PROBADOR_API)},
        ],
    },
}


@utilidadesBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="utilidades", categoriaNombre="Utilidades", tools=TOOLS)


@utilidadesBp.route("/<toolSlug>")
def herramienta(toolSlug):
    if toolSlug in HERRAMIENTAS_MOVIDAS_A_DESCARGAS:
        return redirect(url_for("descargas.herramienta", toolSlug=toolSlug), 301)
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="utilidades", categoriaNombre="Utilidades", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="utilidades", toolSlug=toolSlug, tool=tool)


@utilidadesBp.route("/vlc")
def streamVlcAntiguo():
    """Redirige la URL de VLC anterior a la categoria Descargas conservando url y calidad."""
    return redirect(url_for("descargas.streamVlc", **request.args), 301)


@utilidadesBp.route("/api/timestamp-fecha", methods=["POST"])
def apiTimestampFecha():
    datos = leerDatos()
    try:
        if datos.get("timestampUnix"):
            return jsonify(logic.timestampAFecha(datos.get("timestampUnix")))
        if datos.get("fechaIso"):
            return jsonify(logic.fechaATimestamp(datos.get("fechaIso")))
        return jsonify({"error": "Indica un timestamp o una fecha ISO 8601"}), 400
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/unix-time", methods=["POST"])
def apiUnixTime():
    datos = leerDatos()
    try:
        return jsonify(logic.convertirUnixTime(datos.get("valor"), datos.get("unidad", "segundos")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/conversor-unidades", methods=["POST"])
def apiConversorUnidades():
    datos = leerDatos()
    try:
        return jsonify(logic.convertirUnidades(
            datos.get("categoria", ""), datos.get("valor", ""), datos.get("unidadOrigen", ""), datos.get("unidadDestino", "")
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/generador-clave-api", methods=["POST"])
def apiGeneradorClaveApi():
    datos = leerDatos()
    try:
        return jsonify(logic.generarClaveApi(datos.get("longitudBytes") or 32, datos.get("formato", "hex")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/qr-generator", methods=["POST"])
def apiQrGenerator():
    datos = leerDatos()
    try:
        imagenPng = logic.generarQr(datos.get("texto", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return Response(imagenPng, mimetype="image/png", headers={"Content-Disposition": 'attachment; filename="qr.png"'})


@utilidadesBp.route("/api/qr-reader", methods=["POST"])
def apiQrReader():
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        return jsonify(logic.leerQr(archivo.read()))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/lorem-ipsum", methods=["POST"])
def apiLoremIpsum():
    datos = leerDatos()
    try:
        return jsonify(logic.generarLoremIpsum(datos.get("numParrafos", 3), datos.get("numFrasesPorParrafo", 5)))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/nombres-aleatorios", methods=["POST"])
def apiNombresAleatorios():
    datos = leerDatos()
    try:
        return jsonify(logic.generarNombresAleatorios(datos.get("cantidad", 5), datos.get("genero", "aleatorio")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/generador-user-agent", methods=["POST"])
def apiGeneradorUserAgent():
    datos = leerDatos()
    try:
        return jsonify(logic.generarUserAgent(datos.get("navegador", "aleatorio")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@utilidadesBp.route("/api/probador-api", methods=["POST"])
def apiProbadorApi():
    datos = leerDatos()
    try:
        return jsonify(logic.probarApi(
            datos.get("url", ""),
            datos.get("claveApi", ""),
            datos.get("claveSecreta"),
            datos.get("ubicacionClave", logic.UBICACIONES_CLAVE_API[0]),
            datos.get("metodo", "GET"),
        ))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
