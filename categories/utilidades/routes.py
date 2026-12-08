import hmac
import ipaddress
import urllib.parse

from flask import Blueprint, Response, jsonify, render_template, request, url_for

from config import Config
from entrada import leerDatos

from . import logic
from . import streams_vlc

utilidadesBp = Blueprint("utilidades", __name__, url_prefix="/utilidades")

TOOLS = {
    "timestamp-fecha": {
        "nombre": "Conversor Timestamp <-> Fecha",
        "descripcion": "Convierte un timestamp Unix a fecha ISO 8601 y viceversa",
        "campos": [
            {"nombre": "timestampUnix", "tipo": "text", "etiqueta": "Timestamp Unix (segundos)"},
            {"nombre": "fechaIso", "tipo": "text", "etiqueta": "Fecha ISO 8601 (ej. 2026-07-29T12:00:00)"},
        ],
    },
    "unix-time": {
        "nombre": "Conversor Unix Time",
        "descripcion": "Convierte entre segundos y milisegundos Unix; en blanco usa la hora actual",
        "campos": [
            {"nombre": "valor", "tipo": "text", "etiqueta": "Valor (vacio = ahora)"},
            {"nombre": "unidad", "tipo": "select", "etiqueta": "Unidad del valor", "opciones": ["segundos", "milisegundos"]},
        ],
    },
    "conversor-unidades": {
        "nombre": "Conversor de Unidades",
        "descripcion": "Convierte valores entre unidades de longitud, peso, datos o temperatura",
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
        "campos": [
            {"nombre": "longitudBytes", "tipo": "text", "etiqueta": "Longitud en bytes (8-128, por defecto 32)"},
            {"nombre": "formato", "tipo": "select", "etiqueta": "Formato", "opciones": list(logic.FORMATOS_CLAVE_API)},
        ],
    },
    "internet-downloader": {
        "nombre": "Internet Downloader",
        "descripcion": "Descarga un archivo desde una URL publica (solo http/https, IPs privadas bloqueadas)",
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "URL (http:// o https://)"}],
    },
    "qr-generator": {
        "nombre": "QR Generator",
        "descripcion": "Genera un codigo QR a partir de un texto o URL y lo descarga como PNG",
        "campos": [{"nombre": "texto", "tipo": "textarea", "etiqueta": "Texto o URL"}],
    },
    "qr-reader": {
        "nombre": "QR Reader",
        "descripcion": "Lee el contenido de uno o varios codigos QR en una imagen",
        "campos": [{"nombre": "archivo", "tipo": "file", "etiqueta": "Imagen con codigo QR"}],
    },
    "lorem-ipsum": {
        "nombre": "Generador de Lorem Ipsum",
        "descripcion": "Genera parrafos de texto de relleno Lorem Ipsum",
        "campos": [
            {"nombre": "numParrafos", "tipo": "text", "etiqueta": "Numero de parrafos (1-20)"},
            {"nombre": "numFrasesPorParrafo", "tipo": "text", "etiqueta": "Frases por parrafo (1-20)"},
        ],
    },
    "nombres-aleatorios": {
        "nombre": "Generador de Nombres Aleatorios",
        "descripcion": "Genera nombres y apellidos aleatorios",
        "campos": [
            {"nombre": "cantidad", "tipo": "text", "etiqueta": "Cantidad (1-50)"},
            {"nombre": "genero", "tipo": "select", "etiqueta": "Genero", "opciones": ["aleatorio", "masculino", "femenino"]},
        ],
    },
    "generador-user-agent": {
        "nombre": "Generador de User-Agent",
        "descripcion": "Devuelve un User-Agent real de una lista curada por navegador",
        "campos": [
            {"nombre": "navegador", "tipo": "select", "etiqueta": "Navegador", "opciones": ["aleatorio", "chrome", "firefox", "safari", "edge"]},
        ],
    },
    "descargador-video": {
        "nombre": "Descargador de Video/Audio",
        "descripcion": "Descarga video (MP4) o audio (MP3) desde YouTube, Twitter/X, TikTok y otras webs compatibles",
        "campos": [
            {"nombre": "url", "tipo": "text", "etiqueta": "URL del video"},
            {"nombre": "formato", "tipo": "select", "etiqueta": "Formato", "opciones": list(logic.FORMATOS_DESCARGA_PERMITIDOS)},
            {
                "nombre": "calidad",
                "tipo": "select",
                "etiqueta": "Calidad (video: resolucion, audio: bitrate)",
                "opciones": list(logic.CALIDADES_VIDEO_DESCARGA) + list(logic.CALIDADES_AUDIO_DESCARGA),
            },
        ],
    },
    "url-directa-video": {
        "nombre": "URL Directa de Video (VLC)",
        "descripcion": "Da una URL de WebsTools que emite el video con audio para abrirla en VLC (Medio > Abrir ubicacion de red), sin descargar el archivo",
        "campos": [
            {"nombre": "url", "tipo": "text", "etiqueta": "URL del video"},
            {
                "nombre": "calidad",
                "tipo": "select",
                "etiqueta": "Calidad (resolucion maxima)",
                "opciones": list(logic.CALIDADES_VIDEO_DESCARGA),
            },
        ],
    },
    "descargador-paginas-web": {
        "nombre": "Descargador de Paginas Web",
        "descripcion": "Descarga una pagina con wget (en segundo plano) y la entrega en un ZIP listo para ver sin conexion",
        "campos": [
            {"nombre": "url", "tipo": "text", "etiqueta": "URL de la pagina (ej. https://ejemplo.com)"},
            {
                "nombre": "modo",
                "tipo": "select",
                "etiqueta": "Modo (pagina: solo esta URL y sus recursos. sitio: enlaces del mismo dominio, hasta 2 niveles)",
                "opciones": list(logic.MODOS_DESCARGA_WEB),
            },
        ],
    },
    "probador-api": {
        "nombre": "Probador de API",
        "descripcion": "Comprueba si una clave API es valida enviandola a un endpoint y muestra la respuesta",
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
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="utilidades", categoriaNombre="Utilidades", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="utilidades", toolSlug=toolSlug, tool=tool)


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


@utilidadesBp.route("/api/internet-downloader", methods=["POST"])
def apiInternetDownloader():
    datos = leerDatos()
    try:
        resultado = logic.descargarUrlSegura(datos.get("url", ""))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    rutaUrl = urllib.parse.urlparse(resultado["urlFinal"]).path
    nombreArchivo = urllib.parse.unquote(rutaUrl.rsplit("/", 1)[-1]) or "descarga"
    # las cabeceras HTTP son latin-1: el nombre real viaja en filename* (RFC 6266) y el
    # filename ASCII es solo el respaldo, sin comillas ni saltos de linea que rompan la cabecera
    nombreAscii = "".join(c if c.isascii() and (c.isalnum() or c in "._-") else "_" for c in nombreArchivo)
    return Response(
        resultado["contenido"],
        mimetype=resultado["tipoContenido"] or "application/octet-stream",
        headers={
            "Content-Disposition": f"attachment; filename=\"{nombreAscii}\"; filename*=UTF-8''{urllib.parse.quote(nombreArchivo)}"
        },
    )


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


@utilidadesBp.route("/api/url-directa-video", methods=["POST"])
def apiUrlDirectaVideo():
    datos = leerDatos()
    try:
        resultado = logic.obtenerUrlDirecta(datos.get("url", ""), datos.get("calidad", "mejor"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    # ruta relativa: el navegador le pone delante su propio origen, que es el que VLC alcanza
    resultado["urlVlc"] = url_for("utilidades.streamVlc", url=datos.get("url", ""), calidad=resultado["calidad"])
    return jsonify(resultado)


def _ipCliente() -> str:
    # misma regla que app._obtenerIpCliente; no se importa de app para no crear un ciclo
    forwardedFor = request.headers.get("X-Forwarded-For", "") if Config.confiarXForwardedFor else ""
    return forwardedFor.split(",")[-1].strip() or request.remote_addr or ""


def _puedeGestionarStream(ipStream: str) -> bool:
    """Indica si quien hace la peticion puede finalizar un stream.

    Puede su propio equipo, el propio servidor y quien tenga la contrasena de Ajustes (el
    reproductor puede ser una tele y el panel abrirse desde el movil).

    Args:
        ipStream: IP registrada del stream.

    Returns:
        True si se permite.
    """
    if _ipCliente() == ipStream:
        return True
    try:
        if ipaddress.ip_address(request.remote_addr or "").is_loopback and not request.headers.get("X-Forwarded-For"):
            return True
    except ValueError:
        pass
    passwordEnviada = getattr(request.authorization, "password", None) or ""
    return bool(Config.ajustesPassword) and hmac.compare_digest(passwordEnviada, Config.ajustesPassword)


# Fuera de /api/ a proposito: la abre VLC, no la pagina, y un error JSON no le sirve de nada.
# Lleva limite propio (ver app.VISTAS_LIMITADAS_FUERA_DE_API), ademas de maxStreamsVlc
@utilidadesBp.route("/vlc")
def streamVlc():
    """Emite el video con audio en Matroska para abrirlo en VLC como ubicacion de red."""
    calidad = logic.normalizarCalidadStream(request.args.get("calidad"))
    try:
        streams_vlc.gestorStreamsVlc.comprobarHueco()
        info = logic.extraerInfoVideo(request.args.get("url", ""), calidad)
        stream = streams_vlc.gestorStreamsVlc.iniciar(info.get("title", ""), calidad, _ipCliente(), logic.formatosDeInfo(info))
    except streams_vlc.LimiteStreamsError as error:
        return Response(str(error), 503, mimetype="text/plain")
    except ValueError as error:
        return Response(str(error), 400, mimetype="text/plain")

    respuesta = Response(streams_vlc.gestorStreamsVlc.leer(stream), mimetype="video/x-matroska")
    # se ejecuta tambien si VLC corta la conexion: asi no quedan ffmpeg huerfanos
    respuesta.call_on_close(lambda: streams_vlc.gestorStreamsVlc.finalizar(stream.id))
    return respuesta


# Tambien fuera de /api/: el panel lo consulta cada pocos segundos y gastaria el cupo del limitador
@utilidadesBp.route("/streams-vlc")
def listarStreamsVlc():
    """Lista los streams de VLC en curso, sin la IP de cada cliente.

    La IP de los demas equipos no se publica: solo si el stream es de quien pregunta.
    """
    ipPropia = _ipCliente()
    streams = [
        {**{clave: valor for clave, valor in resumen.items() if clave != "ipCliente"}, "propio": resumen["ipCliente"] == ipPropia}
        for resumen in streams_vlc.gestorStreamsVlc.listar()
    ]
    return jsonify({"maxStreams": streams_vlc.gestorStreamsVlc.maxStreams, "streams": streams})


@utilidadesBp.route("/api/streams-vlc/<idStream>/finalizar", methods=["POST"])
def apiFinalizarStreamVlc(idStream: str):
    """Detiene un stream de VLC desde el panel."""
    ipStream = streams_vlc.gestorStreamsVlc.ipDe(idStream)
    if ipStream is not None and not _puedeGestionarStream(ipStream):
        return jsonify({"error": "Ese stream es de otro equipo: solo lo puede finalizar ese equipo o el administrador"}), 403
    if not streams_vlc.gestorStreamsVlc.finalizar(idStream):
        return jsonify({"error": "Ese stream ya no esta en curso"}), 404
    return jsonify({"finalizado": idStream})


@utilidadesBp.route("/api/descargador-video", methods=["POST"])
def apiDescargadorVideo():
    datos = leerDatos()
    try:
        resultado = logic.descargarMedia(datos.get("url", ""), datos.get("formato", "mp4"), datos.get("calidad", "mejor"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return Response(
        resultado["contenido"],
        mimetype=resultado["tipoContenido"],
        headers={"Content-Disposition": f'attachment; filename="{resultado["nombreArchivo"]}"'},
    )


@utilidadesBp.route("/api/descargador-paginas-web", methods=["POST"])
def apiDescargadorPaginasWeb():
    datos = leerDatos()
    try:
        resultado = logic.descargarPaginaWeb(datos.get("url", ""), datos.get("modo", "pagina"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return Response(
        resultado["contenido"],
        mimetype=resultado["tipoContenido"],
        headers={"Content-Disposition": f'attachment; filename="{resultado["nombreArchivo"]}"'},
    )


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
