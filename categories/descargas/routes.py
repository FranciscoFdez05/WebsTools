"""Rutas de la categoria Descargas: video/audio, stream para VLC, archivos y paginas web."""

import ipaddress
import urllib.parse

from flask import Blueprint, Response, jsonify, render_template, request, url_for

import acceso_ajustes
from categories.utilidades import streams_vlc
from config import Config
from entrada import leerDatos

from . import logic

descargasBp = Blueprint("descargas", __name__, url_prefix="/descargas")

TOOLS = {
    "descargador-video": {
        "nombre": "Descargador de Video/Audio",
        "descripcion": "Descarga video (MP4) o audio (MP3) desde YouTube, Twitter/X, TikTok y otras webs compatibles",
        "detalle": "Descarga el video en MP4 o solo el audio en MP3 desde YouTube, Twitter/X, TikTok y otras webs compatibles.",
        "casosUso": [
            "Guardar un video para verlo sin conexion",
            "Extraer el audio de una charla o un podcast",
            "Archivar contenido como evidencia",
        ],
        "icono": '<rect x="2" y="4" width="15" height="12" rx="2"/><path d="M8 7.5v5l4-2.5z"/><path d="M20 10v10M17.5 17.5L20 20l2.5-2.5"/>',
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
        "detalle": "Te da una URL de WebsTools que emite el video con audio para abrirla en VLC (Medio > Abrir ubicacion de red), sin descargar el archivo.",
        "casosUso": [
            "Ver un video en VLC o en la TV sin descargarlo",
            "Reproducir en otro dispositivo de la red",
            "Evitar anuncios o el reproductor de la web",
        ],
        "icono": '<path d="M10 14a3.5 3.5 0 0 0 5 0l3-3a3.5 3.5 0 0 0-5-5l-1 1"/><path d="M14 10a3.5 3.5 0 0 0-5 0l-3 3a3.5 3.5 0 0 0 5 5l1-1"/><path d="M3 3v6l5-3z"/>',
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
    "internet-downloader": {
        "nombre": "Internet Downloader",
        "descripcion": "Descarga un archivo desde una URL publica (solo http/https, IPs privadas bloqueadas)",
        "detalle": "Descarga un archivo desde una URL publica a traves del servidor. Solo admite http y https y bloquea las IPs privadas.",
        "casosUso": [
            "Bajar un archivo grande a traves del servidor",
            "Descargar desde una red con restricciones",
            "Guardar un archivo publico sin abrirlo en el navegador",
        ],
        "icono": '<path d="M7 17a4.5 4.5 0 0 1-.5-9A6 6 0 0 1 18 9a4 4 0 0 1-.5 8"/><path d="M12 11v10M9 18l3 3 3-3"/>',
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "URL (http:// o https://)"}],
    },
    "descargador-paginas-web": {
        "nombre": "Descargador de Paginas Web",
        "descripcion": "Descarga una pagina con wget (en segundo plano) y la entrega en un ZIP listo para ver sin conexion",
        "detalle": "Descarga una pagina con wget en segundo plano, con sus recursos, y te la entrega en un ZIP que se puede abrir sin conexion.",
        "casosUso": [
            "Guardar una pagina antes de que desaparezca",
            "Conservar evidencias de una web",
            "Consultar documentacion sin conexion",
        ],
        "icono": '<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2 2 2 12 0 14M10 3c-2 2-2 12 0 14"/><path d="M19 13v8M16.5 18.5L19 21l2.5-2.5"/>',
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
}


@descargasBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="descargas", categoriaNombre="Descargas", tools=TOOLS)


@descargasBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="descargas", categoriaNombre="Descargas", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="descargas", toolSlug=toolSlug, tool=tool)


@descargasBp.route("/api/internet-downloader", methods=["POST"])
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


@descargasBp.route("/api/url-directa-video", methods=["POST"])
def apiUrlDirectaVideo():
    datos = leerDatos()
    try:
        resultado = logic.obtenerUrlDirecta(datos.get("url", ""), datos.get("calidad", "mejor"))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    # ruta relativa: el navegador le pone delante su propio origen, que es el que VLC alcanza
    resultado["urlVlc"] = url_for("descargas.streamVlc", url=datos.get("url", ""), calidad=resultado["calidad"])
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
    return acceso_ajustes.peticionAutenticada()


# Fuera de /api/ a proposito: la abre VLC, no la pagina, y un error JSON no le sirve de nada.
# Lleva limite propio (ver app.VISTAS_LIMITADAS_FUERA_DE_API), ademas de maxStreamsVlc
@descargasBp.route("/vlc")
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
@descargasBp.route("/streams-vlc")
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


@descargasBp.route("/api/streams-vlc/<idStream>/finalizar", methods=["POST"])
def apiFinalizarStreamVlc(idStream: str):
    """Detiene un stream de VLC desde el panel."""
    ipStream = streams_vlc.gestorStreamsVlc.ipDe(idStream)
    if ipStream is not None and not _puedeGestionarStream(ipStream):
        return jsonify({"error": "Ese stream es de otro equipo: solo lo puede finalizar ese equipo o el administrador"}), 403
    if not streams_vlc.gestorStreamsVlc.finalizar(idStream):
        return jsonify({"error": "Ese stream ya no esta en curso"}), 404
    return jsonify({"finalizado": idStream})


@descargasBp.route("/api/descargador-video", methods=["POST"])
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


@descargasBp.route("/api/descargador-paginas-web", methods=["POST"])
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
