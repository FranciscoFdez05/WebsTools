"""Rutas de la categoria Descargas: video/audio, stream para VLC, archivos, paginas web y
compartir archivos cifrados por QR."""

import ipaddress
import urllib.parse

from flask import Blueprint, Response, jsonify, render_template, request, send_file, url_for

import acceso_ajustes
import cuentas
import tls
from categories.utilidades import streams_vlc
from config import BYTES_POR_MB, Config
from entrada import leerDatos

from . import compartidos, logic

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
    "compartir-qr": {
        "nombre": "Compartir por QR",
        "descripcion": "Comparte un archivo con el movil mediante un QR que lleva la clave: se cifra en tu navegador y el servidor nunca ve el contenido",
        "detalle": (
            "Tu navegador cifra el archivo y su nombre con AES-256-GCM antes de subirlo. El QR lleva la URL de descarga y, "
            "en la parte que va tras #, la clave: el navegador no la envia nunca, asi que el servidor solo guarda bytes cifrados. "
            "Quien escanea el QR descarga el cifrado y lo descifra en su propio navegador. El archivo se borra al caducar o al "
            "agotar las descargas. Cifrar y descifrar exige HTTPS (Ajustes > HTTPS) o abrir WebsTools como localhost."
        ),
        "casosUso": [
            "Pasar un archivo del ordenador al movil sin cables ni cuentas",
            "Entregar un documento a alguien de la misma red sin que quede en el servidor",
            "Compartir un archivo de un solo uso que desaparece al descargarlo",
        ],
        "icono": (
            '<rect x="3" y="3" width="6" height="6" rx="1"/><rect x="15" y="3" width="6" height="6" rx="1"/>'
            '<rect x="3" y="15" width="6" height="6" rx="1"/><path d="M12 3v3M12 9v3H9M3 12h3"/>'
            '<rect x="13" y="16" width="8" height="5" rx="1"/><path d="M15 16v-2a2 2 0 0 1 4 0v2"/>'
        ),
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo"},
            {
                "nombre": "caducidad",
                "tipo": "select",
                "etiqueta": "Caducidad",
                "opciones": list(compartidos.CADUCIDADES),
                "defecto": compartidos.CADUCIDAD_POR_DEFECTO,
            },
            {
                "nombre": "descargas",
                "tipo": "select",
                "etiqueta": "Descargas permitidas",
                "opciones": list(compartidos.DESCARGAS),
                "defecto": compartidos.DESCARGAS_POR_DEFECTO,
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
    url = str(datos.get("url", ""))
    parametros = {"url": url, "calidad": resultado["calidad"]}
    # la firma solo hace falta con la web cerrada a quien no tiene sesion; sin ella el enlace
    # queda tan corto como siempre y se puede escribir a mano en VLC
    if cuentas.exigeSesion():
        parametros["firma"] = cuentas.firmar(textoFirmaVlc(url, resultado["calidad"]))
    resultado["urlVlc"] = url_for("descargas.streamVlc", **parametros)
    return jsonify(resultado)


def textoFirmaVlc(url: str, calidad: str) -> str:
    """Lo que autoriza la firma del enlace de VLC: ese video con esa calidad.

    Con "Exigir inicio de sesion" activado, VLC abre el enlace sin la cookie del navegador; la
    firma demuestra que lo genero alguien con sesion (ver app.identificarYExigirSesion).

    Args:
        url: URL del video, tal como va en el parametro url.
        calidad: Calidad, tal como va en el parametro calidad.

    Returns:
        Texto que se firma con cuentas.firmar.
    """
    return f"vlc\0{url}\0{calidad}"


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


# --- Compartir por QR -----------------------------------------------------------------------


def _origenHttps() -> str | None:
    """Origen HTTPS por el que el movil puede abrir el enlace del QR, si el HTTPS esta activo.

    Descifrar exige WebCrypto, que el navegador solo ofrece en HTTPS (o en localhost, que no
    sirve para otro aparato). Se prefiere el nombre por el que ha llegado esta peticion si el
    certificado lo cubre; si no, el que Caddy entrega por defecto (la IP de la LAN).

    Returns:
        Por ejemplo "https://192.168.1.50:8543", o None si el HTTPS no esta activo.
    """
    if not tls.httpsActivo():
        return None
    nombres = tls.leerEstado()["nombres"]
    hostActual = (urllib.parse.urlsplit(f"//{request.host}").hostname or "").lower()
    nombre = hostActual if hostActual in nombres and hostActual != "localhost" else tls.nombrePorDefecto(nombres)
    if not nombre or "*" in nombre:
        return None
    if ":" in nombre:
        nombre = f"[{nombre}]"
    puerto = "" if Config.puertoHttps == 443 else f":{Config.puertoHttps}"
    return f"https://{nombre}{puerto}"


@descargasBp.route("/api/compartir-qr", methods=["POST"])
def apiCompartirQr():
    """Guarda un archivo ya cifrado por el navegador y devuelve como recogerlo.

    La clave no llega nunca aqui: el navegador la anade a la URL del QR tras el #.
    """
    archivo = request.files.get("archivo")
    if archivo is None:
        return jsonify({"error": "Falta el archivo"}), 400
    try:
        segundosVida, maxDescargas = compartidos.resolverOpciones(request.form.get("caducidad"), request.form.get("descargas"))
        compartido, token = compartidos.almacen.crear(
            archivo.stream,
            segundosVida,
            maxDescargas,
            Config.compartirMaxTotalMb * BYTES_POR_MB,
            Config.compartirMaxActivos,
        )
    except compartidos.CapacidadAgotada as error:
        return jsonify({"error": str(error)}), 503
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    return jsonify({
        **compartido.publico(),
        "rutaRecogida": url_for("descargas.paginaCompartido", idCompartido=compartido.id),
        "origenHttps": _origenHttps(),
        "tokenBorrado": token,
    })


# Fuera de /api/ a proposito: es la pagina que abre el movil al escanear el QR. Verla no gasta
# descargas, asi que la vista previa de un enlace en una app de mensajeria no consume el archivo
@descargasBp.route("/compartido/<idCompartido>")
def paginaCompartido(idCompartido: str):
    """Pagina de recogida: descarga el cifrado y lo descifra en el navegador con la clave del #."""
    try:
        compartido = compartidos.almacen.consultar(idCompartido)
    except compartidos.CompartidoNoEncontrado:
        return render_template("compartido.html", compartido=None), 404
    respuesta = Response(render_template("compartido.html", compartido=compartido.publico()))
    # la pagina cambia con cada descarga (descargas restantes): que no la guarde ninguna cache
    respuesta.headers["Cache-Control"] = "no-store"
    return respuesta


# POST y no GET: entregar el archivo gasta una descarga, y un GET lo podria lanzar un
# precargador o el robot de vista previa de una app de mensajeria
@descargasBp.route("/api/compartido/<idCompartido>/datos", methods=["POST"])
def apiDatosCompartido(idCompartido: str):
    """Entrega el cifrado de un compartido y descuenta una descarga."""
    try:
        ruta, ultima = compartidos.almacen.reservarDescarga(idCompartido)
    except compartidos.CompartidoNoEncontrado:
        return jsonify({"error": "Este archivo ya no esta disponible: ha caducado, se agotaron sus descargas o se retiro"}), 404
    respuesta = send_file(ruta, mimetype="application/octet-stream", max_age=0, conditional=False)
    respuesta.headers["Cache-Control"] = "no-store"
    if ultima:
        # con direct_passthrough (lo activa send_file) Werkzeug entrega el archivo tal cual y no
        # ejecuta los call_on_close; sin el se sigue enviando por bloques y el cierre pasa por
        # Response.close, que primero cierra el archivo: en Windows no se borra uno abierto
        respuesta.direct_passthrough = False
        respuesta.call_on_close(lambda: compartidos.almacen.retirar(idCompartido))
    return respuesta


@descargasBp.route("/api/compartido/<idCompartido>/borrar", methods=["POST"])
def apiBorrarCompartido(idCompartido: str):
    """Retira un compartido antes de que caduque, con el token que se dio al crearlo."""
    datos = leerDatos()
    if not compartidos.almacen.borrar(idCompartido, str(datos.get("token", ""))):
        return jsonify({"error": "No existe ese archivo compartido o el token no es el suyo"}), 404
    return jsonify({"borrado": idCompartido})
