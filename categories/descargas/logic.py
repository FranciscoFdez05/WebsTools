"""Logica de la categoria Descargas.

Fachada sobre categories.utilidades.logic: las descargas comparten con el Probador de API y con
OSINT la proteccion SSRF (resolucion de IP validada, transporte httpx y proxy de IP fijada), asi
que la implementacion sigue alli y aqui solo se expone lo que usan las rutas de esta categoria.

Cada funcion delega en el modulo en el momento de la llamada, no al importar: asi una recarga
del catalogo o un monkeypatch sobre utilidades.logic se ven tambien desde Descargas.
"""

from categories.utilidades import logic as _logicUtilidades

FORMATOS_DESCARGA_PERMITIDOS = _logicUtilidades.FORMATOS_DESCARGA_PERMITIDOS
CALIDADES_VIDEO_DESCARGA = _logicUtilidades.CALIDADES_VIDEO_DESCARGA
CALIDADES_AUDIO_DESCARGA = _logicUtilidades.CALIDADES_AUDIO_DESCARGA
MODOS_DESCARGA_WEB = _logicUtilidades.MODOS_DESCARGA_WEB


def descargarUrlSegura(url: str) -> dict:
    """Descarga un archivo de una URL publica bloqueando IPs privadas.

    Args:
        url: URL http o https.

    Returns:
        Diccionario con contenido, tipoContenido y urlFinal.

    Raises:
        ValueError: si la URL no es valida, apunta a una red bloqueada o la descarga falla.
    """
    return _logicUtilidades.descargarUrlSegura(url)


def descargarMedia(url: str, formato: str, calidad: str) -> dict:
    """Descarga video (MP4) o audio (MP3) de una web compatible con yt-dlp.

    Args:
        url: URL del video.
        formato: uno de FORMATOS_DESCARGA_PERMITIDOS.
        calidad: resolucion o bitrate.

    Returns:
        Diccionario con contenido, tipoContenido y nombreArchivo.

    Raises:
        ValueError: si la URL, el formato o la calidad no son validos o la descarga falla.
    """
    return _logicUtilidades.descargarMedia(url, formato, calidad)


def obtenerUrlDirecta(url: str, calidad: str) -> dict:
    """Comprueba que un video se puede emitir y devuelve sus datos.

    Args:
        url: URL del video.
        calidad: resolucion maxima.

    Returns:
        Diccionario con al menos calidad y titulo.

    Raises:
        ValueError: si la URL no es valida o no hay formato reproducible.
    """
    return _logicUtilidades.obtenerUrlDirecta(url, calidad)


def descargarPaginaWeb(url: str, modo: str) -> dict:
    """Descarga una pagina o un sitio limitado con wget y lo entrega en ZIP.

    Args:
        url: URL de la pagina.
        modo: uno de MODOS_DESCARGA_WEB.

    Returns:
        Diccionario con contenido, tipoContenido y nombreArchivo.

    Raises:
        ValueError: si la URL o el modo no son validos o la descarga falla.
    """
    return _logicUtilidades.descargarPaginaWeb(url, modo)


def normalizarCalidadStream(calidad: str | None) -> str:
    """Devuelve una calidad de stream valida, con "mejor" por defecto.

    Args:
        calidad: calidad pedida o None.

    Returns:
        Calidad admitida.
    """
    return _logicUtilidades.normalizarCalidadStream(calidad)


def extraerInfoVideo(url: str, calidad: str) -> dict:
    """Extrae con yt-dlp la informacion del video para emitirlo.

    Args:
        url: URL del video.
        calidad: resolucion maxima.

    Returns:
        Diccionario de informacion de yt-dlp.

    Raises:
        ValueError: si la URL no es valida o la extraccion falla.
    """
    return _logicUtilidades.extraerInfoVideo(url, calidad)


def formatosDeInfo(info: dict) -> list[dict]:
    """Pistas con URL que ffmpeg debe unir, a partir de la informacion de yt-dlp.

    Args:
        info: diccionario devuelto por extraerInfoVideo.

    Returns:
        Lista de formatos con URL.
    """
    return _logicUtilidades.formatosDeInfo(info)
