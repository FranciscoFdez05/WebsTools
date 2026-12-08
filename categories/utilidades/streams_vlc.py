"""Streams de video para VLC emitidos desde WebsTools.

YouTube sirve casi siempre el video y el audio en pistas separadas, y VLC no puede juntarlas
al abrir una ubicacion de red (ignora input-slave en listas por seguridad). Por eso WebsTools
lanza un ffmpeg por reproduccion que lee las dos pistas, las une sin recodificar y emite el
resultado como Matroska: VLC solo necesita una URL de WebsTools.

GestorStreamsVlc lleva el registro de los streams en curso para listarlos, limitar cuantos
hay a la vez (cada uno ocupa un hilo de gunicorn) y finalizar los que ya no se usan. El
registro vive en memoria: vale porque gunicorn corre con un unico worker.
"""

import datetime
import logging
import shutil
import subprocess
import threading
import uuid
from dataclasses import dataclass, field
from typing import Iterator

from config import Config

logger = logging.getLogger(__name__)

TAMANO_BLOQUE_STREAM_BYTES = 64 * 1024
SEGUNDOS_ESPERA_FIN_FFMPEG = 5
# las URLs salen de yt-dlp, pero asi ffmpeg no puede abrir ficheros locales ni otros protocolos
PROTOCOLOS_PERMITIDOS_FFMPEG = "http,https,tcp,tls,crypto"


class LimiteStreamsError(Exception):
    """Se ha alcanzado el maximo de streams simultaneos."""


@dataclass
class StreamVlc:
    """Un stream en curso y el proceso ffmpeg que lo produce."""

    id: str
    titulo: str
    calidad: str
    ipCliente: str
    proceso: subprocess.Popen
    inicio: datetime.datetime = field(default_factory=lambda: datetime.datetime.now().astimezone())
    bytesEnviados: int = 0

    def resumen(self) -> dict:
        """Datos publicos del stream, sin el proceso."""
        return {
            "id": self.id,
            "titulo": self.titulo,
            "calidad": self.calidad,
            "ipCliente": self.ipCliente,
            "inicio": self.inicio.isoformat(timespec="seconds"),
            "megasEnviados": round(self.bytesEnviados / (1024 * 1024), 1),
        }


def comandoFfmpeg(formatos: list[dict]) -> list[str]:
    """Construye el comando de ffmpeg que une las pistas y las emite por stdout.

    Args:
        formatos: Pistas a leer (ver logic.formatosDeInfo), cada una con "url" y opcionalmente
            "http_headers".

    Returns:
        Lista de argumentos para subprocess, sin shell.

    Example:
        >>> comandoFfmpeg([{"url": "https://cdn/v.mp4"}])[-4:]
        ['copy', '-f', 'matroska', 'pipe:1']
    """
    comando = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-nostdin"]
    for formato in formatos:
        comando += ["-protocol_whitelist", PROTOCOLOS_PERMITIDOS_FFMPEG]
        # algunas webs (TikTok, Twitter) exigen las mismas cabeceras que uso yt-dlp
        cabeceras = "".join(f"{clave}: {valor}\r\n" for clave, valor in (formato.get("http_headers") or {}).items())
        if cabeceras:
            comando += ["-headers", cabeceras]
        comando += ["-i", formato["url"]]
    # sin mapas explicitos ffmpeg elige el mejor video y el mejor audio de entre las entradas
    comando += ["-c", "copy", "-f", "matroska", "pipe:1"]
    return comando


class GestorStreamsVlc:
    """Registro de streams en curso con limite de simultaneos.

    Args:
        maxStreams: Numero maximo de streams a la vez.
        lanzarProceso: Funcion que arranca ffmpeg; inyectable para los tests.
    """

    def __init__(self, maxStreams: int, lanzarProceso=subprocess.Popen) -> None:
        self.maxStreams = maxStreams
        self._lanzarProceso = lanzarProceso
        self._streams: dict[str, StreamVlc] = {}
        self._cerrojo = threading.Lock()

    def comprobarHueco(self) -> None:
        """Falla rapido si no cabe otro stream, antes de la extraccion con yt-dlp.

        La extraccion puede tardar hasta un par de minutos y ocupa un hilo de gunicorn: sin esta
        comprobacion previa, unas pocas peticiones con el cupo lleno bloqueaban la app entera
        para acabar rechazadas igualmente. iniciar() vuelve a comprobarlo con el cerrojo.

        Raises:
            LimiteStreamsError: Si ya hay maxStreams en curso.
        """
        with self._cerrojo:
            if len(self._streams) >= self.maxStreams:
                raise LimiteStreamsError(
                    f"Ya hay {self.maxStreams} streams en curso. Finaliza alguno desde WebsTools"
                )

    def ipDe(self, idStream: str) -> str | None:
        """Devuelve la IP del cliente de un stream en curso, o None si no existe.

        Args:
            idStream: Identificador del stream.

        Returns:
            La IP registrada al iniciarlo.
        """
        with self._cerrojo:
            stream = self._streams.get(idStream)
        return stream.ipCliente if stream else None

    def iniciar(self, titulo: str, calidad: str, ipCliente: str, formatos: list[dict]) -> StreamVlc:
        """Arranca ffmpeg para un stream nuevo y lo registra.

        Args:
            titulo: Titulo del video, para reconocerlo en el panel.
            calidad: Calidad pedida.
            ipCliente: IP del reproductor que abre el stream.
            formatos: Pistas a leer (ver logic.formatosDeInfo).

        Returns:
            El stream registrado, con su proceso ya en marcha.

        Raises:
            LimiteStreamsError: Si ya hay maxStreams en curso.
            ValueError: Si ffmpeg no esta instalado o no arranca.
        """
        if shutil.which("ffmpeg") is None:
            raise ValueError("ffmpeg no esta instalado en el servidor")
        # el cerrojo cubre comprobar el limite y registrar: dos peticiones a la vez no lo superan
        with self._cerrojo:
            if len(self._streams) >= self.maxStreams:
                raise LimiteStreamsError(
                    f"Ya hay {self.maxStreams} streams en curso. Finaliza alguno desde WebsTools"
                )
            try:
                proceso = self._lanzarProceso(
                    comandoFfmpeg(formatos), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                )
            except OSError as error:
                raise ValueError(f"No se pudo ejecutar ffmpeg: {error}")
            stream = StreamVlc(uuid.uuid4().hex[:12], titulo, calidad, ipCliente, proceso)
            self._streams[stream.id] = stream
        logger.info("Stream VLC %s iniciado para %s: %s", stream.id, ipCliente, titulo)
        return stream

    def leer(self, stream: StreamVlc) -> Iterator[bytes]:
        """Devuelve la salida de ffmpeg por bloques hasta que termina o se finaliza.

        Args:
            stream: Stream devuelto por iniciar.

        Yields:
            Bloques del video en Matroska.
        """
        try:
            while bloque := stream.proceso.stdout.read(TAMANO_BLOQUE_STREAM_BYTES):
                stream.bytesEnviados += len(bloque)
                yield bloque
        finally:
            stream.proceso.stdout.close()
            # el servidor de desarrollo de werkzeug no siempre llama a close() de la respuesta
            # cuando el cliente corta; el generador si se cierra, aunque sea al recolectarlo
            self.finalizar(stream.id)

    def finalizar(self, idStream: str) -> bool:
        """Detiene el ffmpeg de un stream y lo quita del registro.

        Se llama desde el panel y tambien al cerrarse la respuesta (VLC se desconecta o el
        video termina), por eso no falla si el stream ya no existe.

        Args:
            idStream: Identificador del stream.

        Returns:
            True si el stream existia.
        """
        with self._cerrojo:
            stream = self._streams.pop(idStream, None)
        if stream is None:
            return False
        stream.proceso.kill()
        try:
            stream.proceso.wait(timeout=SEGUNDOS_ESPERA_FIN_FFMPEG)
        except subprocess.TimeoutExpired:
            logger.warning("ffmpeg del stream %s no termino tras kill", idStream)
        logger.info("Stream VLC %s finalizado (%s bytes enviados)", idStream, stream.bytesEnviados)
        return True

    def listar(self) -> list[dict]:
        """Resumen de los streams en curso, del mas antiguo al mas reciente."""
        with self._cerrojo:
            streams = list(self._streams.values())
        return [stream.resumen() for stream in streams]


# un unico registro por proceso: lo comparten la ruta del stream y la del panel.
# Ajustes > recargar herramientas hace importlib.reload de este modulo: el gestor nuevo hereda
# los streams en curso, o se perderian del panel con su ffmpeg todavia emitiendo
_gestorAnterior = globals().get("gestorStreamsVlc")
gestorStreamsVlc = GestorStreamsVlc(Config.maxStreamsVlc)
if _gestorAnterior is not None:
    gestorStreamsVlc._streams = _gestorAnterior._streams
    gestorStreamsVlc._cerrojo = _gestorAnterior._cerrojo
