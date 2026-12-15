"""Ultimas lineas del log de la aplicacion, en memoria, para la pestana Logs del panel Dev.

Vive en la memoria del proceso por lo mismo que `registro_errores`: la app corre en uno solo
(ver el CMD del Dockerfile) y lo que interesa es la ejecucion actual. Cada linea lleva un
numero creciente para que el navegador pida solo las nuevas (``desde``) en vez de todo el
buffer cada pocos segundos.

**Consola.** Python solo escribe en stderr los WARNING cuando nadie ha configurado el logging
(``logging.lastResort``). Al anadir este handler al logger raiz ese recurso deja de usarse, asi
que `instalar` pone uno equivalente: `docker compose logs` sigue mostrando lo mismo que antes.
"""

import logging
import re
import sys
import threading
from collections import deque
from dataclasses import asdict, dataclass
from datetime import datetime

from config import Config

log = logging.getLogger(__name__)

NIVELES = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
# la consola mantiene el umbral que tenia sin configuracion (el de logging.lastResort)
NIVEL_CONSOLA = logging.WARNING
FORMATO_CONSOLA = "%(asctime)s %(levelname)s %(name)s: %(message)s"
# una linea con un volcado enorme no puede ocupar ella sola la memoria del buffer
MAX_CARACTERES_LINEA = 20_000
# werkzeug colorea sus mensajes para la terminal; en el navegador saldrian como basura
_COLORES_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
# con python app.py werkzeug apunta cada peticion: el refresco del propio panel cada 2 s
# llenaria el buffer de lineas sobre si mismo y echaria fuera las que interesan
RUTAS_SIN_REGISTRO = ("/api/dev/",)


@dataclass(frozen=True)
class LineaLog:
    """Una linea guardada.

    Attributes:
        id: Numero creciente desde el arranque; nunca se repite.
        momento: Fecha y hora con milisegundos.
        nivel: Nombre del nivel (INFO, WARNING...).
        origen: Nombre del logger que la escribio.
        mensaje: Texto ya formateado, con la traza si la habia.
    """

    id: int
    momento: str
    nivel: str
    origen: str
    mensaje: str


class BufferLogs(logging.Handler):
    """Handler que guarda las ultimas lineas en un buffer circular, seguro entre hilos.

    Args:
        maxLineas: Lineas que se guardan; al llenarse se descarta la mas antigua.
        nivel: Nivel minimo que se guarda.

    Example:
        >>> buffer = BufferLogs(100)
        >>> logging.getLogger("demo").addHandler(buffer)
        >>> buffer.leer(desde=0)["lineas"]
        []
    """

    def __init__(self, maxLineas: int, nivel: int = logging.INFO) -> None:
        super().__init__(nivel)
        self._lineas: deque[LineaLog] = deque(maxlen=maxLineas)
        self._ultimoId = 0
        self._candado = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            mensaje = _COLORES_ANSI.sub("", record.getMessage())
            if record.name == "werkzeug" and any(ruta in mensaje for ruta in RUTAS_SIN_REGISTRO):
                return
            if record.exc_info:
                mensaje = f"{mensaje}\n{logging.Formatter().formatException(record.exc_info)}"
            elif record.exc_text:
                mensaje = f"{mensaje}\n{record.exc_text}"
            momento = datetime.fromtimestamp(record.created).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            with self._candado:
                self._ultimoId += 1
                self._lineas.append(LineaLog(
                    self._ultimoId, momento, record.levelname, record.name, mensaje[:MAX_CARACTERES_LINEA],
                ))
        except Exception:
            # el contrato de logging: un handler que falla no puede tumbar a quien escribe
            self.handleError(record)

    def leer(self, desde: int = 0, nivelMinimo: str = "DEBUG", texto: str = "") -> dict:
        """Lineas posteriores a ``desde`` que pasan los filtros.

        Args:
            desde: Id de la ultima linea que ya tiene quien pregunta; 0 para todas.
            nivelMinimo: Uno de NIVELES; las de nivel inferior se omiten.
            texto: Si no esta vacio, solo las que lo contienen (sin distinguir mayusculas)
                en el mensaje o en el origen.

        Returns:
            ``{"lineas": [...], "ultimoId": n, "descartadas": bool}``. ``ultimoId`` es el de la
            ultima linea guardada aunque no pase los filtros, para que la siguiente consulta no
            las vuelva a revisar. ``descartadas`` avisa de que hubo lineas posteriores a
            ``desde`` que el buffer ya tiro por estar lleno.
        """
        umbral = logging.getLevelName(nivelMinimo) if nivelMinimo in NIVELES else logging.DEBUG
        buscado = texto.casefold()
        with self._candado:
            lineas = list(self._lineas)
            ultimoId = self._ultimoId
        descartadas = bool(lineas) and desde < lineas[0].id - 1
        seleccion = [
            asdict(linea) for linea in lineas
            if linea.id > desde
            and logging.getLevelName(linea.nivel) >= umbral
            and (not buscado or buscado in linea.mensaje.casefold() or buscado in linea.origen.casefold())
        ]
        return {"lineas": seleccion, "ultimoId": ultimoId, "descartadas": descartadas}

    def limpiar(self) -> None:
        """Vacia el buffer sin reiniciar la numeracion (los navegadores abiertos siguen bien)."""
        with self._candado:
            self._lineas.clear()

    def __len__(self) -> int:
        with self._candado:
            return len(self._lineas)


def _nivelConfigurado() -> int:
    if Config.devNivelLogs in NIVELES:
        return logging.getLevelName(Config.devNivelLogs)
    log.warning("[dev] nivelLogs = %r no es valido; se usa INFO", Config.devNivelLogs)
    return logging.INFO


buffer = BufferLogs(Config.devMaxLineasLog, _nivelConfigurado())


def instalar(raiz: logging.Logger | None = None) -> None:
    """Engancha el buffer al logger raiz sin cambiar lo que sale por consola.

    Se puede llamar varias veces (createApp en los tests): solo lo anade una.

    Args:
        raiz: Logger al que anadirlo; el raiz por defecto. Inyectable para los tests.
    """
    raiz = raiz if raiz is not None else logging.getLogger()
    if buffer in raiz.handlers:
        return
    if not raiz.handlers:
        # sin esto, al dejar de estar vacio el raiz Python deja de usar lastResort y los
        # WARNING y ERROR dejarian de verse en la consola
        consola = logging.StreamHandler(sys.stderr)
        consola.setLevel(NIVEL_CONSOLA)
        consola.setFormatter(logging.Formatter(FORMATO_CONSOLA))
        raiz.addHandler(consola)
        # werkzeug (python app.py) pone su propio handler de INFO solo si el raiz esta vacio;
        # se le da aqui para que las lineas de cada peticion sigan saliendo por consola
        werkzeug = logging.getLogger("werkzeug")
        if not werkzeug.handlers and werkzeug.level == logging.NOTSET:
            werkzeug.setLevel(logging.INFO)
            werkzeug.addHandler(logging.StreamHandler(sys.stderr))
    raiz.addHandler(buffer)
    # el raiz filtra antes que los handlers: con WARNING (el de fabrica) los INFO no llegarian
    if raiz.getEffectiveLevel() > buffer.level:
        raiz.setLevel(buffer.level)
