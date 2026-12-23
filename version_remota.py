"""Version publicada de WebsTools en GitHub y novedades que trae.

La version publicada es la de la ultima release: el workflow release.yml solo la crea cuando
los tests han pasado y la imagen Docker ya se puede descargar, asi que un servidor no avisa de
una version a medio publicar. Si el repositorio no tiene releases (un fork, por ejemplo), o si
[actualizaciones] canal = rama, se lee el version.py de la rama configurada.

El version.py y el CHANGELOG se piden a la API de contenidos y no a raw.githubusercontent.com,
que va detras de una CDN con max-age=300 y tras un push devolvia cinco minutos la version vieja.

La respuesta se guarda en data/tmp/ con su fecha: el menu de la cabecera se abre en cualquier
pagina y la API de GitHub sin token solo admite 60 peticiones por hora y IP.
"""

import json
import logging
import re
import threading
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import quote

from config import Config
from version import VERSION

logger = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
RUTA_CACHE = RAIZ / "data" / "tmp" / "version.remota.json"

PLANTILLA_URL = "https://api.github.com/repos/{repositorio}/contents/{ruta}?ref={rama}"
PLANTILLA_URL_RELEASE = "https://api.github.com/repos/{repositorio}/releases/latest"
CABECERA_ACCEPT_CONTENIDO = "application/vnd.github.raw"
CABECERA_ACCEPT_JSON = "application/vnd.github+json"
VERSION_API_GITHUB = "2022-11-28"
RUTA_VERSION = "version.py"
RUTA_CHANGELOG = "CHANGELOG.md"

# un fallo se recuerda mucho menos que un acierto: puede ser un corte de un minuto, y dejar
# el menu diciendo "no se pudo comprobar" durante una hora seria mentir por comodidad
ESPERA_TRAS_FALLO_SEGUNDOS = 300
# "Comprobar versiones" salta la cache, pero no permite pulsar treinta veces seguidas
ESPERA_MINIMA_FORZADO_SEGUNDOS = 20

# version.py ocupa menos de 1 KB; el tope evita cargar en memoria lo que mande el servidor si
# esa URL acaba sirviendo otra cosa. Del CHANGELOG solo interesa el principio: lo nuevo va arriba
MAX_BYTES_VERSION = 64 * 1024
MAX_BYTES_CHANGELOG = 128 * 1024
# incluye las notas y la lista de adjuntos: cortado a medias el JSON no se podria leer
MAX_BYTES_RELEASE = 1024 * 1024
MAX_NOVEDADES = 8
MAX_CARACTERES_NOVEDAD = 6000

_PATRON_VERSION = re.compile(r'^VERSION\s*=\s*"(\d+\.\d+\.\d+)"', re.M)
_PATRON_ETIQUETA = re.compile(r"^v?(\d+\.\d+\.\d+)$")
_PATRON_SECCION = re.compile(r"^## \[v?(\d+\.\d+\.\d+)\][ \t]*(?:[-–—][ \t]*(\S+))?[ \t]*$", re.M)
_PATRON_REPOSITORIO = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")
_PATRON_RAMA = re.compile(r"^[A-Za-z0-9._/-]+$")

# dos pestanas abiertas no tienen por que preguntar dos veces: la segunda espera a la primera
# y se encuentra la respuesta ya guardada
_cerrojo = threading.Lock()


class ErrorVersionRemota(Exception):
    """GitHub no ha dado una version utilizable; el mensaje es apto para el usuario."""


def _tupla(version: Optional[str]) -> Optional[tuple[int, ...]]:
    try:
        partes = str(version).strip().split(".")
        return tuple(int(parte) for parte in partes) if len(partes) == 3 else None
    except (TypeError, ValueError):
        return None


def construirUrl(ruta: str, repositorio: str, rama: str) -> str:
    """URL de la API de contenidos de GitHub para un fichero de una rama.

    Args:
        ruta: Ruta del fichero dentro del repositorio, por ejemplo "version.py".
        repositorio: "propietario/repositorio".
        rama: Rama de la que se lee el fichero.

    Returns:
        La URL completa, con la rama codificada en la query.

    Raises:
        ErrorVersionRemota: Si el repositorio o la rama de config.ini no son validos. El
            host es fijo, asi que esto no evita llamar a otro sitio: evita pedir rutas
            absurdas con "..", espacios o barras de mas.
    """
    repositorio = repositorio.strip().strip("/")
    rama = rama.strip().strip("/")
    valido = (
        _PATRON_REPOSITORIO.match(repositorio)
        and _PATRON_RAMA.match(rama)
        and ".." not in repositorio
        and ".." not in rama
    )
    if not valido:
        raise ErrorVersionRemota("El repositorio o la rama configurados en config.ini no son validos.")
    return PLANTILLA_URL.format(repositorio=repositorio, ruta=ruta, rama=quote(rama, safe=""))


def construirUrlRelease(repositorio: str) -> str:
    """URL de la API de GitHub con la ultima release (sin borradores ni versiones previas).

    Raises:
        ErrorVersionRemota: Si el repositorio de config.ini no es valido.
    """
    repositorio = repositorio.strip().strip("/")
    if not _PATRON_REPOSITORIO.match(repositorio) or ".." in repositorio:
        raise ErrorVersionRemota("El repositorio configurado en config.ini no es valido.")
    return PLANTILLA_URL_RELEASE.format(repositorio=repositorio)


def extraerEtiqueta(texto: Optional[str]) -> Optional[str]:
    """Etiqueta de una release de la API ("v2.3.0"), o None si no es la de una version."""
    try:
        etiqueta = json.loads(texto or "").get("tag_name")
    except (AttributeError, ValueError):
        return None
    return etiqueta if isinstance(etiqueta, str) and _PATRON_ETIQUETA.match(etiqueta) else None


def _descargar(url: str, maximoBytes: int) -> str:
    peticion = urllib.request.Request(url, headers={
        "User-Agent": f"WebsTools/{VERSION}",
        "Accept": CABECERA_ACCEPT_CONTENIDO if "/contents/" in url else CABECERA_ACCEPT_JSON,
        "X-GitHub-Api-Version": VERSION_API_GITHUB,
    })
    with urllib.request.urlopen(peticion, timeout=Config.actualizacionesTimeoutSegundos) as respuesta:
        return respuesta.read(maximoBytes).decode("utf-8", errors="replace")


def extraerVersion(texto: Optional[str]) -> Optional[str]:
    """Saca el valor de VERSION de un version.py, o None si no lo declara."""
    encontrado = _PATRON_VERSION.search(texto or "")
    return encontrado.group(1) if encontrado else None


def extraerNovedades(texto: Optional[str], instalada: str) -> list[dict]:
    """Secciones del CHANGELOG posteriores a la version instalada, de la mas nueva a la vieja.

    El fichero llega cortado a MAX_BYTES_CHANGELOG, asi que la ultima seccion del trozo puede
    estar a medias: solo se da por buena una seccion si despues viene otra cabecera. La
    seccion [Unreleased] no tiene numero y no casa con el patron, asi que no se cuela.

    Args:
        texto: Contenido (o principio) del CHANGELOG.md.
        instalada: Version que corre ahora, por ejemplo "1.5.0".

    Returns:
        Lista de {"version", "fecha", "texto"} con el texto en Markdown.

    Example:
        >>> extraerNovedades("## [1.1.0] - 2026-01-01\\nA\\n## [1.0.0]\\nB\\n", "1.0.0")
        [{'version': '1.1.0', 'fecha': '2026-01-01', 'texto': 'A'}]
    """
    texto = (texto or "").replace("\r\n", "\n")
    cabeceras = list(_PATRON_SECCION.finditer(texto))
    base = _tupla(instalada)
    novedades = []

    for indice, cabecera in enumerate(cabeceras):
        if len(novedades) >= MAX_NOVEDADES or indice + 1 >= len(cabeceras):
            break
        if base is not None and _tupla(cabecera.group(1)) <= base:
            break
        cuerpo = texto[cabecera.end():cabeceras[indice + 1].start()].strip()
        if len(cuerpo) > MAX_CARACTERES_NOVEDAD:
            cuerpo = cuerpo[:MAX_CARACTERES_NOVEDAD].rsplit("\n", 1)[0] + "\n\n..."
        novedades.append({"version": cabecera.group(1), "fecha": cabecera.group(2), "texto": cuerpo})

    return novedades


def _mensajeHttp(codigo: int) -> str:
    if codigo == 404:
        return "GitHub no encuentra el repositorio o la rama configurados."
    # la API sin token responde 403 o 429 al agotar las 60 peticiones por hora
    if codigo in (403, 429):
        return f"GitHub limita las consultas ahora mismo ({codigo}); prueba mas tarde."
    return f"GitHub respondio {codigo} al consultar la version publicada."


class ConsultorVersionRemota:
    """Consulta la version publicada en GitHub y la cachea en disco.

    La descarga se inyecta (por defecto, urllib contra GitHub) para poder probar la logica de
    cache y de novedades sin red.

    Args:
        descargar: Funcion (url, maximoBytes) -> texto.
        rutaCache: Fichero JSON donde se guarda la ultima respuesta.
        ahora: Funcion que devuelve el momento actual; inyectable para los tests.
    """

    def __init__(
        self,
        descargar: Callable[[str, int], str] = _descargar,
        rutaCache: Path = RUTA_CACHE,
        ahora: Callable[[], datetime] = datetime.now,
    ) -> None:
        self._descargar = descargar
        self._rutaCache = rutaCache
        self._ahora = ahora

    def consultar(self, forzar: bool = False) -> dict:
        """Version publicada y novedades, de la cache o preguntando a GitHub. No lanza nunca.

        Args:
            forzar: Saltar la cache (respetando ESPERA_MINIMA_FORZADO_SEGUNDOS).

        Returns:
            {"publicada", "url", "error", "novedades", "comprobado"}; publicada es None si nunca
            se ha podido leer, y url es la pagina de la release (None si salio de la rama).
        """
        cache = self._leerCache()
        if self._vigente(cache, forzar):
            return cache

        with _cerrojo:
            # otra peticion pudo preguntar mientras esta esperaba el cerrojo
            cache = self._leerCache()
            if self._vigente(cache, forzar):
                return cache
            return self._guardarCache(self._preguntar(cache))

    def _preguntar(self, cacheAnterior: Optional[dict]) -> dict:
        repositorio, rama = Config.repoGithub, Config.ramaGithub
        try:
            etiqueta = self._etiquetaRelease(repositorio) if Config.canalActualizaciones != "rama" else None
            if etiqueta:
                publicada = etiqueta.removeprefix("v")
            else:
                publicada = extraerVersion(self._descargar(construirUrl(RUTA_VERSION, repositorio, rama), MAX_BYTES_VERSION))
            if publicada is None:
                raise ErrorVersionRemota("El version.py de GitHub no declara ninguna version.")
        except ErrorVersionRemota as error:
            return self._fallo(str(error), cacheAnterior)
        except urllib.error.HTTPError as error:
            return self._fallo(_mensajeHttp(error.code), cacheAnterior)
        except (urllib.error.URLError, OSError) as error:
            return self._fallo(f"No se pudo conectar con GitHub ({error}).", cacheAnterior)

        novedades = []
        if (_tupla(publicada) or ()) > (_tupla(VERSION) or ()):
            novedades = self._novedades(repositorio, etiqueta or rama)
        url = f"https://github.com/{repositorio.strip().strip('/')}/releases/tag/{etiqueta}" if etiqueta else None
        return {"publicada": publicada, "url": url, "error": None, "novedades": novedades}

    def _etiquetaRelease(self, repositorio: str) -> Optional[str]:
        try:
            return extraerEtiqueta(self._descargar(construirUrlRelease(repositorio), MAX_BYTES_RELEASE))
        except urllib.error.HTTPError as error:
            # 404 es "sin releases", y entonces manda la rama; cualquier otro codigo es un fallo
            # de verdad y preguntar a la rama solo gastaria mas cupo de la API
            if error.code != 404:
                raise
            return None

    def _novedades(self, repositorio: str, referencia: str) -> list[dict]:
        # no saber que trae no cambia que haya version nueva: un fallo deja la lista vacia
        try:
            texto = self._descargar(construirUrl(RUTA_CHANGELOG, repositorio, referencia), MAX_BYTES_CHANGELOG)
        except (ErrorVersionRemota, urllib.error.URLError, OSError) as error:
            logger.info("No se pudieron leer las novedades del CHANGELOG: %s", error)
            return []
        return extraerNovedades(texto, VERSION)

    @staticmethod
    def _fallo(mensaje: str, cacheAnterior: Optional[dict]) -> dict:
        logger.info("No se pudo comprobar la version publicada: %s", mensaje)
        # se conserva la ultima version conocida: saber que hace un rato habia una 1.8.0 es
        # mas util que un hueco por un corte de red
        anterior = cacheAnterior or {}
        return {
            "publicada": anterior.get("publicada"),
            "url": anterior.get("url"),
            "error": mensaje,
            "novedades": anterior.get("novedades") or [],
        }

    def _vigente(self, cache: Optional[dict], forzar: bool) -> bool:
        if not cache or cache.get("instalada") != VERSION:
            # la cache sobrevive a las actualizaciones: tras instalar otra version diria lo que
            # GitHub contesto antes
            return False
        try:
            edad = (self._ahora() - datetime.fromisoformat(cache["comprobado"])).total_seconds()
        except (KeyError, TypeError, ValueError):
            return False
        if forzar:
            return edad < ESPERA_MINIMA_FORZADO_SEGUNDOS
        if cache.get("error"):
            return edad < ESPERA_TRAS_FALLO_SEGUNDOS
        return edad < Config.actualizacionesCacheSegundos

    def _leerCache(self) -> Optional[dict]:
        try:
            datos = json.loads(self._rutaCache.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as error:
            logger.warning("No se pudo leer %s: %s", self._rutaCache.name, error)
            return None
        return datos if isinstance(datos, dict) else None

    def _guardarCache(self, resultado: dict) -> dict:
        datos = {**resultado, "instalada": VERSION, "comprobado": self._ahora().isoformat(timespec="seconds")}
        try:
            self._rutaCache.parent.mkdir(parents=True, exist_ok=True)
            # temporal + rename es atomico: quien lea nunca ve un JSON a medio escribir
            temporal = self._rutaCache.with_name(f"{self._rutaCache.name}.tmp")
            temporal.write_text(json.dumps(datos), encoding="utf-8")
            temporal.replace(self._rutaCache)
        except OSError as error:
            # sin cache se sigue funcionando: solo se pregunta mas de la cuenta
            logger.warning("No se pudo guardar %s: %s", self._rutaCache.name, error)
        return datos


consultorPorDefecto = ConsultorVersionRemota()
