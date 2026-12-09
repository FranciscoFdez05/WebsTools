"""Metricas del servidor para la cabecera: recursos, uptime, IP publica y velocidad de Internet.

Todo lo que mide es la maquina donde corre WebsTools, no el navegador que mira la pagina: la
CSP de la app (``default-src 'self'``) no deja al navegador hablar con servicios externos, y en
una instalacion casera la linea del servidor es la de casa.

- **Recursos** (CPU, RAM, disco) y **uptime del host** salen de ``/proc``, asi que solo hay
  datos en Linux (Docker o ``install.sh``). En otro sistema esos campos llegan como ``None`` y
  la cabecera los oculta. Dentro de un contenedor ``/proc/stat``, ``/proc/meminfo`` y
  ``/proc/uptime`` son los del host, que es lo que interesa ver.
- **IP publica** del servidor: la que ve Cloudflare en ``/cdn-cgi/trace``, cacheada unos
  minutos para no salir a la red en cada refresco de la cabecera.
- **Prueba de velocidad**: bajada y subida contra ``speed.cloudflare.com``, una sola a la vez
  y con una espera minima entre pruebas, porque cada una mueve decenas de MB. El ultimo
  resultado se guarda en ``data/estado/velocidad.json`` para que sobreviva a un reinicio.

Patrones: las clases reciben por inyeccion la ruta de ``/proc``, el fichero de resultados y la
fabrica del cliente HTTP (Dependency Injection), para poder probarlas sin Linux ni red.
"""

from __future__ import annotations

import json
import logging
import shutil
import statistics
import threading
import time
from collections.abc import Callable, Iterator
from datetime import datetime, timezone
from pathlib import Path

import httpx

from config import Config

logger = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
# data/ no esta versionado y en Docker es lo unico escribible del clon montado
RUTA_RESULTADO_VELOCIDAD = RAIZ / "data" / "estado" / "velocidad.json"

BYTES_POR_MB = 1_000_000
# trozos de la subida: lo bastante grandes para no medir el coste de Python por trozo y lo
# bastante pequenos para cortar la subida cerca del limite de tiempo
TAMANO_TROZO_SUBIDA = 64 * 1024
TAMANO_TROZO_BAJADA = 64 * 1024
MUESTRAS_LATENCIA = 5
# la CPU se mide como diferencia entre dos lecturas de /proc/stat; si la anterior es de hace
# mas de esto se descarta y se toma una nueva con esta pausa entre medias
PAUSA_MUESTRA_CPU_SEGUNDOS = 0.25
MAX_ANTIGUEDAD_MUESTRA_CPU_SEGUNDOS = 120

MOMENTO_ARRANQUE = time.monotonic()


class ErrorEstado(Exception):
    """Fallo esperado del estado del servidor, con el codigo HTTP con el que contestar.

    Attributes:
        mensaje: Texto para el usuario.
        codigo: Codigo HTTP de la respuesta.
        reintentarEn: Segundos que faltan para poder repetir, o None.
    """

    def __init__(self, mensaje: str, codigo: int, reintentarEn: int | None = None) -> None:
        super().__init__(mensaje)
        self.mensaje = mensaje
        self.codigo = codigo
        self.reintentarEn = reintentarEn


# --- recursos y uptime -------------------------------------------------------------------


class LectorSistema:
    """Lee CPU, RAM, disco y uptime del host desde ``/proc``.

    Args:
        rutaProc: Directorio de ``/proc``; los tests pasan uno falso.
        rutaDisco: Ruta cuyo sistema de archivos se mide (el de ``data/``).
        reloj: Funcion de tiempo monotono, inyectable para los tests.

    Example:
        >>> lector = LectorSistema()
        >>> lector.metricas()["ramPorcentaje"]
        41.7
    """

    def __init__(
        self,
        rutaProc: Path = Path("/proc"),
        rutaDisco: Path = RAIZ,
        reloj: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rutaProc = rutaProc
        self.rutaDisco = rutaDisco
        self.reloj = reloj
        self._candado = threading.Lock()
        self._muestraCpu: tuple[float, int, int] | None = None

    def metricas(self) -> dict:
        """Foto de los recursos del servidor.

        Returns:
            Diccionario con ``cpuPorcentaje``, ``ramPorcentaje``, ``ramUsadaBytes``,
            ``ramTotalBytes``, ``discoPorcentaje``, ``discoUsadoBytes``, ``discoTotalBytes``,
            ``uptimeHostSegundos`` y ``uptimeAppSegundos``. Lo que no se puede leer en este
            sistema va como None.
        """
        ram = self._leerRam()
        disco = self._leerDisco()
        return {
            "cpuPorcentaje": self._leerCpu(),
            "ramPorcentaje": ram["porcentaje"] if ram else None,
            "ramUsadaBytes": ram["usada"] if ram else None,
            "ramTotalBytes": ram["total"] if ram else None,
            "discoPorcentaje": disco["porcentaje"] if disco else None,
            "discoUsadoBytes": disco["usado"] if disco else None,
            "discoTotalBytes": disco["total"] if disco else None,
            "uptimeHostSegundos": self._leerUptimeHost(),
            "uptimeAppSegundos": int(self.reloj() - MOMENTO_ARRANQUE),
        }

    def _leerTiemposCpu(self) -> tuple[int, int] | None:
        """Tiempo total y ocioso acumulado de la CPU segun la primera linea de /proc/stat."""
        try:
            with open(self.rutaProc / "stat", encoding="ascii") as archivo:
                campos = archivo.readline().split()
        except OSError:
            return None
        if not campos or campos[0] != "cpu":
            return None
        valores = [int(valor) for valor in campos[1:]]
        # idle + iowait: esperar al disco no es trabajo de la CPU
        ocioso = valores[3] + (valores[4] if len(valores) > 4 else 0)
        return sum(valores), ocioso

    def _leerCpu(self) -> float | None:
        """Uso de CPU entre la lectura anterior y esta, en porcentaje."""
        with self._candado:
            actual = self._leerTiemposCpu()
            if actual is None:
                return None
            ahora = self.reloj()
            anterior = self._muestraCpu
            if anterior is None or ahora - anterior[0] > MAX_ANTIGUEDAD_MUESTRA_CPU_SEGUNDOS:
                # sin una lectura reciente no hay diferencia que calcular: se toma otra tras una
                # pausa corta en vez de devolver el uso medio desde que arranco el host
                time.sleep(PAUSA_MUESTRA_CPU_SEGUNDOS)
                anterior = (ahora, *actual)
                actual = self._leerTiemposCpu() or actual
                ahora = self.reloj()
            self._muestraCpu = (ahora, *actual)
        return _porcentajeCpu(anterior[1:], actual)

    def _leerRam(self) -> dict | None:
        """RAM total y en uso segun /proc/meminfo (MemAvailable, no MemFree: la cache cuenta como libre)."""
        try:
            with open(self.rutaProc / "meminfo", encoding="ascii") as archivo:
                valores = _parsearMeminfo(archivo)
        except OSError:
            return None
        total = valores.get("MemTotal")
        disponible = valores.get("MemAvailable")
        if not total or disponible is None:
            return None
        usada = total - disponible
        return {"total": total, "usada": usada, "porcentaje": round(usada * 100 / total, 1)}

    def _leerDisco(self) -> dict | None:
        """Ocupacion del sistema de archivos donde vive la app."""
        try:
            uso = shutil.disk_usage(self.rutaDisco)
        except OSError:
            logger.warning("No se pudo leer el uso de disco de %s", self.rutaDisco, exc_info=True)
            return None
        if not uso.total:
            return None
        return {"total": uso.total, "usado": uso.used, "porcentaje": round(uso.used * 100 / uso.total, 1)}

    def _leerUptimeHost(self) -> int | None:
        """Segundos desde que arranco el host, primer campo de /proc/uptime."""
        try:
            with open(self.rutaProc / "uptime", encoding="ascii") as archivo:
                return int(float(archivo.read().split()[0]))
        except (OSError, ValueError, IndexError):
            return None


def _porcentajeCpu(anterior: tuple[int, int], actual: tuple[int, int]) -> float | None:
    """Porcentaje de CPU ocupada entre dos lecturas (total, ocioso) de /proc/stat.

    Args:
        anterior: Tiempos de la lectura previa.
        actual: Tiempos de la lectura nueva.

    Returns:
        El porcentaje con un decimal, o None si entre ambas no ha pasado tiempo de CPU.
    """
    deltaTotal = actual[0] - anterior[0]
    deltaOcioso = actual[1] - anterior[1]
    if deltaTotal <= 0:
        return None
    return round(max(0.0, min(100.0, (deltaTotal - deltaOcioso) * 100 / deltaTotal)), 1)


def _parsearMeminfo(lineas: Iterator[str]) -> dict[str, int]:
    """Convierte las lineas de /proc/meminfo ("MemTotal:  16314744 kB") en bytes por clave."""
    valores = {}
    for linea in lineas:
        clave, _, resto = linea.partition(":")
        partes = resto.split()
        if partes and partes[0].isdigit():
            multiplicador = 1024 if len(partes) > 1 and partes[1] == "kB" else 1
            valores[clave.strip()] = int(partes[0]) * multiplicador
    return valores


# --- IP publica ----------------------------------------------------------------------------


def _clienteHttp() -> httpx.Client:
    """Cliente HTTP por defecto: timeout de la configuracion y sin seguir redirecciones."""
    return httpx.Client(timeout=Config.estadoTimeoutSegundos, follow_redirects=False)


class ConsultorIpPublica:
    """IP con la que el servidor sale a Internet, cacheada.

    Un fallo tambien se cachea, aunque menos tiempo: sin red, cada refresco de la cabecera
    esperaria el timeout entero antes de contestar.

    Args:
        url: Servicio que devuelve la IP en formato ``clave=valor`` (``/cdn-cgi/trace``).
        cacheSegundos: Cuanto se reutiliza una respuesta correcta.
        fabricaCliente: Crea el cliente HTTP; los tests pasan uno con transporte falso.
        reloj: Funcion de tiempo monotono.
    """

    SEGUNDOS_CACHE_FALLO = 60

    def __init__(
        self,
        url: str,
        cacheSegundos: int,
        fabricaCliente: Callable[[], httpx.Client] = _clienteHttp,
        reloj: Callable[[], float] = time.monotonic,
    ) -> None:
        self.url = url
        self.cacheSegundos = cacheSegundos
        self.fabricaCliente = fabricaCliente
        self.reloj = reloj
        self._candado = threading.Lock()
        self._cache: tuple[float, float, dict] | None = None

    def obtener(self) -> dict:
        """IP publica y pais del servidor.

        Returns:
            ``{"ip": str | None, "pais": str | None}``; ambos None si el servicio no responde.
        """
        with self._candado:
            ahora = self.reloj()
            if self._cache and ahora < self._cache[0] + self._cache[1]:
                return self._cache[2]
            datos = self._consultar()
            duracion = self.cacheSegundos if datos["ip"] else self.SEGUNDOS_CACHE_FALLO
            self._cache = (ahora, duracion, datos)
            return datos

    def _consultar(self) -> dict:
        try:
            with self.fabricaCliente() as cliente:
                respuesta = cliente.get(self.url)
                respuesta.raise_for_status()
        except httpx.HTTPError as error:
            logger.warning("No se pudo obtener la IP publica de %s: %s", self.url, error)
            return {"ip": None, "pais": None}
        campos = _parsearTrace(respuesta.text)
        return {"ip": campos.get("ip"), "pais": campos.get("loc")}


def _parsearTrace(texto: str) -> dict[str, str]:
    """Convierte la respuesta de /cdn-cgi/trace ("ip=1.2.3.4\\nloc=ES") en diccionario."""
    return {
        clave.strip(): valor.strip()
        for clave, separador, valor in (linea.partition("=") for linea in texto.splitlines())
        if separador
    }


# --- prueba de velocidad -------------------------------------------------------------------


class PruebaVelocidad:
    """Mide latencia, bajada y subida del servidor contra ``speed.cloudflare.com``.

    Solo corre una prueba a la vez y no se repite antes de ``esperaSegundos``: cada una mueve
    decenas de MB y cualquiera que abra la web puede lanzarla.

    Args:
        urlBase: Raiz del servicio, con ``/__down`` y ``/__up``.
        bytesBajada: Tope de bytes a descargar.
        bytesSubida: Tope de bytes a subir.
        segundosMaximos: Tope de tiempo de cada fase; en lineas lentas corta antes del tope de bytes.
        esperaSegundos: Tiempo minimo entre dos pruebas.
        rutaResultado: Donde se guarda el ultimo resultado.
        fabricaCliente: Crea el cliente HTTP.
        reloj: Funcion de tiempo monotono de alta resolucion.

    Example:
        >>> prueba = crearPruebaVelocidad()
        >>> prueba.ejecutar()["bajadaMbps"]
        312.4
    """

    def __init__(
        self,
        urlBase: str,
        bytesBajada: int,
        bytesSubida: int,
        segundosMaximos: float,
        esperaSegundos: int,
        rutaResultado: Path = RUTA_RESULTADO_VELOCIDAD,
        fabricaCliente: Callable[[], httpx.Client] = _clienteHttp,
        reloj: Callable[[], float] = time.perf_counter,
    ) -> None:
        self.urlBase = urlBase.rstrip("/")
        self.bytesBajada = bytesBajada
        self.bytesSubida = bytesSubida
        self.segundosMaximos = segundosMaximos
        self.esperaSegundos = esperaSegundos
        self.rutaResultado = rutaResultado
        self.fabricaCliente = fabricaCliente
        self.reloj = reloj
        self._candado = threading.Lock()
        self._ultimoFin: float | None = None

    def ultimoResultado(self) -> dict | None:
        """Ultimo resultado guardado, o None si nunca se ha medido o el fichero no vale."""
        try:
            with open(self.rutaResultado, encoding="utf-8") as archivo:
                datos = json.load(archivo)
        except FileNotFoundError:
            return None
        except (OSError, ValueError):
            logger.warning("Resultado de velocidad ilegible en %s", self.rutaResultado, exc_info=True)
            return None
        return datos if isinstance(datos, dict) else None

    def ejecutar(self) -> dict:
        """Lanza una prueba completa y guarda el resultado.

        Returns:
            ``{"latenciaMs", "jitterMs", "bajadaMbps", "subidaMbps", "medidoEn"}``.

        Raises:
            ErrorEstado: 409 si ya hay una en curso, 429 si la anterior es demasiado reciente,
                502 si el servicio de medida no responde.
        """
        if not self._candado.acquire(blocking=False):
            raise ErrorEstado("Ya hay una prueba de velocidad en curso.", 409)
        try:
            self._comprobarEspera()
            resultado = self._medir()
            self._ultimoFin = self.reloj()
            self._guardar(resultado)
            return resultado
        finally:
            self._candado.release()

    def _comprobarEspera(self) -> None:
        if self._ultimoFin is None:
            return
        restante = self.esperaSegundos - (self.reloj() - self._ultimoFin)
        if restante > 0:
            segundos = int(restante) + 1
            raise ErrorEstado(f"Espera {segundos} s antes de repetir la prueba.", 429, segundos)

    def _medir(self) -> dict:
        try:
            with self.fabricaCliente() as cliente:
                latencias = self._medirLatencias(cliente)
                bajada = self._medirBajada(cliente)
                subida = self._medirSubida(cliente)
        except httpx.HTTPError as error:
            # el fallo tambien cuenta para la espera: si no, reintentar sin red seria gratis
            self._ultimoFin = self.reloj()
            logger.warning("Prueba de velocidad fallida contra %s: %s", self.urlBase, error)
            raise ErrorEstado("El servicio de medida no responde; prueba mas tarde.", 502) from error
        return {
            "latenciaMs": round(min(latencias), 1),
            "jitterMs": round(_jitter(latencias), 1),
            "bajadaMbps": bajada,
            "subidaMbps": subida,
            "medidoEn": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }

    def _medirLatencias(self, cliente: httpx.Client) -> list[float]:
        """Ida y vuelta de peticiones vacias, en ms, sobre la conexion ya abierta.

        La primera abre la conexion TLS y no cuenta: mediria el apreton de manos, no el ping.
        """
        cliente.get(f"{self.urlBase}/__down", params={"bytes": 0}).raise_for_status()
        latencias = []
        for _ in range(MUESTRAS_LATENCIA):
            inicio = self.reloj()
            cliente.get(f"{self.urlBase}/__down", params={"bytes": 0}).raise_for_status()
            latencias.append((self.reloj() - inicio) * 1000)
        return latencias

    def _medirBajada(self, cliente: httpx.Client) -> float:
        """Descarga hasta ``bytesBajada`` o ``segundosMaximos`` y devuelve los Mbps."""
        recibidos = 0
        inicio = self.reloj()
        with cliente.stream("GET", f"{self.urlBase}/__down", params={"bytes": self.bytesBajada}) as respuesta:
            respuesta.raise_for_status()
            for trozo in respuesta.iter_bytes(TAMANO_TROZO_BAJADA):
                recibidos += len(trozo)
                if self.reloj() - inicio >= self.segundosMaximos:
                    break
        return _mbps(recibidos, self.reloj() - inicio)

    def _medirSubida(self, cliente: httpx.Client) -> float:
        """Sube hasta ``bytesSubida`` o ``segundosMaximos`` y devuelve los Mbps."""
        enviados = 0
        inicio = self.reloj()

        def generarCuerpo() -> Iterator[bytes]:
            nonlocal enviados
            trozo = bytes(TAMANO_TROZO_SUBIDA)
            while enviados < self.bytesSubida and self.reloj() - inicio < self.segundosMaximos:
                yield trozo
                enviados += len(trozo)

        respuesta = cliente.post(
            f"{self.urlBase}/__up", content=generarCuerpo(), headers={"Content-Type": "application/octet-stream"}
        )
        respuesta.raise_for_status()
        return _mbps(enviados, self.reloj() - inicio)

    def _guardar(self, resultado: dict) -> None:
        # se escribe a un temporal y se renombra: un corte a mitad no deja un JSON a medias
        try:
            self.rutaResultado.parent.mkdir(parents=True, exist_ok=True)
            temporal = self.rutaResultado.with_suffix(".tmp")
            temporal.write_text(json.dumps(resultado), encoding="utf-8")
            temporal.replace(self.rutaResultado)
        except OSError:
            logger.warning("No se pudo guardar el resultado de velocidad en %s", self.rutaResultado, exc_info=True)


def _mbps(bytesTransferidos: int, segundos: float) -> float:
    """Megabits por segundo con un decimal; 0 si no ha pasado tiempo medible."""
    if segundos <= 0:
        return 0.0
    return round(bytesTransferidos * 8 / segundos / 1_000_000, 1)


def _jitter(latencias: list[float]) -> float:
    """Variacion media entre latencias consecutivas, como la definen los test de velocidad habituales."""
    if len(latencias) < 2:
        return 0.0
    return statistics.fmean(abs(b - a) for a, b in zip(latencias, latencias[1:]))


# --- instancias compartidas (Singleton de modulo: la cache y el candado deben ser unicos) ---


def crearPruebaVelocidad() -> PruebaVelocidad:
    """Prueba de velocidad con los ajustes de config.ini (Factory)."""
    return PruebaVelocidad(
        urlBase=Config.velocidadUrl,
        bytesBajada=Config.velocidadMbBajada * BYTES_POR_MB,
        bytesSubida=Config.velocidadMbSubida * BYTES_POR_MB,
        segundosMaximos=Config.velocidadSegundosMax,
        esperaSegundos=Config.velocidadEsperaSegundos,
    )


lectorSistema = LectorSistema()
consultorIp = ConsultorIpPublica(Config.ipPublicaUrl, Config.ipPublicaCacheSegundos)
pruebaVelocidad = crearPruebaVelocidad()
