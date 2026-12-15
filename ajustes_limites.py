"""Limites de la aplicacion editables desde Ajustes > Limites.

**Donde se guardan.** En `data/ajustes/limites.json`, con la misma forma que config.ini
(`{seccion: {clave: valor}}`). config.py lo superpone a config.ini al arrancar, asi que lo
elegido en la web gana. Solo se guardan los valores que difieren de config.ini: si alguien
edita config.ini despues, los limites que nunca se tocaron desde la web siguen ese archivo.

**Cuando se aplican.** Al guardar se escriben en `Config`, que es donde los lee cada
herramienta en el momento de usarlos. Los pocos que se leen una sola vez al cargar un modulo
(`aplicacion == "recarga"`) necesitan pulsar Actualizar herramientas o reiniciar.
"""

import configparser
import json
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path

from limits import parse_many

from config import BYTES_POR_MB, RUTA_CONFIG_INI, RUTA_LIMITES_WEB, SUBIDA_MAXIMA_CONFIGURABLE_MB, Config

log = logging.getLogger(__name__)

TIPO_ENTERO = "entero"
TIPO_RATE_LIMIT = "rateLimit"
TIPO_BOOLEANO = "booleano"
# los mismos textos que acepta ConfigParser.getboolean, para leer igual config.ini y la web
TEXTOS_VERDADERO = frozenset({"1", "yes", "true", "on"})
TEXTOS_FALSO = frozenset({"0", "no", "false", "off"})
APLICACION_INMEDIATA = "inmediata"
APLICACION_RECARGA = "recarga"
# un rate limit razonable cabe holgado; mas largo solo puede ser basura o un intento de abuso
LONGITUD_MAXIMA_RATE_LIMIT = 100
PERMISOS_ARCHIVO = 0o600


class ErrorLimite(ValueError):
    """Un valor enviado desde Ajustes no es valido; el mensaje se muestra tal cual."""


@dataclass(frozen=True)
class Limite:
    """Un ajuste de config.ini que se puede cambiar desde la web.

    Attributes:
        seccion: Seccion de config.ini.
        clave: Clave dentro de la seccion; tambien es el nombre del campo en la web.
        atributo: Atributo de `Config` que lo expone a la aplicacion.
        grupo: Titulo del bloque en el que se muestra.
        etiqueta: Nombre visible.
        ayuda: Explicacion corta bajo el campo.
        porDefecto: Valor si config.ini no lo define; el mismo que usa config.py.
        tipo: TIPO_ENTERO, TIPO_RATE_LIMIT o TIPO_BOOLEANO.
        minimo: Minimo aceptado (solo enteros).
        maximo: Maximo aceptado (solo enteros).
        aplicacion: APLICACION_INMEDIATA o APLICACION_RECARGA.
    """

    seccion: str
    clave: str
    atributo: str
    grupo: str
    etiqueta: str
    ayuda: str
    porDefecto: int | str | bool
    tipo: str = TIPO_ENTERO
    minimo: int | None = None
    maximo: int | None = None
    aplicacion: str = APLICACION_INMEDIATA


GRUPO_ENTRADAS = "Subidas y campos"
GRUPO_HERRAMIENTAS = "Herramientas"
GRUPO_SANDBOX = "Analisis de archivos"
GRUPO_PETICIONES = "Peticiones por IP"

LIMITES: tuple[Limite, ...] = (
    Limite(
        "app", "maxUploadMb", "maxUploadMb", GRUPO_ENTRADAS, "Subida maxima (MB)",
        # el archivo se lee entero en memoria y se pasa al proceso aislado: por encima de la
        # mitad de su memoria el analisis puede fallar aunque la subida se acepte
        "Tamano maximo de cada peticion. Conviene que no pase de la mitad de la memoria del sandbox.",
        256, minimo=1, maximo=SUBIDA_MAXIMA_CONFIGURABLE_MB,
    ),
    Limite(
        "limites", "maxCaracteresCampo", "maxCaracteresCampo", GRUPO_ENTRADAS, "Caracteres por campo",
        "Maximo de caracteres de cada campo de texto.", 1_000_000, minimo=1, maximo=10_000_000_000,
    ),
    Limite(
        "limites", "maxPuertos", "maxPuertos", GRUPO_HERRAMIENTAS, "Puertos por escaneo",
        "Se aplica al pulsar Actualizar herramientas (Sistema) o al reiniciar.",
        1024, minimo=1, maximo=65535, aplicacion=APLICACION_RECARGA,
    ),
    Limite(
        "limites", "maxStreamsVlc", "maxStreamsVlc", GRUPO_HERRAMIENTAS, "Streams VLC a la vez",
        "Cada stream ocupa un hilo de gunicorn (8 por defecto) mientras se reproduce.",
        4, minimo=1, maximo=64,
    ),
    Limite(
        "osint", "timeoutSegundos", "osintTimeoutSegundos", GRUPO_HERRAMIENTAS, "Timeout OSINT (s)",
        "Espera maxima de cada consulta de red de las herramientas OSINT.", 5, minimo=1, maximo=120,
    ),
    Limite(
        "sandbox", "plazoSegundos", "sandboxPlazoSegundos", GRUPO_SANDBOX, "Plazo (s)",
        "Pasado este tiempo se mata el proceso que analiza el archivo.", 60, minimo=1, maximo=3600,
    ),
    Limite(
        "sandbox", "memoriaMb", "sandboxMemoriaMb", GRUPO_SANDBOX, "Memoria (MB)",
        "Memoria maxima del proceso de analisis (solo Linux). Con menos de 1536 pueden fallar "
        "las imagenes cercanas a 40 megapixeles.", 1536, minimo=256, maximo=65536,
    ),
    Limite(
        "sandbox", "maxMegapixeles", "maxMegapixeles", GRUPO_SANDBOX, "Megapixeles por imagen",
        "Las imagenes mas grandes se rechazan. Si lo subes, sube tambien la memoria.",
        100, minimo=1, maximo=10_000,
    ),
    Limite(
        "sandbox", "maxSimultaneos", "sandboxMaxSimultaneos", GRUPO_SANDBOX, "Procesos a la vez",
        "Analisis simultaneos (archivos, Leer QR, regex). Cada uno puede usar la memoria de arriba.",
        3, minimo=1, maximo=64,
    ),
    Limite(
        "sandbox", "esperaSegundos", "sandboxEsperaSegundos", GRUPO_SANDBOX, "Espera de turno (s)",
        "Tiempo que una peticion espera a que quede un proceso libre antes de responder 503.",
        10, minimo=1, maximo=600,
    ),
    Limite(
        "sandbox", "maxEnEspera", "sandboxMaxEnEspera", GRUPO_SANDBOX, "Peticiones en espera",
        "Cuantas pueden esperar turno a la vez; cada una ocupa un hilo de gunicorn. Las demas, 503 al momento.",
        3, minimo=1, maximo=64,
    ),
    Limite(
        "sandbox", "exigirAislamiento", "sandboxExigirAislamiento", GRUPO_SANDBOX, "Exigir aislamiento",
        # desactivarlo es lo unico de esta pantalla que baja la seguridad: se avisa claro
        "Si el kernel no puede cortar la red y el disco al proceso, no se analiza (503). "
        "Desactivado, un archivo malicioso que explote un fallo podria leer el .env.",
        True, tipo=TIPO_BOOLEANO,
    ),
    Limite(
        "sandbox", "servidorFork", "sandboxServidorFork", GRUPO_SANDBOX, "Servidor de fork",
        "Solo Linux: crea cada proceso con las bibliotecas ya cargadas (~20 ms en vez de ~300 ms). "
        "Si falla se vuelve solo al proceso nuevo.",
        True, tipo=TIPO_BOOLEANO,
    ),
    Limite(
        "limites", "rateLimitDefecto", "rateLimitDefecto", GRUPO_PETICIONES, "General",
        "Formato de Flask-Limiter, p. ej. 20 per minute.", "20 per minute", tipo=TIPO_RATE_LIMIT,
    ),
    Limite(
        "limites", "rateLimitOsint", "rateLimitOsint", GRUPO_PETICIONES, "OSINT",
        "Herramientas OSINT.", "15 per minute", tipo=TIPO_RATE_LIMIT,
    ),
    Limite(
        "limites", "rateLimitPesadas", "rateLimitPesadas", GRUPO_PETICIONES, "Pesadas",
        "Buscar usuario, comprobar email, puertos, typosquatting, traceroute, barrido LAN y macros.",
        "3 per minute", tipo=TIPO_RATE_LIMIT,
    ),
)

LIMITES_POR_CLAVE: dict[str, Limite] = {limite.clave: limite for limite in LIMITES}
GRUPOS: tuple[str, ...] = tuple(dict.fromkeys(limite.grupo for limite in LIMITES))


class AlmacenLimites:
    """Repository de los limites elegidos desde la web.

    Args:
        ruta: Archivo JSON con la forma {seccion: {clave: valor}}.
    """

    def __init__(self, ruta: Path):
        self.ruta = ruta

    def leer(self) -> dict[str, dict[str, object]]:
        """Devuelve los limites guardados, o un dict vacio si no hay o el archivo esta roto.

        Returns:
            Los valores guardados por seccion.
        """
        try:
            datos = json.loads(self.ruta.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {}
        except (OSError, ValueError):
            log.exception("No se pudo leer %s; se ignora", self.ruta)
            return {}
        if not isinstance(datos, dict):
            return {}
        return {seccion: dict(valores) for seccion, valores in datos.items() if isinstance(valores, dict)}

    def guardar(self, datos: dict[str, dict[str, object]]) -> None:
        """Escribe los limites de forma atomica; sin ninguno, borra el archivo.

        Args:
            datos: Valores por seccion.

        Raises:
            OSError: Si no se puede escribir en data/.
        """
        if not any(datos.values()):
            self.ruta.unlink(missing_ok=True)
            return
        self.ruta.parent.mkdir(parents=True, exist_ok=True)
        rutaTemporal = self.ruta.with_suffix(".tmp")
        descriptor = os.open(rutaTemporal, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, PERMISOS_ARCHIVO)
        with os.fdopen(descriptor, "w", encoding="utf-8") as archivo:
            json.dump({seccion: valores for seccion, valores in datos.items() if valores}, archivo, indent=2)
        os.replace(rutaTemporal, self.ruta)


almacen = AlmacenLimites(Path(RUTA_LIMITES_WEB))
_cerrojo = threading.Lock()


def validar(limite: Limite, valor: object) -> int | str:
    """Convierte y comprueba un valor enviado desde la web.

    Args:
        limite: Ajuste al que corresponde.
        valor: Valor recibido (numero o texto).

    Returns:
        El valor normalizado: entero, o rate limit sin espacios sobrantes.

    Raises:
        ErrorLimite: Si el valor no es valido para ese ajuste.
    """
    if limite.tipo == TIPO_RATE_LIMIT:
        texto = valor.strip() if isinstance(valor, str) else ""
        if not texto or len(texto) > LONGITUD_MAXIMA_RATE_LIMIT:
            raise ErrorLimite(f"{limite.etiqueta}: indica un limite como 20 per minute.")
        try:
            parse_many(texto)
        except ValueError as error:
            raise ErrorLimite(f"{limite.etiqueta}: formato no valido ({texto}). Ejemplo: 20 per minute.") from error
        return texto

    if limite.tipo == TIPO_BOOLEANO:
        if isinstance(valor, bool):
            return valor
        texto = valor.strip().lower() if isinstance(valor, str) else ""
        if texto in TEXTOS_VERDADERO or texto in TEXTOS_FALSO:
            return texto in TEXTOS_VERDADERO
        raise ErrorLimite(f"{limite.etiqueta}: debe ser activado o desactivado (true o false).")

    # bool es subclase de int: true no puede colarse como 1
    if isinstance(valor, bool) or not isinstance(valor, (int, str)):
        raise ErrorLimite(f"{limite.etiqueta}: debe ser un numero entero.")
    try:
        numero = int(valor)
    except ValueError as error:
        raise ErrorLimite(f"{limite.etiqueta}: debe ser un numero entero.") from error
    if not limite.minimo <= numero <= limite.maximo:
        raise ErrorLimite(f"{limite.etiqueta}: debe estar entre {limite.minimo} y {limite.maximo}.")
    return numero


def valorDeConfigIni(limite: Limite, ruta: str = RUTA_CONFIG_INI) -> int | str:
    """Valor que tendria el ajuste solo con config.ini, sin lo guardado desde la web.

    Args:
        limite: Ajuste a consultar.
        ruta: config.ini a leer.

    Returns:
        El valor de config.ini, o el de por defecto si falta o no es valido.
    """
    parserIni = configparser.ConfigParser()
    parserIni.read(ruta)
    texto = parserIni.get(limite.seccion, limite.clave, fallback=None)
    if texto is None:
        return limite.porDefecto
    try:
        return validar(limite, texto)
    except ErrorLimite:
        return limite.porDefecto


def valorActual(limite: Limite) -> int | str:
    """Valor vigente del ajuste, tal como lo usa la aplicacion ahora."""
    return getattr(Config, limite.atributo)


def _aplicar(limite: Limite, valor: int | str) -> None:
    setattr(Config, limite.atributo, valor)
    if limite.atributo == "maxUploadMb":
        # el resto de la app (Flask, mensajes de error, tests) usa el valor en bytes
        Config.maxContentLength = valor * BYTES_POR_MB


def describirLimites() -> list[dict]:
    """Limites agrupados como los pinta la pantalla de Ajustes.

    Returns:
        Lista de grupos {"nombre", "limites"}; cada limite lleva su valor vigente, el de
        config.ini y si esta cambiado desde la web.
    """
    guardados = almacen.leer()
    grupos = []
    for nombreGrupo in GRUPOS:
        limites = [
            {
                "clave": limite.clave,
                "etiqueta": limite.etiqueta,
                "ayuda": limite.ayuda,
                "tipo": limite.tipo,
                "minimo": limite.minimo,
                "maximo": limite.maximo,
                "aplicacion": limite.aplicacion,
                "valor": valorActual(limite),
                "valorIni": valorDeConfigIni(limite),
                "personalizado": limite.clave in guardados.get(limite.seccion, {}),
            }
            for limite in LIMITES
            if limite.grupo == nombreGrupo
        ]
        grupos.append({"nombre": nombreGrupo, "limites": limites})
    return grupos


def guardarLimites(cambios: dict[str, object]) -> list[str]:
    """Valida, guarda y aplica los limites enviados desde Ajustes.

    Todo o nada: si un valor no es valido no se guarda ninguno. Un valor igual al de
    config.ini se quita del archivo, para que vuelva a mandar config.ini.

    Args:
        cambios: {clave: valor}. Las claves ausentes no se tocan.

    Returns:
        Claves que requieren recargar herramientas o reiniciar para tener efecto.

    Raises:
        ErrorLimite: Si hay una clave desconocida o un valor no valido.
    """
    desconocidas = sorted(set(cambios) - set(LIMITES_POR_CLAVE))
    if desconocidas:
        raise ErrorLimite(f"Ajustes desconocidos: {', '.join(desconocidas)}.")
    validados = {clave: validar(LIMITES_POR_CLAVE[clave], valor) for clave, valor in cambios.items()}

    with _cerrojo:
        guardados = almacen.leer()
        pendientes = []
        for clave, valor in validados.items():
            limite = LIMITES_POR_CLAVE[clave]
            seccion = guardados.setdefault(limite.seccion, {})
            if valor == valorDeConfigIni(limite):
                seccion.pop(clave, None)
            else:
                seccion[clave] = valor
            if valor != valorActual(limite) and limite.aplicacion == APLICACION_RECARGA:
                pendientes.append(clave)
        # primero a disco: si no se puede escribir, lo vigente no debe diferir de lo guardado
        almacen.guardar(guardados)
        for clave, valor in validados.items():
            _aplicar(LIMITES_POR_CLAVE[clave], valor)
    log.warning("Limites cambiados desde Ajustes: %s", validados)
    return pendientes


def restablecerLimites() -> list[str]:
    """Borra lo guardado desde la web y vuelve a los valores de config.ini.

    Returns:
        Claves que requieren recargar herramientas o reiniciar para tener efecto.
    """
    with _cerrojo:
        # primero a disco, como en guardarLimites
        almacen.guardar({})
        pendientes = []
        for limite in LIMITES:
            valor = valorDeConfigIni(limite)
            if valor != valorActual(limite) and limite.aplicacion == APLICACION_RECARGA:
                pendientes.append(limite.clave)
            _aplicar(limite, valor)
    log.warning("Limites restablecidos a los de config.ini")
    return pendientes
