import configparser
import logging
import os

logger = logging.getLogger(__name__)

parser = configparser.ConfigParser()
parser.read(os.path.join(os.path.dirname(__file__), "config.ini"))


def _leerBool(seccion, clave, porDefecto):
    return parser.getboolean(seccion, clave, fallback=porDefecto)


def _entero(valor, nombre, porDefecto, minimo=None):
    """Convierte a entero un valor de config.ini o del entorno sin tumbar el arranque.

    Un valor no numerico o por debajo del minimo se avisa en el log y se sustituye por el
    valor por defecto: arrancar con un ajuste razonable es mejor que un import con traza.

    Args:
        valor: Texto o numero leido de la configuracion.
        nombre: Nombre del ajuste, para el mensaje de aviso.
        porDefecto: Valor que se usa si el ajuste no es valido.
        minimo: Valor minimo aceptado, o None si no hay.

    Returns:
        El entero validado o el valor por defecto.
    """
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        logger.warning("Valor no numerico %r en %s; se usa %s", valor, nombre, porDefecto)
        return porDefecto
    if minimo is not None and numero < minimo:
        logger.warning("Valor %s en %s por debajo del minimo %s; se usa %s", numero, nombre, minimo, porDefecto)
        return porDefecto
    return numero


def _leerInt(seccion, clave, porDefecto, minimo=None):
    return _entero(parser.get(seccion, clave, fallback=porDefecto), f"[{seccion}] {clave}", porDefecto, minimo)


def _leerStr(seccion, clave, porDefecto):
    return parser.get(seccion, clave, fallback=porDefecto)


class Config:
    # servidor: variables de entorno tienen prioridad sobre config.ini, util en Docker
    host = os.environ.get("WEBTOOLS_HOST", _leerStr("server", "host", "0.0.0.0"))
    port = int(os.environ.get("WEBTOOLS_PORT", _leerInt("server", "port", 8580)))
    debug = os.environ.get("FLASK_DEBUG", str(_leerBool("server", "debug", False))).lower() in ("1", "true")
    # nombres extra aceptados en la cabecera Host (ver app._hostPermitido); las IPs y localhost
    # siempre valen, asi que vacio no deja fuera a quien entra por IP
    hostsPermitidos = frozenset(
        nombre.strip().lower().rstrip(".") for nombre in _leerStr("server", "hostsPermitidos", "").split(",") if nombre.strip()
    )

    secretKey = os.environ.get("SECRET_KEY", _leerStr("app", "secretKey", "dev-secret-key-change-in-production"))
    maxContentLength = _leerInt("app", "maxUploadMb", 32, 1) * 1024 * 1024

    # donde el limitador guarda las cuentas por IP. "memory://" las tiene en la memoria del
    # proceso, que es correcto porque la app corre en uno solo (ver el CMD del Dockerfile);
    # repartirla en varios workers exige un contador compartido, p. ej. redis://redis:6379
    rateLimitStorageUri = _leerStr("app", "rateLimitStorageUri", "memory://")

    # contrasena de la pantalla de ajustes. Vacia = sin contrasena, como hasta ahora. Puesta,
    # se pide antes de entrar a /ajustes y de recargar herramientas o actualizar la aplicacion
    # "or" y no el valor por defecto de os.environ.get: docker-compose pasa siempre la
    # variable, vacia si nadie la define, y esa cadena vacia pisaba lo puesto en config.ini
    ajustesPassword = os.environ.get("AJUSTES_PASSWORD") or _leerStr("app", "ajustesPassword", "")
    # dias que el navegador sigue dentro de Ajustes sin volver a pedir la contrasena; cada
    # visita renueva el plazo
    ajustesSesionDias = _leerInt("app", "ajustesSesionDias", 30, 1)

    osintTimeoutSegundos = _leerInt("osint", "timeoutSegundos", 5, 1)
    geolocalizacionUrl = _leerStr("osint", "geolocalizacionUrl", "http://ip-api.com/json/")
    # de donde se refresca la lista de sitios de "Buscar Usuario". Vacia = solo la copia del repo
    sherlockSitiosUrl = _leerStr(
        "osint", "sherlockSitiosUrl",
        "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json",
    )

    # por defecto NO: las herramientas OSINT que visitan una URL o un host ajeno rechazan IPs
    # privadas, de loopback y de enlace local (SSRF); true las permite, para una red de laboratorio
    osintPermitirRedesInternas = _leerBool("osint", "permitirRedesInternas", False)

    # limites de entrada y de cuota. Cada herramienta lee el suyo en vez de un numero fijo
    maxCaracteresCampo = _leerInt("limites", "maxCaracteresCampo", 1_000_000, 1)
    maxPuertos = _leerInt("limites", "maxPuertos", 1024, 1)
    maxCantidadBip39 = _leerInt("limites", "maxCantidadBip39", 10, 1)
    rateLimitDefecto = _leerStr("limites", "rateLimitDefecto", "20 per minute")
    rateLimitOsint = _leerStr("limites", "rateLimitOsint", "15 per minute")
    rateLimitPesadas = _leerStr("limites", "rateLimitPesadas", "3 per minute")
    maxStreamsVlc = _leerInt("limites", "maxStreamsVlc", 4, 1)

    # proceso aislado de Analisis de Archivos (ver categories/archivos/sandbox.py)
    sandboxPlazoSegundos = _leerInt("sandbox", "plazoSegundos", 60, 1)
    # ocultar un archivo en una imagen de 40 Mpx (el tope) reserva casi 1 GB, y el limite cuenta
    # ademas las bibliotecas cargadas
    sandboxMemoriaMb = _leerInt("sandbox", "memoriaMb", 1536, 256)
    # True: si el kernel no puede cortar la red y el disco al proceso, no se analiza nada
    sandboxExigirAislamiento = _leerBool("sandbox", "exigirAislamiento", True)

    # por defecto NO: sin un proxy inverso delante que la reescriba, la cabecera la pone quien
    # hace la peticion, y cualquiera podria cambiarla en cada llamada para saltarse el limite
    confiarXForwardedFor = os.environ.get(
        "WEBTOOLS_CONFIAR_X_FORWARDED_FOR", str(_leerBool("proxy", "confiarXForwardedFor", False))
    ).lower() in ("1", "true")

    # HTTPS con Caddy delante (solo Docker). La URL de la API de admin la fija
    # docker-compose.yml; vacia significa que no hay Caddy (install.sh, desarrollo) y el
    # panel de HTTPS se queda en modo informativo
    caddyAdminUrl = os.environ.get("CADDY_ADMIN_URL", "").rstrip("/")
    # nombre del servicio de la app en la red de Compose: a donde reenvia Caddy
    caddyUpstreamHost = os.environ.get("WEBTOOLS_UPSTREAM_HOST", "webtools")
    # puerto HTTPS que Docker publica AHORA. El elegido en Ajustes se guarda en
    # data/tls/estado.json y lo publican docker-up.sh y docker-update.sh
    puertoHttps = int(os.environ.get("CADDY_HTTPS_PORT") or _leerInt("https", "puerto", 8543))
    # IP del servidor en la LAN, calculada en el host por docker-up.sh: desde dentro del
    # contenedor solo se ve la red de Compose, y es el nombre que hay que meter en el certificado
    lanIp = os.environ.get("WEBTOOLS_LAN_IP", "").strip()

    # actualizaciones: repositorio contra el que se compara la version instalada y si la app
    # puede aplicarlas ella misma con git pull (desactivalo si el servidor no debe tocar el codigo)
    repoGithub = _leerStr("actualizaciones", "repoGithub", "FranciscoFdez05/WebsTools")
    # rama de la que se lee la version publicada: la misma que trae git pull al actualizar
    ramaGithub = _leerStr("actualizaciones", "rama", "main")
    actualizacionesCacheSegundos = _leerInt("actualizaciones", "cacheSegundos", 3600, 0)
    actualizacionesTimeoutSegundos = _leerInt("actualizaciones", "timeoutSegundos", 5, 1)
    # metricas de la cabecera (ver estado_servidor.py): IP publica del servidor y prueba de
    # velocidad de su conexion. Los topes de MB y segundos acotan lo que gasta cada prueba
    estadoTimeoutSegundos = _leerInt("estado", "timeoutSegundos", 10, 1)
    ipPublicaUrl = _leerStr("estado", "ipPublicaUrl", "https://www.cloudflare.com/cdn-cgi/trace")
    ipPublicaCacheSegundos = _leerInt("estado", "ipPublicaCacheSegundos", 600, 0)
    velocidadUrl = _leerStr("estado", "velocidadUrl", "https://speed.cloudflare.com")
    velocidadMbBajada = _leerInt("estado", "velocidadMbBajada", 25, 1)
    velocidadMbSubida = _leerInt("estado", "velocidadMbSubida", 10, 1)
    velocidadSegundosMax = _leerInt("estado", "velocidadSegundosMax", 10, 1)
    velocidadEsperaSegundos = _leerInt("estado", "velocidadEsperaSegundos", 60, 0)

    # WEBTOOLS_PERMITIR_APLICAR=false lo pone docker-compose: alli el codigo va en solo lectura
    permitirAplicarActualizacion = os.environ.get(
        "WEBTOOLS_PERMITIR_APLICAR", str(_leerBool("actualizaciones", "permitirAplicar", True))
    ).lower() in ("1", "true")


CLAVE_INSEGURA = "dev-secret-key-change-in-production"


def claveEsInsegura():
    """True si la app va a firmar las sesiones con la clave de ejemplo del repositorio."""
    return Config.secretKey == CLAVE_INSEGURA
