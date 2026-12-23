import configparser
import json
import logging
import os

logger = logging.getLogger(__name__)

RUTA_CONFIG_INI = os.path.join(os.path.dirname(__file__), "config.ini")
# limites cambiados desde Ajustes > Limites (ver ajustes_limites.py). Ganan a config.ini; data/
# no esta versionado y en Docker es el unico directorio en el que la app puede escribir
RUTA_LIMITES_WEB = os.path.join(os.path.dirname(__file__), "data", "ajustes", "limites.json")
BYTES_POR_MB = 1024 * 1024
# 1 TB: el mayor limite de subida que se puede elegir en Ajustes, global o de una cuenta
SUBIDA_MAXIMA_CONFIGURABLE_MB = 1024 * 1024


def leerLimitesWeb(ruta: str = RUTA_LIMITES_WEB) -> dict[str, dict[str, str]]:
    """Lee los limites guardados desde Ajustes, con la forma {seccion: {clave: valor}}.

    Un archivo roto no puede impedir el arranque: se avisa en el log y se sigue solo con
    config.ini.

    Args:
        ruta: Archivo JSON escrito por ajustes_limites.

    Returns:
        Los valores como texto, listos para ConfigParser.read_dict; vacio si no hay archivo.
    """
    try:
        with open(ruta, encoding="utf-8") as archivo:
            datos = json.load(archivo)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        logger.exception("No se pudo leer %s; se usa solo config.ini", ruta)
        return {}
    if not isinstance(datos, dict):
        logger.warning("%s no contiene un objeto JSON; se ignora", ruta)
        return {}
    return {
        str(seccion): {str(clave): str(valor) for clave, valor in valores.items()}
        for seccion, valores in datos.items()
        if isinstance(valores, dict)
    }


parser = configparser.ConfigParser()
parser.read(RUTA_CONFIG_INI)
parser.read_dict(leerLimitesWeb())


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
    maxUploadMb = _leerInt("app", "maxUploadMb", 256, 1)
    maxContentLength = maxUploadMb * BYTES_POR_MB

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
    # errores distintos que guarda el panel Dev de la cabecera (ver registro_errores)
    devMaxErrores = _leerInt("dev", "maxErrores", 100, 1)
    # lineas de log que guarda en memoria la pestana Logs del panel Dev (ver registro_logs)
    devMaxLineasLog = _leerInt("dev", "maxLineasLog", 2000, 1)
    # nivel minimo que entra en esa pestana; la consola sigue mostrando solo WARNING o mas
    devNivelLogs = _leerStr("dev", "nivelLogs", "INFO").strip().upper()

    osintTimeoutSegundos = _leerInt("osint", "timeoutSegundos", 5, 1)
    geolocalizacionUrl = _leerStr("osint", "geolocalizacionUrl", "http://ip-api.com/json/")
    # de donde se refresca la lista de sitios de "Buscar Usuario". Vacia = solo la copia del repo
    sherlockSitiosUrl = _leerStr(
        "osint", "sherlockSitiosUrl",
        "https://raw.githubusercontent.com/sherlock-project/sherlock/master/sherlock_project/resources/data.json",
    )

    # claves de la herramienta Reputacion para quien no ponga la suya. Vacias = cada uno la suya.
    # "or" por lo mismo que ajustesPassword: docker-compose pasa la variable vacia si no se define
    virusTotalClave = os.environ.get("VIRUSTOTAL_API_KEY", "").strip() or _leerStr("osint", "virusTotalClave", "").strip()
    abuseIpdbClave = os.environ.get("ABUSEIPDB_API_KEY", "").strip() or _leerStr("osint", "abuseIpdbClave", "").strip()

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

    # Compartir por QR (Descargas): archivos cifrados en el navegador que esperan en data/ a que
    # alguien los recoja. Los topes evitan que cualquiera que abra la web llene el disco
    compartirMaxTotalMb = _leerInt("compartir", "maxTotalMb", 1024, 1)
    compartirMaxActivos = _leerInt("compartir", "maxActivos", 50, 1)

    # proceso aislado de Analisis de Archivos (ver categories/archivos/sandbox.py)
    sandboxPlazoSegundos = _leerInt("sandbox", "plazoSegundos", 60, 1)
    # ocultar un archivo en una imagen de 40 Mpx (el tope) reserva casi 1 GB, y el limite cuenta
    # ademas las bibliotecas cargadas
    sandboxMemoriaMb = _leerInt("sandbox", "memoriaMb", 1536, 256)
    # una imagen de pocos KB puede declarar miles de millones de pixeles y agotar la memoria
    maxMegapixeles = _leerInt("sandbox", "maxMegapixeles", 100, 1)
    # True: si el kernel no puede cortar la red y el disco al proceso, no se analiza nada
    sandboxExigirAislamiento = _leerBool("sandbox", "exigirAislamiento", True)
    # cada proceso puede llegar a memoriaMb: sin tope, los hilos de gunicorn a la vez podrian
    # pedir varias veces esa memoria y tumbar el servidor
    sandboxMaxSimultaneos = _leerInt("sandbox", "maxSimultaneos", 3, 1)
    sandboxEsperaSegundos = _leerInt("sandbox", "esperaSegundos", 10, 1)
    # cada hilo que espera turno es un hilo de gunicorn (8 por defecto) que no atiende nada mas
    sandboxMaxEnEspera = _leerInt("sandbox", "maxEnEspera", 3, 1)
    # Linux: un proceso con las bibliotecas ya cargadas crea cada hijo con fork en vez de
    # arrancar un interprete nuevo (ver categories/archivos/sandbox_servidor.py)
    sandboxServidorFork = _leerBool("sandbox", "servidorFork", True)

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
    # "release" (la ultima publicada en GitHub) o "rama" (el version.py de ramaGithub)
    canalActualizaciones = _leerStr("actualizaciones", "canal", "release").strip().lower()
    # rama de la que se lee la version si el canal es "rama" o el repositorio no tiene releases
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
