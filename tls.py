"""HTTPS gobernado desde Ajustes, con Caddy delante como quien termina el TLS.

Misma arquitectura que PorfolioManager:

**Por que no lo hace gunicorn.** Lee el certificado al arrancar, asi que activar el HTTPS
desde la interfaz obligaria a reiniciar el contenedor en mitad de la peticion que lo activa.
Y generar certificados a mano trae detras renovarlos (iOS rechaza los de mas de 398 dias),
reemitirlos cuando cambia una IP y mantener una CA propia. Caddy ya hace las tres cosas.

**Por que no se arranca Caddy desde aqui.** Seria `docker compose up` desde dentro del
contenedor, y eso exige montarle el socket de Docker a la aplicacion: cualquier fallo de
esta pasaria a ser root en el host. Caddy esta **siempre levantado** y este modulo lo
*reconfigura en caliente* por su API de admin, que vive en la red interna de Compose y no se
publica al host.

Activar el HTTPS son **dos pulsaciones**, y emitir y encender no pueden ser la misma:

    1. Emitir   --POST /load (claro + pagina de prueba en el puerto HTTPS)--> caddy:2019
                                       '- emite el certificado y crea la CA
       Ajustes  --GET /pki/ca/local--> raiz de la CA, se instala en cada aparato
    2. Activar  --POST /load-->        el puerto HTTPS sirve la aplicacion

**Dos puertos.** El HTTP (8580 de fabrica) sirve siempre en claro, tambien con el HTTPS
activo: un certificado que deja de valer no deja a nadie fuera. El HTTPS (8543) va aparte.
Los dos se eligen en Ajustes, se guardan en `data/tls/estado.json` y los publican
docker-up.sh y docker-update.sh: Docker solo abre puertos al crear el contenedor.

**Donde vive el estado.** En `data/tls/estado.json` y no en config.ini: es una decision
tomada desde la interfaz, y config.ini esta versionado (un cambio local bloquearia el boton
de actualizar, que se niega a pisar cambios sin confirmar).
"""

import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import clientes_tls
from config import Config

log = logging.getLogger(__name__)

RAIZ = Path(__file__).resolve().parent
# data/ no esta versionado y en Docker es parte del clon montado en /app, asi que el estado
# sobrevive a recrear el contenedor y lo pueden leer los scripts del host
TLS_DIR = RAIZ / "data" / "tls"
ESTADO_FILE = TLS_DIR / "estado.json"

# Corto a proposito: Caddy esta a un salto de red y estas llamadas ocurren dentro de una
# peticion del navegador. Si no contesta en unos segundos no esta lento, esta roto.
TIMEOUT_ADMIN = 10
TIMEOUT_PRUEBA = 5

# Identificador fijo que Caddy da a su CA interna
CA_INTERNA = "local"

PUERTO_HTTP_POR_DEFECTO = 8580
PUERTO_HTTPS_POR_DEFECTO = 8543
# por debajo de 1024 el contenedor necesitaria privilegios para escuchar
PUERTO_MIN = 1024
PUERTO_MAX = 65535

# una lista mas larga suele ser un error de pegado, no una necesidad: cada nombre es una
# entrada mas en el certificado
MAX_NOMBRES = 20

# Convergencia al arrancar: los dos contenedores arrancan a la vez y depends_on no espera a
# que Caddy escuche. 5 x 2 s cubre de sobra esa ventana sin retrasar nada (va en un hilo).
_REINTENTOS_ARRANQUE = 5
_ESPERA_REINTENTO = 2

# Caddy emite durante la carga de la configuracion; el margen es para la primera vez, que
# ademas tiene que generar la raiz y la intermedia
_INTENTOS_CA = 6
_ESPERA_CA = 1

# Descargas de video y subidas grandes tardan mas que el minuto que cortaba el proxy; va
# a juego con el --timeout 180 de gunicorn, con margen
# root no tiene plazo: con 300 s, Caddy cortaba las subidas y los analisis largos. Para los demas
# el plazo lo ponen la aplicacion y el navegador (ver limites_peticion.PLAZO_SIN_LIMITE_SEGUNDOS)
_TIMEOUT_PROXY = "24h"

_ESTADO_POR_DEFECTO = {
    "activado": False,
    "nombres": [],
    "actualizado": None,
    "puertoHttp": None,
    "puertoHttps": None,
}


# --- Excepciones del dominio -------------------------------------------------------------

class ErrorTls(Exception):
    """Fallo de una operacion de HTTPS, con el codigo HTTP que le corresponde."""

    codigo = 500

    def __init__(self, mensaje: str):
        super().__init__(mensaje)
        self.mensaje = mensaje


class ErrorValidacion(ErrorTls):
    """Datos de la peticion que el usuario puede corregir."""

    codigo = 400


class ErrorConflicto(ErrorTls):
    """La operacion no tiene sentido en el estado actual (HTTPS activo, sin Caddy...)."""

    codigo = 409


class ErrorNoEncontrado(ErrorTls):
    """El recurso pedido (un usuario con certificado de cliente) no existe."""

    codigo = 404


class ErrorCaddy(ErrorTls):
    """El proxy no acepta la configuracion o no responde."""

    codigo = 502


# --- Estado ------------------------------------------------------------------------------

def _puertoValido(valor) -> int | None:
    """El puerto como entero si esta en rango, o None.

    Args:
        valor: lo que haya en el JSON o llegue de la interfaz.

    Returns:
        El puerto, o None si no es un entero entre PUERTO_MIN y PUERTO_MAX.
    """
    # bool es subclase de int: True no puede colarse como puerto 1
    if isinstance(valor, bool):
        return None
    try:
        puerto = int(valor)
    except (TypeError, ValueError):
        return None
    return puerto if PUERTO_MIN <= puerto <= PUERTO_MAX else None


def leerEstado() -> dict:
    """Estado guardado, o los valores por defecto si aun no hay fichero.

    Nunca lanza: un JSON corrupto no puede tumbar la aplicacion. Un fichero ilegible se
    trata como "HTTPS desactivado", que es el estado que siempre funciona.

    Returns:
        Diccionario con activado, nombres, actualizado, puertoHttp y puertoHttps.
    """
    try:
        datos = json.loads(ESTADO_FILE.read_text("utf-8"))
    except FileNotFoundError:
        return dict(_ESTADO_POR_DEFECTO)
    except (OSError, ValueError) as error:
        log.warning("[tls] estado.json ilegible (%s); se asume HTTPS desactivado", error)
        return dict(_ESTADO_POR_DEFECTO)

    if not isinstance(datos, dict):
        return dict(_ESTADO_POR_DEFECTO)

    return {
        "activado": bool(datos.get("activado")),
        "nombres": [str(nombre) for nombre in datos.get("nombres") or [] if str(nombre).strip()],
        "actualizado": datos.get("actualizado"),
        # un valor raro (editado a mano) se ignora: vale el puerto publicado
        "puertoHttp": _puertoValido(datos.get("puertoHttp")),
        "puertoHttps": _puertoValido(datos.get("puertoHttps")),
    }


def _escribir(estado: dict) -> dict:
    # temporal + rename: quien lea el fichero (la app o los scripts del host) nunca ve un
    # JSON a medio escribir
    TLS_DIR.mkdir(parents=True, exist_ok=True)
    estado = {**estado, "actualizado": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    temporal = ESTADO_FILE.with_name(f"{ESTADO_FILE.name}.tmp")
    temporal.write_text(json.dumps(estado, indent=2), encoding="utf-8")
    temporal.replace(ESTADO_FILE)
    return estado


def guardarEstado(activado: bool, nombres: list[str]) -> dict:
    """Guarda si el HTTPS esta activo y para que nombres, conservando los puertos elegidos.

    Args:
        activado: si Caddy sirve el HTTPS.
        nombres: direcciones que cubre el certificado.

    Returns:
        El estado tal y como ha quedado escrito.
    """
    return _escribir({**leerEstado(), "activado": bool(activado), "nombres": list(nombres)})


def guardarPuertos(puertoHttp: int, puertoHttps: int) -> dict:
    """Guarda los puertos elegidos. No los abre: eso lo hacen los scripts del host.

    Args:
        puertoHttp: puerto en claro, ya validado.
        puertoHttps: puerto cifrado, ya validado.

    Returns:
        El estado tal y como ha quedado escrito.
    """
    return _escribir({**leerEstado(), "puertoHttp": int(puertoHttp), "puertoHttps": int(puertoHttps)})


def puertoHttpPedido() -> int:
    """Puerto HTTP elegido en Ajustes, o el que se esta usando si no hay eleccion."""
    return leerEstado()["puertoHttp"] or Config.port


def puertoHttpsPedido() -> int:
    """Puerto HTTPS elegido en Ajustes, o el publicado si no hay eleccion."""
    return leerEstado()["puertoHttps"] or Config.puertoHttps


def puertosPendientes() -> bool:
    """True si hay un puerto elegido que Docker todavia no publica."""
    return puertoHttpPedido() != Config.port or puertoHttpsPedido() != Config.puertoHttps


def gestionadoPorCaddy() -> bool:
    """True si hay un Caddy delante al que reconfigurar (despliegue con Docker)."""
    return bool(Config.caddyAdminUrl)


def httpsActivo() -> bool:
    """True si el estado guardado dice que el HTTPS esta encendido y tiene nombres."""
    estado = leerEstado()
    return estado["activado"] and bool(estado["nombres"])


# --- Nombres -----------------------------------------------------------------------------

# Etiquetas de un nombre de host (letras, digitos, guion; el guion bajo se admite porque hay
# nombres de LAN que lo usan), opcionalmente con un comodin delante ("*.casa.lan")
_RE_NOMBRE_HOST = re.compile(
    r"^(\*\.)?(?=.{1,253}$)[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"
    r"(?:\.[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?)*$"
)


def _esNombreValido(nombre: str) -> bool:
    """Una IP (v4 o v6) o un nombre de host bien formado."""
    if not nombre:
        return False
    try:
        ipaddress.ip_address(nombre)
        return True
    except ValueError:
        return bool(_RE_NOMBRE_HOST.match(nombre))


def normalizarNombres(nombres) -> list[str]:
    """Limpia la lista que llega de la interfaz y quita duplicados.

    El certificado solo vale para los nombres que se declaren aqui. Se acepta que peguen
    una URL entera, que es lo que el usuario tiene en la barra del navegador.

    Args:
        nombres: iterable de cadenas (o None).

    Returns:
        Nombres en minusculas, sin esquema, ruta ni puerto, sin duplicados y validos.

    Example:
        >>> normalizarNombres(["https://192.168.1.50:8543/", "WebsTools.lan", "a b"])
        ['192.168.1.50', 'webstools.lan']
    """
    limpios = []
    for bruto in nombres or []:
        nombre = str(bruto).strip().lower().rstrip(".")
        for prefijo in ("https://", "http://"):
            if nombre.startswith(prefijo):
                nombre = nombre[len(prefijo):]
        nombre = nombre.split("/")[0]
        # el puerto lo pone la configuracion: dejarlo haria que Caddy montase un sitio en un
        # puerto que no esta publicado. Con un solo ":" no puede ser IPv6
        if nombre.count(":") == 1:
            nombre = nombre.split(":")[0]
        nombre = nombre.strip("[]")
        # lista blanca: el nombre acaba escrito tal cual en el Caddyfile, y un salto de linea,
        # una llave o un "#" cambiarian lo que Caddy interpreta
        if _esNombreValido(nombre) and nombre not in limpios:
            limpios.append(nombre)
    return limpios


def _conLocalhost(nombres: list[str]) -> list[str]:
    """La lista del usuario mas localhost y 127.0.0.1, que van SIEMPRE.

    Por localhost entran las comprobaciones del propio servidor; no anaden riesgo porque
    solo valen desde el propio host.
    """
    efectivos = list(nombres)
    for fijo in ("localhost", "127.0.0.1"):
        if fijo not in efectivos:
            efectivos.append(fijo)
    return efectivos


def cubre(nombres: list[str], nombre: str) -> bool:
    """True si el certificado emitido para `nombres` serviria a quien entre por `nombre`.

    Sin nombre que comprobar devuelve True: no hay nada que objetar.
    """
    objetivo = normalizarNombres([nombre])
    if not objetivo:
        return True
    return objetivo[0] in _conLocalhost(normalizarNombres(nombres))


def ipLan() -> str | None:
    """IP del servidor en la LAN tal como la calcula docker-up.sh, o None."""
    normalizada = normalizarNombres([Config.lanIp])
    return normalizada[0] if normalizada else None


def nombresSugeridos(hostActual: str = "") -> list[str]:
    """Con que llega relleno el campo de nombres cuando aun no hay nada guardado.

    El nombre por el que ha llegado la peticion (lo que hay en la barra) mas la IP de la
    LAN, que es la que se olvida y la que hace falta para entrar desde el movil.
    """
    return normalizarNombres([hostActual, Config.lanIp])


def nombrePorDefecto(nombres: list[str]) -> str | None:
    """Nombre cuyo certificado se entrega cuando el cliente no dice cual quiere.

    Quien entra por IP no manda SNI (el estandar lo prohibe para IPs) y Caddy buscaria el
    certificado por la IP local de la conexion, que dentro de Docker es la del contenedor
    (172.x): cortaria el handshake. Se prefiere la IP de la LAN, luego la primera IP y si
    no hay ninguna, el primer nombre.

    Args:
        nombres: nombres ya normalizados.

    Returns:
        El nombre elegido, o None si la lista esta vacia.

    Example:
        >>> nombrePorDefecto(["webstools.casa", "192.168.1.50"])
        '192.168.1.50'
    """
    if not nombres:
        return None
    direccionLan = ipLan()
    if direccionLan and direccionLan in nombres:
        return direccionLan
    for nombre in nombres:
        try:
            ipaddress.ip_address(nombre)
            return nombre
        except ValueError:
            continue
    return nombres[0]


# --- Configuracion de Caddy --------------------------------------------------------------

# Va dentro de un token entrecomillado del Caddyfile: ni comillas dobles ni llaves
_PAGINA_PRUEBA = (
    "<!doctype html><html lang='es'><head><meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>El certificado funciona</title></head>"
    "<body style='font-family:system-ui,sans-serif;max-width:32em;margin:12vh auto;"
    "padding:0 1.5em;line-height:1.6;color:#1a1a1a;background:#fff'>"
    "<h1 style='font-size:1.35em;margin-bottom:.6em'>El certificado funciona en este aparato</h1>"
    "<p>Est&aacute;s viendo esta p&aacute;gina cifrada y sin ning&uacute;n aviso del navegador, "
    "as&iacute; que la autoridad de WebsTools est&aacute; instalada y es de confianza aqu&iacute;.</p>"
    "<p>Cierra esta pesta&ntilde;a y activa el HTTPS con tranquilidad: es el mismo certificado.</p>"
    "</body></html>"
)


def _bloqueGlobal(nombres: list[str] | None) -> str:
    """Bloque global del Caddyfile.

    - admin en :2019 dentro de la red de Compose, con origenes limitados.
    - Con TLS: `disable_redirects` (el redirector escucharia en el 80, que no se publica),
      `skip_install_trust` (la CA se instala en los aparatos, no en el contenedor) y
      `default_sni`/`fallback_sni` para quien entra por IP o por un nombre sin sitio.
    - Sin TLS: `auto_https off`, o Caddy intentaria gestionar certificados por su cuenta.
    """
    bloque = "{\n\tadmin :2019 {\n\t\torigins caddy:2019 localhost:2019 127.0.0.1:2019\n\t}\n"
    if not nombres:
        return bloque + "\tauto_https off\n}\n\n"
    bloque += "\tauto_https disable_redirects\n\tskip_install_trust\n"
    porDefecto = nombrePorDefecto(nombres)
    if porDefecto:
        bloque += f"\tdefault_sni {porDefecto}\n\tfallback_sni {porDefecto}\n"
    return bloque + "}\n\n"


def _proxy(puertoApp: int) -> str:
    # encode: HTML, CSS, JS y JSON viajan comprimidos (un 75-80 % menos); Caddy no comprime
    # video ni zip, asi que los streams de VLC y las descargas no se ven afectados
    return (
        "\tencode zstd gzip\n"
        f"\treverse_proxy {Config.caddyUpstreamHost}:{puertoApp} {{\n"
        "\t\ttransport http {\n"
        f"\t\t\tread_timeout {_TIMEOUT_PROXY}\n"
        f"\t\t\twrite_timeout {_TIMEOUT_PROXY}\n"
        "\t\t}\n"
        "\t}\n"
    )


def _sitioDePrueba(sitios: str) -> str:
    """HTTPS con el mismo certificado que solo devuelve una pagina fija.

    Contesta desde el propio aparato la unica pregunta que el servidor no puede contestar:
    se fia este movil del certificado? No hace reverse_proxy a nada. El
    Access-Control-Allow-Origin deja al panel leer la respuesta con fetch y distinguir "no
    se fia" de "no llega"; lo que expone es una frase fija.
    """
    return (
        f"{sitios} {{\n"
        "\ttls internal\n"
        '\theader Content-Type "text/html; charset=utf-8"\n'
        '\theader Access-Control-Allow-Origin "*"\n'
        f'\trespond "{_PAGINA_PRUEBA}" 200\n'
        "}\n"
    )


def _tlsInterno() -> str:
    """Directiva tls del sitio activo, con el certificado de cliente si se exige.

    Solo en el sitio que sirve la aplicacion: la pagina de prueba y el puerto HTTP no lo piden,
    y el HTTP queda asi como acceso de rescate.
    """
    bloque = clientes_tls.gestor().bloqueClientAuth()
    if not bloque:
        return "\ttls internal\n"
    return "\ttls internal {\n" + bloque + "\t}\n"


def construirCaddyfile(activado: bool, nombres: list[str], preparando: bool = False) -> str:
    """Configuracion completa de Caddy para el estado pedido.

    Se genera un Caddyfile y no el JSON nativo porque la API de admin sabe adaptarlo y esto
    se puede leer. El puerto HTTP sigue SIEMPRE en claro, con `http://` explicito para que
    el HTTPS automatico no lo toque.

    Args:
        activado: el puerto HTTPS sirve la aplicacion.
        nombres: nombres del certificado, ya normalizados.
        preparando: el puerto HTTPS sirve solo la pagina de prueba (para emitir el
            certificado y poder instalar la CA antes de activar).

    Returns:
        El Caddyfile como texto.
    """
    puertoApp = Config.port
    if not nombres or not (activado or preparando):
        # sin nombres no hay certificado posible: mejor accesible en claro que un proxy que
        # rechaza todo y deja al usuario fuera de su propia app
        return _bloqueGlobal(None) + f":{puertoApp} {{\n" + _proxy(puertoApp) + "}\n"

    sitios = ", ".join(f"https://{nombre}:{Config.puertoHttps}" for nombre in _conLocalhost(nombres))
    claro = f"http://:{puertoApp} {{\n" + _proxy(puertoApp) + "}\n\n"
    if activado:
        cifrado = f"{sitios} {{\n" + _tlsInterno() + _proxy(puertoApp) + "}\n"
    else:
        cifrado = _sitioDePrueba(sitios)
    return _bloqueGlobal(nombres) + claro + cifrado


def _admin(ruta: str, datos: bytes | None = None, tipo: str | None = None) -> bytes:
    """Llamada a la API de admin de Caddy. Punto unico de E/S, sustituible en los tests."""
    peticion = urllib.request.Request(f"{Config.caddyAdminUrl}{ruta}", data=datos)
    if tipo:
        peticion.add_header("Content-Type", tipo)
    with urllib.request.urlopen(peticion, timeout=TIMEOUT_ADMIN) as respuesta:
        return respuesta.read()


def aplicar(activado: bool, nombres: list[str], preparando: bool = False) -> None:
    """Carga la configuracion en Caddy.

    Caddy valida antes de aplicar: si el Caddyfile no es valido responde 400 y no toca la
    configuracion en marcha, asi que el usuario sigue conectado como estaba.

    Raises:
        ErrorCaddy: si el proxy la rechaza o no responde.
    """
    caddyfile = construirCaddyfile(activado, nombres, preparando)
    try:
        _admin("/load", caddyfile.encode("utf-8"), "text/caddyfile")
    except urllib.error.HTTPError as error:
        detalle = error.read().decode("utf-8", "replace").strip()[:400]
        raise ErrorCaddy(f"Caddy rechazo la configuracion ({error.code}): {detalle}") from error
    except OSError as error:
        raise ErrorCaddy(
            f"No se puede hablar con el proxy en {Config.caddyAdminUrl}: {error}. "
            "Comprueba que el contenedor webtools-caddy esta en marcha."
        ) from error


def raizDeLaCa() -> str:
    """Certificado raiz de la CA interna de Caddy, en PEM.

    Se pide por la API de admin y no leyendo el volumen de Caddy, que es de otro
    contenedor y no hace falta montar aqui.

    Raises:
        ErrorCaddy: si el proxy no responde o aun no ha generado la CA.
    """
    try:
        datos = json.loads(_admin(f"/pki/ca/{CA_INTERNA}"))
    except urllib.error.HTTPError as error:
        raise ErrorCaddy(
            f"El proxy no ha devuelto la CA ({error.code}). Se genera al emitir el primer certificado."
        ) from error
    except (OSError, ValueError) as error:
        raise ErrorCaddy(f"No se puede hablar con el proxy en {Config.caddyAdminUrl}: {error}") from error

    raiz = (datos or {}).get("root_certificate", "") if isinstance(datos, dict) else ""
    if not raiz.strip():
        raise ErrorCaddy("El proxy responde pero aun no ha generado su CA: emite el certificado primero.")
    return raiz


def proxyDisponible() -> bool:
    """True si la API de admin contesta."""
    if not gestionadoPorCaddy():
        return False
    try:
        _admin("/config/")
        return True
    except (OSError, ValueError):
        return False


def caDisponible() -> bool:
    """True si ya hay una CA que descargar (se crea con la primera emision y no se regenera)."""
    try:
        raizDeLaCa()
        return True
    except ErrorCaddy:
        return False


def sitioDePruebaLevantado() -> bool:
    """True si la configuracion cargada en Caddy escucha ya en el puerto HTTPS."""
    try:
        cargada = _admin("/config/")
    except (OSError, ValueError):
        return False
    return f":{Config.puertoHttps}".encode() in cargada


# --- Operaciones que pide la interfaz ----------------------------------------------------

def _exigirCaddy() -> None:
    if not gestionadoPorCaddy():
        raise ErrorConflicto(
            "El HTTPS solo se gestiona desde aqui en el despliegue con Docker, que trae el "
            "contenedor caddy. Con install.sh pon delante tu propio proxy inverso."
        )


def validarNombres(nombres) -> list[str]:
    """Normaliza la lista y comprueba que se puede emitir con ella.

    Raises:
        ErrorValidacion: lista vacia o demasiado larga.
    """
    limpios = normalizarNombres(nombres)
    if not limpios:
        raise ErrorValidacion(
            "Hace falta al menos un nombre o direccion IP: el certificado solo vale para los "
            "nombres que se declaren."
        )
    if len(limpios) > MAX_NOMBRES:
        raise ErrorValidacion(f"Demasiados nombres (maximo {MAX_NOMBRES}).")
    return limpios


def emitirCertificado(nombres) -> list[str]:
    """Emite el certificado sin encender el HTTPS ni tocar el puerto HTTP.

    El puerto HTTPS pasa a servir solo la pagina de prueba con el certificado ya emitido, y
    desde este momento la CA existe y se puede instalar en cada aparato con calma.

    Args:
        nombres: lista tal como llega de la interfaz.

    Returns:
        Los nombres normalizados con los que se ha emitido.

    Raises:
        ErrorConflicto: sin Caddy o con el HTTPS ya activo.
        ErrorValidacion: lista de nombres no valida.
        ErrorCaddy: el proxy no acepta la configuracion o no llega a emitir.
    """
    _exigirCaddy()
    if httpsActivo():
        raise ErrorConflicto(
            "El HTTPS ya esta activo: desactivalo antes si quieres emitir para otros nombres."
        )
    limpios = validarNombres(nombres)
    aplicar(False, limpios, preparando=True)

    ultimo = None
    for intento in range(_INTENTOS_CA):
        try:
            raizDeLaCa()
            break
        except ErrorCaddy as error:
            ultimo = error
            if intento < _INTENTOS_CA - 1:
                time.sleep(_ESPERA_CA)
    else:
        raise ErrorCaddy(f"El proxy acepto la configuracion pero no llego a emitir el certificado. {ultimo}")

    # se guardan los nombres SIN encender: el panel los recuerda si se recarga la pagina
    # entre instalar la CA (que lleva a Ajustes del movil y de vuelta) y pulsar Activar
    guardarEstado(False, limpios)
    log.info("[tls] Certificado emitido para %s; el HTTPS sigue sin activar", ", ".join(limpios))
    return limpios


def cambiarHttps(activar: bool, nombres, hostActual: str) -> dict:
    """Activa o desactiva el HTTPS.

    Al activar se rechaza una lista que no cubra la direccion por la que se esta entrando:
    al saltar a https:// por esa misma direccion el navegador cortaria. Con el HTTPS activo
    los nombres no cambian: los aparatos ya usan esos.

    Args:
        activar: encender o apagar.
        nombres: lista tal como llega de la interfaz (se ignora al desactivar).
        hostActual: nombre por el que ha llegado la peticion, sin puerto.

    Returns:
        El estado guardado.

    Raises:
        ErrorConflicto, ErrorValidacion, ErrorCaddy.
    """
    _exigirCaddy()
    estado = leerEstado()
    if not activar:
        aplicar(False, estado["nombres"])
        log.info("[tls] HTTPS desactivado desde Ajustes")
        return guardarEstado(False, estado["nombres"])

    limpios = validarNombres(nombres)
    if not cubre(limpios, hostActual):
        raise ErrorValidacion(
            f"Estas entrando por {hostActual} y el certificado no cubriria esa direccion. "
            f"Anade {hostActual} a la lista y vuelve a emitir el certificado."
        )
    if httpsActivo() and set(limpios) != set(estado["nombres"]):
        raise ErrorConflicto(
            "Con el HTTPS activo no se cambian los nombres. Desactivalo, cambia la lista y "
            "vuelve a emitir el certificado."
        )
    aplicar(True, limpios)
    log.info("[tls] HTTPS activado desde Ajustes para %s", ", ".join(limpios))
    return guardarEstado(True, limpios)


def levantarComprobacion() -> int:
    """Deja en pie el puerto HTTPS para abrirlo desde el aparato.

    El sitio de prueba no sobrevive a un reinicio (al arrancar se reaplica el estado, y con
    el HTTPS apagado no hay TLS): sin esto "Comprobar en este aparato" daria conexion
    rechazada y pareceria un problema del certificado.

    Returns:
        El puerto HTTPS publicado.

    Raises:
        ErrorConflicto: sin Caddy o sin certificado emitido.
        ErrorCaddy: el proxy no acepta la configuracion.
    """
    _exigirCaddy()
    if httpsActivo():
        return Config.puertoHttps
    estado = leerEstado()
    if not estado["nombres"]:
        raise ErrorConflicto("Todavia no hay ningun certificado que comprobar: emitelo primero.")
    if not sitioDePruebaLevantado():
        aplicar(False, estado["nombres"], preparando=True)
    return Config.puertoHttps


def elegirPuertos(puertoHttp, puertoHttps) -> dict:
    """Valida y guarda los puertos. Se aplican al recrear los contenedores.

    Raises:
        ErrorValidacion: fuera de rango o iguales.
        ErrorConflicto: cambiar el HTTPS con el HTTPS activo (los aparatos ya apuntan ahi).
    """
    http = _puertoValido(puertoHttp)
    https = _puertoValido(puertoHttps)
    if http is None or https is None:
        raise ErrorValidacion(f"Los puertos tienen que ser numeros entre {PUERTO_MIN} y {PUERTO_MAX}.")
    if http == https:
        raise ErrorValidacion("El puerto HTTP y el HTTPS tienen que ser distintos.")
    if httpsActivo() and https != puertoHttpsPedido():
        raise ErrorConflicto(
            "Con el HTTPS activo su puerto no se cambia: los aparatos ya apuntan a el. "
            "Desactivalo antes."
        )
    estado = guardarPuertos(http, https)
    log.info("[tls] Puertos elegidos: HTTP %d, HTTPS %d (publicados ahora: %d y %d)",
             http, https, Config.port, Config.puertoHttps)
    return estado


def reaplicar() -> None:
    """Vuelve a cargar en Caddy el estado guardado si el HTTPS esta activo.

    Lo usan los cambios de usuarios: la lista blanca de certificados va dentro de la
    configuracion, asi que revocar no surte efecto hasta recargarla.

    Raises:
        ErrorCaddy: el proxy no acepta la configuracion.
    """
    if gestionadoPorCaddy() and httpsActivo():
        aplicar(True, leerEstado()["nombres"])


def _traducirErrorClientes(error: clientes_tls.ErrorClientes) -> ErrorTls:
    if isinstance(error, clientes_tls.ErrorClienteNoEncontrado):
        return ErrorNoEncontrado(str(error))
    return ErrorValidacion(str(error))


def crearUsuarioCliente(nombre) -> dict:
    """Da de alta un usuario con certificado de cliente y recarga Caddy.

    Args:
        nombre: nombre tal como llega de la interfaz.

    Returns:
        usuario, p12 (bytes), password y fichero; ver clientes_tls.GestorClientes.crear.

    Raises:
        ErrorValidacion: nombre no valido o repetido.
        ErrorCaddy: el usuario queda creado, pero el proxy no ha recargado la lista.
    """
    try:
        creado = clientes_tls.gestor().crear(nombre)
    except clientes_tls.ErrorClientes as error:
        raise _traducirErrorClientes(error) from error
    # con el certificado exigido, el nuevo no entra hasta que este en la lista blanca
    reaplicar()
    return creado


def revocarUsuarioCliente(identificador: str) -> None:
    """Revoca el certificado de un usuario y recarga Caddy para que deje de aceptarlo.

    Raises:
        ErrorNoEncontrado, ErrorValidacion.
        ErrorCaddy: la revocacion queda guardada, pero el proxy sigue con la lista anterior
            hasta la siguiente recarga correcta.
    """
    try:
        clientes_tls.gestor().revocar(identificador)
    except clientes_tls.ErrorClientes as error:
        raise _traducirErrorClientes(error) from error
    reaplicar()


def borrarUsuarioCliente(identificador: str) -> None:
    """Quita de la lista un usuario revocado o caducado. No cambia lo que Caddy acepta.

    Raises:
        ErrorNoEncontrado, ErrorValidacion.
    """
    try:
        clientes_tls.gestor().borrar(identificador)
    except clientes_tls.ErrorClientes as error:
        raise _traducirErrorClientes(error) from error


def exigirCertificadoCliente(exigir: bool) -> None:
    """Activa o desactiva el certificado de cliente en el puerto HTTPS.

    Si Caddy rechaza la configuracion se vuelve al valor anterior, para que lo guardado
    coincida con lo que el proxy esta aplicando de verdad.

    Raises:
        ErrorConflicto: sin Caddy.
        ErrorValidacion: exigirlo sin usuarios vigentes.
        ErrorCaddy: el proxy no acepta la configuracion (no queda nada cambiado).
    """
    _exigirCaddy()
    gestorClientes = clientes_tls.gestor()
    anterior = gestorClientes.almacen.leer()[0]
    try:
        gestorClientes.cambiarExigencia(exigir)
    except clientes_tls.ErrorClientes as error:
        raise _traducirErrorClientes(error) from error
    try:
        reaplicar()
    except ErrorCaddy:
        gestorClientes.cambiarExigencia(anterior)
        raise


# --- Comprobaciones ----------------------------------------------------------------------

def _hostDelProxy() -> str:
    """Donde escucha Caddy visto desde la app: el mismo host que la API de admin."""
    return urllib.parse.urlsplit(Config.caddyAdminUrl).hostname or "caddy"


def _contextoDeConfianza() -> ssl.SSLContext:
    """Valida contra la CA interna de Caddy, la misma que se descarga e instala.

    Con el certificado de cliente exigido presenta el de servicio: si no, el puerto HTTPS
    cortaria tambien las comprobaciones del propio servidor.
    """
    contexto = ssl.create_default_context(cadata=raizDeLaCa())
    clientes_tls.gestor().cargarCertificadoServicio(contexto)
    return contexto


def _resumenCertificado(cert: dict) -> dict:
    """Que cubre y hasta cuando, de un certificado ya validado (formato de getpeercert)."""
    nombres = [valor for clave, valor in cert.get("subjectAltName", ()) if clave in ("DNS", "IP Address")]
    caduca, dias = None, None
    bruto = cert.get("notAfter")
    if bruto:
        try:
            fin = ssl.cert_time_to_seconds(bruto)
        except ValueError:
            fin = None
        if fin is not None:
            caduca = datetime.fromtimestamp(fin, timezone.utc).date().isoformat()
            # hacia abajo: a uno que le quedan 29 horas le queda un dia, no dos
            dias = int((fin - time.time()) // 86400)
    return {"cubre": nombres, "caduca": caduca, "dias": dias}


def _probarNombre(contexto: ssl.SSLContext, nombre: str, puerto: int) -> dict:
    """Handshake real contra el proxy pidiendo `nombre`, como lo haria el navegador.

    Se conecta al proxy por su nombre en la red de Compose: los nombres de la lista valen
    desde fuera y dentro del contenedor no tienen por que resolver.
    """
    salida = {"nombre": nombre, "ok": False, "error": None, "cubre": [], "caduca": None, "dias": None}
    try:
        with (
            socket.create_connection((_hostDelProxy(), puerto), timeout=TIMEOUT_PRUEBA) as bruto,
            contexto.wrap_socket(bruto, server_hostname=nombre) as seguro,
        ):
            salida.update(_resumenCertificado(seguro.getpeercert() or {}))
            salida["ok"] = True
    except ssl.SSLCertVerificationError as error:
        salida["error"] = f"El certificado no vale para este nombre: {error.verify_message or error.reason}"
    except ssl.SSLError as error:
        salida["error"] = f"El proxy no ha levantado el TLS: {error}"
    except OSError as error:
        salida["error"] = f"No se puede conectar con el proxy: {error}"
    return salida


def probar() -> dict:
    """Comprueba el certificado nombre a nombre contra la CA que se descarga desde Ajustes.

    Con el HTTPS activo prueba la aplicacion; antes de activarlo, la pagina de prueba, que
    sirve el mismo certificado. Nunca lanza: lo que falle va en `error` o en cada nombre.

    Returns:
        https, modo ("activo"/"previo"), proxy, puerto, nombres, caduca, dias y error.
    """
    estado = leerEstado()
    activo = httpsActivo()
    salida = {
        "https": activo,
        "modo": "activo" if activo else "previo",
        "proxy": proxyDisponible(),
        "puerto": None,
        "nombres": [],
        "caduca": None,
        "dias": None,
        "error": None,
    }
    if not salida["proxy"]:
        salida["error"] = "El proxy no responde. Comprueba que el contenedor webtools-caddy esta en marcha."
        return salida
    if not estado["nombres"]:
        salida["error"] = "Todavia no hay ningun certificado que comprobar: emitelo y vuelve a probar."
        return salida

    try:
        if not activo and not sitioDePruebaLevantado():
            aplicar(False, estado["nombres"], preparando=True)
        contexto = _contextoDeConfianza()
    except ErrorCaddy as error:
        salida["error"] = error.mensaje
        return salida
    except ssl.SSLError as error:
        salida["error"] = f"La CA que devuelve el proxy no es un certificado legible: {error}"
        return salida

    salida["puerto"] = Config.puertoHttps
    salida["nombres"] = [_probarNombre(contexto, nombre, Config.puertoHttps) for nombre in estado["nombres"]]

    # el resumen se queda con el que caduca antes: es el que va a dar el primer susto
    conPlazo = [resultado for resultado in salida["nombres"] if resultado["dias"] is not None]
    if conPlazo:
        primero = min(conPlazo, key=lambda resultado: resultado["dias"])
        salida["caduca"], salida["dias"] = primero["caduca"], primero["dias"]
    return salida


def probarPuertoHttps() -> dict:
    """Comprueba si el puerto HTTPS escucha y lleva a la aplicacion (/healthz).

    Se presenta como localhost, que va siempre en el certificado, y valida contra la CA del
    propio Caddy. Lo que no puede ver es si Docker lo publica en el host.

    Returns:
        puerto, puertoPedido, pendiente, esperado, escucha, llegaALaApp y error.
    """
    salida = {
        "puerto": Config.puertoHttps,
        "puertoPedido": puertoHttpsPedido(),
        "pendiente": puertosPendientes(),
        "esperado": httpsActivo(),
        "escucha": False,
        "llegaALaApp": False,
        "error": None,
    }
    if not gestionadoPorCaddy():
        salida["error"] = "Sin Caddy delante (instalacion sin Docker): no hay puerto HTTPS que probar."
        return salida
    try:
        bruto = socket.create_connection((_hostDelProxy(), Config.puertoHttps), timeout=TIMEOUT_PRUEBA)
    except OSError as error:
        salida["error"] = str(error) or error.__class__.__name__
        return salida

    salida["escucha"] = True
    conexion = http.client.HTTPConnection("localhost", Config.puertoHttps, timeout=TIMEOUT_PRUEBA)
    try:
        conexion.sock = _contextoDeConfianza().wrap_socket(bruto, server_hostname="localhost")
        conexion.request("GET", "/healthz")
        cuerpo = conexion.getresponse().read(4096)
        try:
            datos = json.loads(cuerpo)
        except ValueError:
            datos = None
        # "version" solo la manda /healthz de esta app: un 200 de otra cosa no cuenta
        salida["llegaALaApp"] = isinstance(datos, dict) and "version" in datos
    except ErrorCaddy as error:
        salida["error"] = error.mensaje
    except ssl.SSLError as error:
        salida["error"] = f"Escucha, pero el TLS no levanta: {error.reason or error}"
    except (OSError, http.client.HTTPException) as error:
        salida["error"] = f"Escucha, pero no responde como la aplicacion: {error.__class__.__name__}"
    finally:
        conexion.close()
        bruto.close()
    return salida


def estadoPublico(hostActual: str) -> dict:
    """Todo lo que necesita el panel de Ajustes para pintarse.

    Args:
        hostActual: nombre por el que ha llegado la peticion, sin puerto.
    """
    estado = leerEstado()
    proxy = proxyDisponible()
    return {
        "gestionado": gestionadoPorCaddy(),
        "proxyDisponible": proxy,
        "activado": httpsActivo(),
        "nombres": estado["nombres"],
        "actualizado": estado["actualizado"],
        "caDisponible": proxy and caDisponible(),
        "nombreActual": hostActual,
        "nombresSugeridos": nombresSugeridos(hostActual),
        "nombrePorDefecto": nombrePorDefecto(estado["nombres"]),
        "ipLan": ipLan(),
        "puertoHttp": Config.port,
        "puertoHttps": Config.puertoHttps,
        "puertoHttpPedido": puertoHttpPedido(),
        "puertoHttpsPedido": puertoHttpsPedido(),
        "puertosPendientes": puertosPendientes(),
        "clientes": clientes_tls.gestor().estadoPublico(),
    }


# --- Arranque ----------------------------------------------------------------------------

def converger() -> None:
    """Reaplica en Caddy el estado guardado.

    Caddy arranca con el Caddyfile minimo y recupera con --resume la ultima configuracion,
    pero las dos se pueden separar (volumen de configuracion borrado, puerto HTTP cambiado:
    la configuracion recuperada seguiria apuntando al viejo). No lanza: la app tiene que
    poder levantar aunque el proxy este caido, o no habria interfaz desde la que arreglarlo.
    """
    if not gestionadoPorCaddy():
        return
    estado = leerEstado()
    ultimo = None
    for intento in range(_REINTENTOS_ARRANQUE):
        try:
            aplicar(estado["activado"], estado["nombres"])
            break
        except ErrorCaddy as error:
            ultimo = error
            if intento < _REINTENTOS_ARRANQUE - 1:
                time.sleep(_ESPERA_REINTENTO)
    else:
        log.warning("[tls] No se ha podido aplicar la configuracion del proxy: %s", ultimo)
        return

    if httpsActivo():
        log.info("[tls] HTTPS activo en el %d para %s; el %d sigue en claro",
                 Config.puertoHttps, ", ".join(estado["nombres"]), Config.port)
    else:
        log.info("[tls] HTTPS desactivado: el proxy sirve en claro en el %d", Config.port)
    if puertosPendientes():
        log.warning("[tls] Hay puertos elegidos en Ajustes que Docker aun no publica: "
                    "ejecuta ./docker-up.sh o la actualizacion completa")


def convergerEnSegundoPlano() -> threading.Thread | None:
    """Lanza converger() en un hilo para no retrasar el arranque de gunicorn.

    Returns:
        El hilo lanzado, o None si no hay Caddy con el que converger.
    """
    if not gestionadoPorCaddy():
        return None
    hilo = threading.Thread(target=converger, name="tls-converger", daemon=True)
    hilo.start()
    return hilo
