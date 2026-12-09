"""Correo, dominios y certificados: analisis de cabeceras, TLS, listas negras y suplantacion.

- Cabeceras de correo: reconstruye el camino del mensaje (Received), saca la IP de origen y
  resume SPF/DKIM/DMARC y las incoherencias tipicas del phishing. No toca la red.
- Certificado TLS de un host: conecta (con las mismas protecciones SSRF que el resto de OSINT)
  y describe el certificado con la misma funcion que el decodificador de Criptografia.
- Contrasena filtrada: Pwned Passwords por k-anonimato; solo salen 5 caracteres del SHA-1.
- Listas negras DNSBL, typosquatting y politicas del dominio (CAA, DNSSEC, MTA-STS, TLS-RPT,
  BIMI y security.txt): consultas DNS y, para MTA-STS y security.txt, una descarga HTTPS.
"""

import concurrent.futures
import datetime
import email.parser
import email.policy
import email.utils
import hashlib
import ipaddress
import logging
import re
import socket
import ssl
import time
import urllib.error
import urllib.request
import warnings

import dns.exception
import dns.resolver
from cryptography import x509

from categories.criptografia.certificados import certificadoAPem, describirCertificado
from config import Config

from . import recon
from .logic import validarLongitudDominio

logger = logging.getLogger(__name__)

# probar si un servidor acepta TLS 1.0/1.1 es justo lo que hace la herramienta del certificado;
# Python avisa de que esas versiones estan obsoletas cada vez que se fijan. Filtro global por
# mensaje y no catch_warnings, que no es seguro entre hilos y las versiones se prueban en paralelo
warnings.filterwarnings("ignore", message=r"ssl\.TLSVersion\.TLSv1(_1)? is deprecated", category=DeprecationWarning)


def _normalizarDominio(dominio: str) -> str:
    """Dominio en minusculas, sin espacios ni punto final, con longitud valida.

    Raises:
        ValueError: Si esta vacio o es demasiado largo.
    """
    dominio = (dominio or "").strip().lower().rstrip(".")
    if not dominio:
        raise ValueError("Indica un dominio")
    validarLongitudDominio(dominio)
    return dominio


def _resolver(timeout: float | None = None) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout or Config.osintTimeoutSegundos
    resolver.lifetime = timeout or Config.osintTimeoutSegundos
    return resolver


def _consultar(nombre: str, tipo: str, timeout: float | None = None) -> list[str]:
    """Registros de un tipo, lista vacia si no existen.

    Raises:
        ValueError: Si la consulta falla por un motivo distinto de que no exista.
    """
    try:
        return [respuesta.to_text() for respuesta in _resolver(timeout).resolve(nombre, tipo)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
        return []
    except dns.exception.DNSException as error:
        raise ValueError(f"Error DNS consultando {tipo} de {nombre}: {error}")


def _txt(nombre: str, prefijo: str) -> str | None:
    """Primer registro TXT de un nombre que empieza por ``prefijo`` (ej. v=STSv1)."""
    for registro in _consultar(nombre, "TXT"):
        # to_text() devuelve las cadenas entre comillas y separadas: se unen como hace el estandar
        texto = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', registro)) or registro
        if texto.lower().startswith(prefijo.lower()):
            return texto
    return None


# --- Cabeceras de correo -----------------------------------------------------------------------

MAX_CARACTERES_CABECERAS = 500_000
_IP_EN_RECEIVED = re.compile(r"\[?((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})\]?")
_PARTE_RECEIVED = re.compile(r"\b(from|by|with|for|id)\s+(\S+)", re.IGNORECASE)
_RESULTADO_AUTENTICACION = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*(\w+)", re.IGNORECASE)
_DOMINIO_DKIM = re.compile(r"\bd=([^;\s]+)")


def _dominioDeDireccion(valor: str | None) -> str | None:
    if not valor:
        return None
    direccion = email.utils.parseaddr(str(valor))[1]
    return direccion.rsplit("@", 1)[1].lower() if "@" in direccion else None


def _dominioBase(dominio: str | None) -> str | None:
    """Ultimas dos etiquetas: aproximacion suficiente para comparar alineamiento (mail.x.com ~ x.com)."""
    return ".".join(dominio.split(".")[-2:]) if dominio else None


def _ipsPublicas(texto: str) -> list[str]:
    ips = []
    for candidata in _IP_EN_RECEIVED.findall(texto):
        try:
            direccion = ipaddress.ip_address(candidata)
        except ValueError:
            continue
        if direccion.is_global:
            ips.append(str(direccion))
    return list(dict.fromkeys(ips))


def _saltoReceived(cabecera: str) -> dict:
    cuerpo, _, fecha = cabecera.rpartition(";")
    partes = {}
    for clave, valor in _PARTE_RECEIVED.findall(cuerpo):
        partes.setdefault(clave.lower(), valor.strip("();"))
    try:
        momento = email.utils.parsedate_to_datetime(fecha.strip()) if fecha.strip() else None
    except (TypeError, ValueError):
        momento = None
    return {
        "desde": partes.get("from"),
        "por": partes.get("by"),
        "protocolo": partes.get("with"),
        "fecha": momento.isoformat() if momento else None,
        "ipsPublicas": _ipsPublicas(cuerpo),
        "_momento": momento,
    }


def _caminoReceived(mensaje: object) -> list[dict]:
    # cada servidor anade su Received encima: el primero de la lista es el ultimo salto, asi que
    # se invierte para leer el camino desde el origen
    saltos = [_saltoReceived(str(cabecera)) for cabecera in reversed(mensaje.get_all("Received") or [])]
    anterior = None
    for numero, salto in enumerate(saltos, start=1):
        salto["salto"] = numero
        momento = salto.pop("_momento")
        if momento and anterior and momento.tzinfo and anterior.tzinfo:
            salto["retrasoSegundos"] = int((momento - anterior).total_seconds())
        anterior = momento or anterior
    return saltos


def _autenticacion(mensaje: object) -> dict:
    resultados = {}
    for cabecera in (mensaje.get_all("Authentication-Results") or []) + (mensaje.get_all("ARC-Authentication-Results") or []):
        for mecanismo, resultado in _RESULTADO_AUTENTICACION.findall(str(cabecera)):
            resultados.setdefault(mecanismo.lower(), resultado.lower())
    spfRecibido = mensaje.get("Received-SPF")
    if "spf" not in resultados and spfRecibido:
        resultados["spf"] = str(spfRecibido).split()[0].lower()
    return resultados


def analizarCabecerasCorreo(texto: str) -> dict:
    """Analiza las cabeceras de un correo (un .eml o las cabeceras copiadas del cliente).

    Args:
        texto: Mensaje completo o solo sus cabeceras.

    Returns:
        Remitentes, camino de servidores con la IP de origen, resultados SPF/DKIM/DMARC,
        dominio que firma con DKIM y avisos de suplantacion.

    Raises:
        ValueError: Si el texto esta vacio, es demasiado grande o no tiene cabeceras.
    """
    if not (texto or "").strip():
        raise ValueError("Pega las cabeceras del correo o sube el archivo .eml")
    if len(texto) > MAX_CARACTERES_CABECERAS:
        raise ValueError(f"El texto supera los {MAX_CARACTERES_CABECERAS} caracteres")
    mensaje = email.parser.Parser(policy=email.policy.compat32).parsestr(texto.lstrip(), headersonly=True)
    if not mensaje.keys():
        raise ValueError("No se encontraron cabeceras de correo (lineas como From:, Received:, Subject:)")

    camino = _caminoReceived(mensaje)
    autenticacion = _autenticacion(mensaje)
    firmaDkim = mensaje.get("DKIM-Signature")
    dominioDkim = _DOMINIO_DKIM.search(str(firmaDkim)).group(1).lower() if firmaDkim and _DOMINIO_DKIM.search(str(firmaDkim)) else None
    dominioFrom = _dominioDeDireccion(mensaje.get("From"))
    dominioReturnPath = _dominioDeDireccion(mensaje.get("Return-Path"))
    dominioReplyTo = _dominioDeDireccion(mensaje.get("Reply-To"))
    origen = next((salto["ipsPublicas"][0] for salto in camino if salto["ipsPublicas"]), None)

    avisos = []
    for mecanismo in ("spf", "dkim", "dmarc"):
        if autenticacion.get(mecanismo) in ("fail", "softfail", "permerror"):
            avisos.append(f"{mecanismo.upper()} = {autenticacion[mecanismo]}")
    if dominioReturnPath and dominioFrom and _dominioBase(dominioReturnPath) != _dominioBase(dominioFrom):
        avisos.append(f"El remitente visible ({dominioFrom}) no coincide con el Return-Path ({dominioReturnPath})")
    if dominioReplyTo and dominioFrom and _dominioBase(dominioReplyTo) != _dominioBase(dominioFrom):
        avisos.append(f"Las respuestas irian a otro dominio (Reply-To: {dominioReplyTo})")
    if dominioDkim and dominioFrom and _dominioBase(dominioDkim) != _dominioBase(dominioFrom):
        avisos.append(f"La firma DKIM es de {dominioDkim}, no del dominio del remitente")
    if not firmaDkim:
        avisos.append("El mensaje no lleva firma DKIM")

    return {
        "de": mensaje.get("From"),
        "para": mensaje.get("To"),
        "asunto": mensaje.get("Subject"),
        "fecha": mensaje.get("Date"),
        "returnPath": mensaje.get("Return-Path"),
        "replyTo": mensaje.get("Reply-To"),
        "messageId": mensaje.get("Message-ID"),
        "ipOrigen": origen,
        "autenticacion": autenticacion,
        "dominioDkim": dominioDkim,
        "avisos": avisos,
        "camino": camino,
    }


# --- Certificado TLS de un host ----------------------------------------------------------------

VERSIONES_TLS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1, "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
# lo que devuelve SSLSocket.version() para cada version
_NOMBRES_VERSION_SSL = {
    ssl.TLSVersion.TLSv1: "TLSv1", ssl.TLSVersion.TLSv1_1: "TLSv1.1",
    ssl.TLSVersion.TLSv1_2: "TLSv1.2", ssl.TLSVersion.TLSv1_3: "TLSv1.3",
}
_HOST_Y_PUERTO = re.compile(r"^(?:https?://)?(?P<host>\[[0-9A-Fa-f:]+\]|[^/:\s]+)(?::(?P<puerto>\d{1,5}))?(?:/.*)?$")


def _separarHostPuerto(texto: str, puerto: object) -> tuple[str, int]:
    coincidencia = _HOST_Y_PUERTO.match((texto or "").strip())
    if not coincidencia:
        raise ValueError("Indica un host (ej. example.com o example.com:8443)")
    host = coincidencia.group("host").strip("[]").lower()
    validarLongitudDominio(host)
    valor = coincidencia.group("puerto") or str(puerto or "").strip() or "443"
    if not valor.isdigit() or not 1 <= int(valor) <= 65535:
        raise ValueError("El puerto debe estar entre 1 y 65535")
    return host, int(valor)


def _conectarTls(ip: str, host: str, puerto: int, contexto: ssl.SSLContext) -> tuple[bytes, str, tuple]:
    sni = None if _esIp(host) else host
    with socket.create_connection((ip, puerto), timeout=Config.osintTimeoutSegundos) as conexion:
        with contexto.wrap_socket(conexion, server_hostname=sni) as tls:
            return tls.getpeercert(binary_form=True), tls.version(), tls.cipher()


def _esIp(texto: str) -> bool:
    try:
        ipaddress.ip_address(texto)
        return True
    except ValueError:
        return False


def _versionAceptada(ip: str, host: str, puerto: int, version: ssl.TLSVersion) -> bool | None:
    """True si el servidor acepta la version, False si la rechaza, None si este cliente no puede probarla."""
    # solo se comprueba si el servidor negocia la version: el certificado ya se valido aparte
    contexto = _contextoPermisivo()
    try:
        contexto.minimum_version = version
        contexto.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None
    try:
        # se compara con la negociada: si este OpenSSL ignorase el minimo y el maximo, un
        # servidor moderno pareceria aceptar TLS 1.0
        return _conectarTls(ip, host, puerto, contexto)[1] == _NOMBRES_VERSION_SSL[version]
    except ssl.SSLError as error:
        # "no protocols available": es el OpenSSL de este servidor el que no puede ofrecerla
        return None if "NO_PROTOCOLS_AVAILABLE" in str(error).upper() else False
    except OSError:
        return False


def _contextoPermisivo() -> ssl.SSLContext:
    """Contexto que acepta cualquier certificado y version, solo para descargar el certificado.

    No se usa para confiar en el servidor ni para enviarle datos: sirve para mostrar un
    certificado caducado, autofirmado o de otro nombre, que es justo lo que se quiere revisar.
    """
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE
    try:
        contexto.minimum_version = ssl.TLSVersion.TLSv1
        # OpenSSL 3 desactiva TLS 1.0/1.1 en su nivel de seguridad por defecto
        contexto.set_ciphers("DEFAULT:@SECLEVEL=0")
    except (ValueError, ssl.SSLError):
        logger.debug("Este OpenSSL no permite bajar a TLS 1.0; se usa su minimo")
    return contexto


def _conectarSinValidar(ip: str, host: str, puerto: int) -> tuple[bytes, str, tuple]:
    try:
        return _conectarTls(ip, host, puerto, _contextoPermisivo())
    except (ssl.SSLError, OSError) as error:
        raise ValueError(f"No se pudo establecer TLS con {host}:{puerto}: {error}")


def certificadoTlsHost(destino: str, puerto: object = "") -> dict:
    """Descarga y describe el certificado TLS de un servidor y las versiones que acepta.

    Primero conecta validando como un navegador (cadena y nombre); si falla, vuelve a conectar
    sin validar solo para poder mostrar el certificado e indicar por que no es valido.

    Args:
        destino: Host, host:puerto o URL.
        puerto: Puerto si no va en el destino (443 por defecto).

    Returns:
        Validez de la conexion, version y cifrado negociados, versiones aceptadas y los campos
        del certificado.

    Raises:
        ValueError: Si el host no es valido, apunta a una red interna o no responde por TLS.
    """
    host, numeroPuerto = _separarHostPuerto(destino, puerto)
    ip = str(recon.verificarHostPermitido(host) or host)
    errorValidacion = None
    try:
        der, version, cifrado = _conectarTls(ip, host, numeroPuerto, ssl.create_default_context())
    except ssl.SSLCertVerificationError as error:
        errorValidacion = error.verify_message or str(error)
    except ssl.SSLError as error:
        # el servidor solo habla versiones o cifrados que un navegador actual rechaza
        errorValidacion = f"negociacion rechazada por un cliente moderno ({getattr(error, 'reason', None) or error})"
    except OSError as error:
        raise ValueError(f"No se pudo conectar con {host}:{numeroPuerto}: {error}")
    if errorValidacion:
        der, version, cifrado = _conectarSinValidar(ip, host, numeroPuerto)

    certificado = x509.load_der_x509_certificate(der)
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(VERSIONES_TLS)) as ejecutor:
        futuros = {nombre: ejecutor.submit(_versionAceptada, ip, host, numeroPuerto, valor) for nombre, valor in VERSIONES_TLS.items()}
        versiones = {nombre: futuro.result() for nombre, futuro in futuros.items()}
    avisos = [f"{nombre} aceptado: version obsoleta" for nombre in ("TLSv1.0", "TLSv1.1") if versiones.get(nombre)]
    if errorValidacion:
        avisos.insert(0, f"Un navegador rechazaria la conexion: {errorValidacion}")
    return {
        "host": host,
        "puerto": numeroPuerto,
        "ip": ip,
        "valido": errorValidacion is None,
        "versionNegociada": version,
        "cifrado": cifrado[0] if cifrado else None,
        "versionesAceptadas": versiones,
        "avisos": avisos,
        "certificado": describirCertificado(certificado),
        "pem": certificadoAPem(certificado),
    }


# --- Pwned Passwords ---------------------------------------------------------------------------

URL_PWNED_PASSWORDS = "https://api.pwnedpasswords.com/range/"
MAX_BYTES_PWNED = 2 * 1024 * 1024


def comprobarContrasenaFiltrada(contrasena: str) -> dict:
    """Comprueba si una contrasena aparece en filtraciones conocidas (Have I Been Pwned).

    Usa k-anonimato: solo se envian los 5 primeros caracteres del SHA-1 y la comparacion se
    hace aqui. Con Add-Padding la respuesta tiene siempre un tamano parecido, para que ni
    siquiera su longitud delate el prefijo.

    Args:
        contrasena: Contrasena a comprobar (no se guarda ni se registra).

    Returns:
        Si esta filtrada, cuantas veces y el prefijo enviado.

    Raises:
        ValueError: Si esta vacia o el servicio no responde.
    """
    if not contrasena:
        raise ValueError("Escribe la contrasena a comprobar")
    resumen = hashlib.sha1(contrasena.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefijo, sufijo = resumen[:5], resumen[5:]
    peticion = urllib.request.Request(URL_PWNED_PASSWORDS + prefijo, headers={"Add-Padding": "true", "User-Agent": "WebsTools"})
    try:
        with urllib.request.urlopen(peticion, timeout=Config.osintTimeoutSegundos) as respuesta:
            cuerpo = respuesta.read(MAX_BYTES_PWNED).decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError, ValueError) as error:
        raise ValueError(f"No se pudo consultar Pwned Passwords: {error}")
    apariciones = 0
    for linea in cuerpo.splitlines():
        sufijoLinea, _, cuenta = linea.strip().partition(":")
        if sufijoLinea == sufijo:
            apariciones = int(cuenta) if cuenta.isdigit() else 0
            break
    return {
        "filtrada": apariciones > 0,
        "apariciones": apariciones,
        "prefijoEnviado": prefijo,
        "nota": "Solo se envio el prefijo del SHA-1; la contrasena no sale del servidor ni se guarda.",
    }


# --- Listas negras DNSBL -----------------------------------------------------------------------

LISTAS_NEGRAS_IP = {
    "zen.spamhaus.org": "Spamhaus ZEN", "bl.spamcop.net": "SpamCop", "b.barracudacentral.org": "Barracuda",
    "psbl.surriel.com": "PSBL", "dnsbl-1.uceprotect.net": "UCEPROTECT 1", "bl.mailspike.net": "Mailspike",
    "dnsbl.dronebl.org": "DroneBL", "ix.dnsbl.manitu.net": "NiX Spam", "all.s5h.net": "s5h",
}
LISTAS_NEGRAS_DOMINIO = {"dbl.spamhaus.org": "Spamhaus DBL", "multi.surbl.org": "SURBL", "black.uribl.com": "URIBL"}
TIMEOUT_DNSBL_SEGUNDOS = 3


def _consultarLista(nombre: str, lista: str, descripcion: str) -> dict:
    try:
        respuestas = _consultar(f"{nombre}.{lista}", "A", TIMEOUT_DNSBL_SEGUNDOS)
    except ValueError as error:
        return {"lista": descripcion, "zona": lista, "listada": None, "error": str(error)}
    if not respuestas:
        return {"lista": descripcion, "zona": lista, "listada": False}
    # 127.255.255.x es la forma de Spamhaus de decir "consulta rechazada" (por ejemplo, si se
    # pregunta a traves de un resolver publico como 8.8.8.8), no que este listada
    if all(respuesta.startswith("127.255.255.") for respuesta in respuestas):
        return {"lista": descripcion, "zona": lista, "listada": None, "error": "la lista rechazo la consulta (suele pasar con resolvers publicos)"}
    motivo = None
    try:
        motivo = " ".join(_consultar(f"{nombre}.{lista}", "TXT", TIMEOUT_DNSBL_SEGUNDOS)) or None
    except ValueError:
        pass
    return {"lista": descripcion, "zona": lista, "listada": True, "codigos": respuestas, "motivo": motivo}


def comprobarListasNegras(objetivo: str) -> dict:
    """Comprueba una IPv4 o un dominio en las principales listas negras de spam (DNSBL).

    Para un dominio se consultan las listas de dominios y, ademas, sus IPs (registro A) en las
    listas de IPs.

    Args:
        objetivo: IPv4 o dominio.

    Returns:
        Resultado por lista y cuantas lo tienen listado.

    Raises:
        ValueError: Si no es una IPv4 ni un dominio valido.
    """
    objetivo = (objetivo or "").strip().lower().rstrip(".")
    consultas = []
    if _esIp(objetivo):
        if ipaddress.ip_address(objetivo).version != 4:
            raise ValueError("Las listas negras consultadas solo admiten IPv4")
        ips = [objetivo]
    else:
        dominio = _normalizarDominio(objetivo)
        consultas += [(dominio, zona, nombre) for zona, nombre in LISTAS_NEGRAS_DOMINIO.items()]
        ips = _consultar(dominio, "A")[:2]
    for ip in ips:
        invertida = ".".join(reversed(ip.split(".")))
        consultas += [(invertida, zona, f"{nombre} ({ip})") for zona, nombre in LISTAS_NEGRAS_IP.items()]

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ejecutor:
        resultados = list(ejecutor.map(lambda consulta: _consultarLista(*consulta), consultas))
    return {
        "objetivo": objetivo,
        "ipsComprobadas": ips,
        "listasConsultadas": len(resultados),
        "listada": sum(1 for resultado in resultados if resultado["listada"]),
        "resultados": resultados,
    }


# --- Typosquatting -----------------------------------------------------------------------------

TECLADO_QWERTY = {
    "q": "wa", "w": "qeas", "e": "wrds", "r": "etdf", "t": "ryfg", "y": "tugh", "u": "yihj", "i": "uojk",
    "o": "ipkl", "p": "ol", "a": "qwsz", "s": "awedxz", "d": "serfcx", "f": "drtgvc", "g": "ftyhbv",
    "h": "gyujnb", "j": "huikmn", "k": "jiolm", "l": "kop", "z": "asx", "x": "zsdc", "c": "xdfv",
    "v": "cfgb", "b": "vghn", "n": "bhjm", "m": "njk",
}
HOMOGLIFOS = {"o": ("0",), "l": ("1", "i"), "i": ("1", "l"), "m": ("rn",), "w": ("vv",), "e": ("3",), "a": ("4",), "s": ("5",), "g": ("q",)}
TLDS_ALTERNATIVOS = ("com", "net", "org", "es", "co", "io", "info", "biz", "app", "xyz", "online", "site", "eu")
MAX_VARIANTES_TYPOSQUATTING = 250
# medido: subir de 16 hilos no acelera, porque lo que tarda son los DNS que no responden
HILOS_TYPOSQUATTING = 16
TIMEOUT_TYPOSQUATTING_SEGUNDOS = 3
PLAZO_TOTAL_TYPOSQUATTING_SEGUNDOS = 25


def generarVariantes(dominio: str) -> dict[str, str]:
    """Dominios parecidos que un atacante podria registrar, con la tecnica que los genera.

    Args:
        dominio: Dominio original (ej. ejemplo.com).

    Returns:
        Diccionario variante -> tecnica, sin el original.
    """
    nombre, _, tld = dominio.rpartition(".")
    if not nombre:
        raise ValueError("Indica un dominio con su extension (ej. ejemplo.com)")
    etiquetas, _, principal = nombre.rpartition(".")
    prefijo = f"{etiquetas}." if etiquetas else ""
    variantes = {}

    def anadir(candidato: str, tecnica: str) -> None:
        candidato = candidato.strip("-.")
        if candidato and candidato != principal and re.fullmatch(r"[a-z0-9.-]{1,63}", candidato):
            variantes.setdefault(f"{prefijo}{candidato}.{tld}", tecnica)

    for posicion in range(len(principal)):
        letra = principal[posicion]
        anadir(principal[:posicion] + principal[posicion + 1:], "omision")
        anadir(principal[:posicion] + letra + principal[posicion:], "repeticion")
        if posicion + 1 < len(principal):
            anadir(principal[:posicion] + principal[posicion + 1] + letra + principal[posicion + 2:], "transposicion")
            anadir(principal[:posicion + 1] + "-" + principal[posicion + 1:], "guion")
            anadir(principal[:posicion + 1] + "." + principal[posicion + 1:], "subdominio")
        for vecina in TECLADO_QWERTY.get(letra, ""):
            anadir(principal[:posicion] + vecina + principal[posicion + 1:], "tecla vecina")
            anadir(principal[:posicion] + vecina + principal[posicion:], "insercion")
        for parecido in HOMOGLIFOS.get(letra, ()):
            anadir(principal[:posicion] + parecido + principal[posicion + 1:], "homoglifo")
    for otroTld in TLDS_ALTERNATIVOS:
        if otroTld != tld:
            variantes.setdefault(f"{prefijo}{principal}.{otroTld}", "otra extension")
    variantes.pop(dominio, None)
    return dict(list(variantes.items())[:MAX_VARIANTES_TYPOSQUATTING])


def _resolverVariante(dominio: str) -> dict | None:
    """Estado de una variante: None si no existe, o sus IPs y MX.

    Un dominio libre da NXDOMAIN al momento desde el servidor del TLD; si la consulta agota el
    plazo es que esta delegado a unos DNS que no responden, asi que casi siempre esta registrado.
    """
    try:
        direcciones = _consultar(dominio, "A", TIMEOUT_TYPOSQUATTING_SEGUNDOS)
        servidoresCorreo = _consultar(dominio, "MX", TIMEOUT_TYPOSQUATTING_SEGUNDOS) if direcciones else []
    except ValueError:
        return {"dominio": dominio, "ips": [], "mx": [], "sinRespuesta": True}
    if not direcciones and not servidoresCorreo:
        return None
    return {"dominio": dominio, "ips": direcciones, "mx": servidoresCorreo, "sinRespuesta": False}


def buscarTyposquatting(dominio: str) -> dict:
    """Genera variantes de un dominio y comprueba cuales estan registradas y resuelven.

    Una variante con MX puede recibir correo: es la senal mas clara de que alguien la prepara
    para phishing.

    Args:
        dominio: Dominio a proteger.

    Returns:
        Cuantas variantes se probaron y las que resuelven, con sus IPs, MX y tecnica.

    Raises:
        ValueError: Si el dominio no es valido.
    """
    dominio = _normalizarDominio(dominio)
    variantes = generarVariantes(dominio)
    limite = time.monotonic() + PLAZO_TOTAL_TYPOSQUATTING_SEGUNDOS
    registradas = []
    incompleto = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=HILOS_TYPOSQUATTING) as ejecutor:
        futuros = {ejecutor.submit(_resolverVariante, variante): variante for variante in variantes}
        try:
            for futuro in concurrent.futures.as_completed(futuros, timeout=max(limite - time.monotonic(), 1)):
                resultado = futuro.result()
                if resultado:
                    registradas.append({**resultado, "tecnica": variantes[futuros[futuro]]})
        except concurrent.futures.TimeoutError:
            incompleto = True
            for futuro in futuros:
                futuro.cancel()
    sinRespuesta = sorted(fila["dominio"] for fila in registradas if fila["sinRespuesta"])
    activas = sorted((fila for fila in registradas if not fila["sinRespuesta"]), key=lambda fila: (not fila["mx"], fila["dominio"]))
    for fila in activas:
        del fila["sinRespuesta"]
    return {
        "dominio": dominio,
        "variantesProbadas": len(variantes),
        "registradas": len(activas),
        "conCorreo": sum(1 for fila in activas if fila["mx"]),
        "incompleto": incompleto,
        "resultados": activas,
        "sinRespuesta": sinRespuesta,
        "notaSinRespuesta": "Sus DNS no contestaron a tiempo: suelen estar registradas pero aparcadas o mal configuradas" if sinRespuesta else None,
    }


# --- Politicas de seguridad del dominio --------------------------------------------------------

def _descargarTexto(url: str, seguirRedirecciones: bool) -> tuple[int | None, str | None]:
    """GET con las protecciones SSRF de recon; (estado, texto) o (None, None) si no responde."""
    try:
        respuesta, cuerpo = recon._descargar(url, seguirRedirecciones=seguirRedirecciones)
    except ValueError:
        return None, None
    return respuesta.status_code, cuerpo.decode("utf-8", errors="replace")


def _caa(dominio: str) -> dict:
    registros = _consultar(dominio, "CAA")
    return {
        "configurado": bool(registros),
        "registros": registros,
        "nota": None if registros else "Sin CAA cualquier autoridad de certificacion puede emitir certificados para el dominio",
    }


def _dnssec(dominio: str) -> dict:
    claves = _consultar(dominio, "DNSKEY")
    delegacion = _consultar(dominio, "DS")
    return {
        "firmado": bool(claves),
        "delegacionDs": bool(delegacion),
        "activo": bool(claves and delegacion),
        "nota": "Claves publicadas pero sin DS en la zona padre: la cadena de confianza esta rota" if claves and not delegacion else None,
    }


def _mtaSts(dominio: str) -> dict:
    registro = _txt(f"_mta-sts.{dominio}", "v=STSv1")
    if not registro:
        return {"configurado": False, "registro": None}
    # RFC 8461: la politica no puede servirse tras una redireccion
    estado, politica = _descargarTexto(f"https://mta-sts.{dominio}/.well-known/mta-sts.txt", seguirRedirecciones=False)
    campos = dict(
        (clave.strip().lower(), valor.strip())
        for clave, _, valor in (linea.partition(":") for linea in (politica or "").splitlines()) if valor
    )
    return {
        "configurado": True,
        "registro": registro,
        "politicaDescargada": estado == 200,
        "modo": campos.get("mode"),
        "maxAge": campos.get("max_age"),
    }


def _securityTxt(dominio: str) -> dict:
    for ruta in ("/.well-known/security.txt", "/security.txt"):
        # muchos dominios redirigen a www; recon valida cada salto contra las redes internas
        estado, texto = _descargarTexto(f"https://{dominio}{ruta}", seguirRedirecciones=True)
        if estado == 200 and texto and "contact:" in texto.lower():
            campos = {}
            for linea in texto.splitlines():
                clave, _, valor = linea.partition(":")
                if valor and not linea.startswith("#"):
                    campos.setdefault(clave.strip().lower(), []).append(valor.strip())
            caducidad = (campos.get("expires") or [None])[0]
            caducado = None
            if caducidad:
                try:
                    # la RFC 9116 usa "Z", pero hay quien la escribe en minuscula
                    momento = datetime.datetime.fromisoformat(caducidad.upper().replace("Z", "+00:00"))
                    caducado = momento < datetime.datetime.now(datetime.timezone.utc)
                except ValueError:
                    caducado = None
            return {"publicado": True, "ruta": ruta, "contacto": campos.get("contact", []), "expira": caducidad, "caducado": caducado, "politica": (campos.get("policy") or [None])[0]}
    return {"publicado": False}


def comprobarPoliticasDominio(dominio: str) -> dict:
    """Revisa las politicas de seguridad que publica un dominio.

    Args:
        dominio: Dominio a revisar.

    Returns:
        Estado de CAA, DNSSEC, MTA-STS, TLS-RPT, BIMI y security.txt, con una puntuacion de
        cuantas estan presentes.

    Raises:
        ValueError: Si el dominio no es valido o no existe.
    """
    dominio = _normalizarDominio(dominio)
    if not _consultar(dominio, "SOA") and not _consultar(dominio, "A"):
        raise ValueError(f"El dominio {dominio} no existe o no tiene registros")
    tareas = {
        "caa": lambda: _caa(dominio),
        "dnssec": lambda: _dnssec(dominio),
        "mtaSts": lambda: _mtaSts(dominio),
        "tlsRpt": lambda: {"registro": _txt(f"_smtp._tls.{dominio}", "v=TLSRPTv1")},
        "bimi": lambda: {"registro": _txt(f"default._bimi.{dominio}", "v=BIMI1")},
        "securityTxt": lambda: _securityTxt(dominio),
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(tareas)) as ejecutor:
        futuros = {nombre: ejecutor.submit(tarea) for nombre, tarea in tareas.items()}
        resultados = {}
        for nombre, futuro in futuros.items():
            try:
                resultados[nombre] = futuro.result()
            except ValueError as error:
                resultados[nombre] = {"error": str(error)}
    presentes = [
        bool(resultados["caa"].get("configurado")), bool(resultados["dnssec"].get("activo")),
        bool(resultados["mtaSts"].get("configurado")), bool(resultados["tlsRpt"].get("registro")),
        bool(resultados["bimi"].get("registro")), bool(resultados["securityTxt"].get("publicado")),
    ]
    return {"dominio": dominio, "puntuacion": f"{sum(presentes)}/{len(presentes)}", **resultados}
