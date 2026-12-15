import base64
import datetime
import glob
import http.client
import io
import ipaddress
import json
import math
import os
import random
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.parse
import warnings
import zipfile

import httpx
import qrcode
import qrcode.exceptions
import yt_dlp
from PIL import Image

import registro_procesos
from categories.archivos import sandbox
from config import Config
from limites_peticion import maxPixelesImagen

from .proxy_ip_fijada import ProxyIpFijada

# mismo tope que en archivos: leerQr decodifica imagenes subidas por el usuario
Image.MAX_IMAGE_PIXELS = 40_000_000
warnings.filterwarnings("error", category=Image.DecompressionBombWarning)

FORMATOS_CLAVE_API = ("hex", "base64", "urlsafe")

# Descargador de video/audio: limitado a webs conocidas de video/streaming para evitar
# que el extractor generico de yt-dlp se use como vector de SSRF contra IPs internas.
DOMINIOS_DESCARGA_PERMITIDOS = (
    "youtube.com", "youtu.be", "twitter.com", "x.com", "tiktok.com",
    "instagram.com", "facebook.com", "vimeo.com", "twitch.tv", "reddit.com",
    "soundcloud.com", "dailymotion.com",
)

FORMATOS_DESCARGA_PERMITIDOS = ("mp4", "mp3")
CALIDADES_VIDEO_DESCARGA = ("mejor", "1080p", "720p", "480p", "360p")
CALIDADES_AUDIO_DESCARGA = ("320kbps", "192kbps", "128kbps")

TIMEOUT_DESCARGA_MEDIA_SEGUNDOS = 120
TAMANO_MAXIMO_DESCARGA_MEDIA_BYTES = 200 * 1024 * 1024

# InternetDownloader: proteccion SSRF. Solo esquemas web, sin seguir redirecciones ciegamente,
# resolucion de IP validada justo antes de conectar (evita rebinding DNS) y limites de tamano/tiempo
ESQUEMAS_DESCARGA_PERMITIDOS = ("http", "https")
TAMANO_MAXIMO_DESCARGA_BYTES = 100 * 1024 * 1024
TIMEOUT_CONEXION_DESCARGA_SEGUNDOS = 5
TIMEOUT_LECTURA_DESCARGA_SEGUNDOS = 15
MAX_REDIRECCIONES_DESCARGA = 2
TAMANO_CHUNK_DESCARGA_BYTES = 65536
# el timeout de lectura es por llamada: un servidor que gotea un byte cada pocos segundos lo
# esquivaba y retenia el hilo de gunicorn; este plazo limita la descarga entera
PLAZO_TOTAL_DESCARGA_SEGUNDOS = 60

MAX_BYTES_QR = 2953

# 100.64.0.0/10 (CGNAT, tambien Tailscale) no cuenta como privada para ipaddress
RANGOS_BLOQUEADOS_IPV4 = ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10")
RANGOS_BLOQUEADOS_IPV6 = ("::1/128", "fc00::/7")
UNIDADES_LONGITUD = {"m": 1, "km": 1000, "cm": 0.01, "mm": 0.001, "mi": 1609.344, "yd": 0.9144, "ft": 0.3048, "in": 0.0254}
UNIDADES_PESO = {"kg": 1, "g": 0.001, "mg": 0.000001, "lb": 0.45359237, "oz": 0.028349523125, "t": 1000}
UNIDADES_DATOS = {"b": 1 / 8, "byte": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3, "tb": 1024**4}
CATEGORIAS_UNIDADES = {"longitud": UNIDADES_LONGITUD, "peso": UNIDADES_PESO, "datos": UNIDADES_DATOS}


def timestampAFecha(timestampUnix):
    try:
        timestampUnix = float(timestampUnix)
    except (TypeError, ValueError):
        raise ValueError("Timestamp invalido")
    try:
        fecha = datetime.datetime.fromtimestamp(timestampUnix, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError(f"Timestamp fuera de rango: {error}")
    return {"timestampUnix": timestampUnix, "fechaIso": fecha.isoformat()}


def fechaATimestamp(fechaIso):
    fechaIso = fechaIso.strip()
    if not fechaIso:
        raise ValueError("Indica una fecha en formato ISO 8601")
    try:
        fecha = datetime.datetime.fromisoformat(fechaIso)
    except ValueError as error:
        raise ValueError(f"Fecha invalida: {error}")
    if fecha.tzinfo is None:
        fecha = fecha.replace(tzinfo=datetime.timezone.utc)
    return {"fechaIso": fecha.isoformat(), "timestampUnix": fecha.timestamp()}


def convertirUnixTime(valor, unidad):
    unidad = unidad.lower()
    if unidad not in ("segundos", "milisegundos"):
        raise ValueError(f"Unidad no soportada: {unidad}")

    if valor is None or str(valor).strip() == "":
        segundos = datetime.datetime.now(datetime.timezone.utc).timestamp()
    else:
        try:
            valorNumerico = float(valor)
        except ValueError:
            raise ValueError("Valor invalido")
        segundos = valorNumerico / 1000 if unidad == "milisegundos" else valorNumerico

    try:
        fecha = datetime.datetime.fromtimestamp(segundos, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError) as error:
        raise ValueError(f"Valor fuera de rango: {error}")

    return {"segundos": segundos, "milisegundos": segundos * 1000, "fechaIso": fecha.isoformat()}


def _convertirTemperatura(valor, origen, destino):
    unidadesValidas = ("c", "f", "k")
    if origen not in unidadesValidas or destino not in unidadesValidas:
        raise ValueError("Unidades de temperatura validas: c (Celsius), f (Fahrenheit), k (Kelvin)")

    if origen == "c":
        celsius = valor
    elif origen == "f":
        celsius = (valor - 32) * 5 / 9
    else:
        celsius = valor - 273.15

    if destino == "c":
        resultado = celsius
    elif destino == "f":
        resultado = celsius * 9 / 5 + 32
    else:
        resultado = celsius + 273.15

    return {"categoria": "temperatura", "valor": valor, "unidadOrigen": origen, "unidadDestino": destino, "resultado": resultado}


def _comprobarResultadoFinito(conversion):
    """Rechaza una conversion cuyo resultado desborda a infinito (p. ej. 1e308 tb a b)."""
    if not math.isfinite(conversion["resultado"]):
        raise ValueError("El resultado es demasiado grande para representarlo")
    return conversion


def convertirUnidades(categoria, valor, unidadOrigen, unidadDestino):
    categoria = categoria.strip().lower()
    try:
        valor = float(valor)
    except (TypeError, ValueError):
        raise ValueError("Valor invalido")
    # nan e inf no son JSON valido: jsonify los emitiria como NaN/Infinity y el navegador no los lee
    if not math.isfinite(valor):
        raise ValueError("Valor invalido: debe ser un numero finito")
    unidadOrigen = unidadOrigen.strip().lower()
    unidadDestino = unidadDestino.strip().lower()

    if categoria == "temperatura":
        return _comprobarResultadoFinito(_convertirTemperatura(valor, unidadOrigen, unidadDestino))

    factores = CATEGORIAS_UNIDADES.get(categoria)
    if factores is None:
        categoriasValidas = ", ".join(list(CATEGORIAS_UNIDADES.keys()) + ["temperatura"])
        raise ValueError(f"Categoria no soportada: {categoria}. Categorias validas: {categoriasValidas}")
    if unidadOrigen not in factores or unidadDestino not in factores:
        raise ValueError(f"Unidad no soportada para {categoria}. Unidades validas: {', '.join(factores.keys())}")

    valorBase = valor * factores[unidadOrigen]
    resultado = valorBase / factores[unidadDestino]
    return _comprobarResultadoFinito(
        {"categoria": categoria, "valor": valor, "unidadOrigen": unidadOrigen, "unidadDestino": unidadDestino, "resultado": resultado}
    )


def generarClaveApi(longitudBytes, formato):
    formato = formato.lower()
    if formato not in FORMATOS_CLAVE_API:
        raise ValueError(f"Formato no soportado: {formato}")
    try:
        longitudBytes = int(longitudBytes)
    except (TypeError, ValueError):
        raise ValueError("Longitud invalida")
    if not (8 <= longitudBytes <= 128):
        raise ValueError("La longitud debe estar entre 8 y 128 bytes")

    claveBytes = secrets.token_bytes(longitudBytes)
    if formato == "hex":
        clave = claveBytes.hex()
    elif formato == "base64":
        clave = base64.b64encode(claveBytes).decode("ascii")
    else:
        clave = base64.urlsafe_b64encode(claveBytes).decode("ascii").rstrip("=")

    return {"longitudBytes": longitudBytes, "formato": formato, "claveApi": clave}


def _esIpBloqueada(direccionIp):
    rangosBloqueados = RANGOS_BLOQUEADOS_IPV4 if direccionIp.version == 4 else RANGOS_BLOQUEADOS_IPV6
    if any(direccionIp in ipaddress.ip_network(rango) for rango in rangosBloqueados):
        return True
    # defensa en profundidad adicional a la lista explicita de rangos anterior
    return (
        direccionIp.is_private
        or direccionIp.is_loopback
        or direccionIp.is_link_local
        or direccionIp.is_reserved
        or direccionIp.is_multicast
        or direccionIp.is_unspecified
        or not direccionIp.is_global
    )


def _resolverIpSegura(host):
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as error:
        raise ValueError(f"No se pudo resolver el host: {error}")

    ipsResueltas = []
    for info in infos:
        direccionTexto = info[4][0].split("%")[0]
        try:
            ipsResueltas.append(ipaddress.ip_address(direccionTexto))
        except ValueError:
            continue
    if not ipsResueltas:
        raise ValueError("No se pudo resolver el host a una direccion IP")

    # se rechazan todas las IPs si cualquiera de las resueltas es privada/reservada
    for direccionIp in ipsResueltas:
        if _esIpBloqueada(direccionIp):
            raise ValueError(f"El host resuelve a una direccion IP no permitida: {direccionIp}")

    return ipsResueltas[0]


class TransporteIpValidada(httpx.HTTPTransport):
    """Transporte de httpx que resuelve cada host una sola vez, lo valida y conecta a esa IP.

    Validar con un hook y dejar que httpx resolviese despues dejaba una ventana de DNS
    rebinding: un dominio con TTL 0 podia dar una IP publica al validar y una interna al
    conectar. Aqui la IP validada es la misma a la que se conecta; la cabecera Host y el SNI
    (con el que se verifica el certificado) siguen siendo el nombre original. Se aplica a cada
    salto de redireccion, porque httpx pasa cada peticion por el transporte.

    Con [osint] permitirRedesInternas = true no valida ni fija nada.

    Example:
        >>> with httpx.Client(transport=TransporteIpValidada()) as cliente:
        ...     cliente.get("https://example.com/")
    """

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        """Envia la peticion a la IP validada del host.

        Args:
            request: Peticion construida por el cliente.

        Returns:
            La respuesta del servidor.

        Raises:
            ValueError: Si el host no resuelve o resuelve a una IP no permitida.
        """
        if Config.osintPermitirRedesInternas:
            return super().handle_request(request)
        host = request.url.host
        direccionIp = str(_resolverIpSegura(host))
        if direccionIp == host:
            return super().handle_request(request)
        extensiones = {**request.extensions, "sni_hostname": host}
        peticionFijada = httpx.Request(
            request.method, request.url.copy_with(host=direccionIp),
            headers=request.headers, stream=request.stream, extensions=extensiones,
        )
        return super().handle_request(peticionFijada)


def _conectarSocketSeguro(host, puerto, esHttps):
    # se resuelve y valida la IP justo antes de conectar, y se conecta directamente a esa IP
    # (en vez de dejar que la libreria HTTP vuelva a resolver el host) para evitar DNS rebinding
    direccionIp = _resolverIpSegura(host)
    try:
        sock = socket.create_connection((str(direccionIp), puerto), timeout=TIMEOUT_CONEXION_DESCARGA_SEGUNDOS)
    except OSError as error:
        raise ValueError(f"No se pudo conectar: {error}")
    sock.settimeout(TIMEOUT_LECTURA_DESCARGA_SEGUNDOS)
    if esHttps:
        try:
            contexto = ssl.create_default_context()
            sock = contexto.wrap_socket(sock, server_hostname=host)
        except ssl.SSLError as error:
            sock.close()
            raise ValueError(f"Error TLS: {error}")
    return sock


def _descargarUnaVez(url):
    partes = urllib.parse.urlparse(url)
    if partes.scheme not in ESQUEMAS_DESCARGA_PERMITIDOS:
        raise ValueError(f"Esquema no permitido: {partes.scheme or '(vacio)'}. Solo se permiten http y https")
    host = partes.hostname
    if not host:
        raise ValueError("La URL no tiene un host valido")
    try:
        # http.client codifica la peticion en ASCII: un host o una ruta con unicode daba
        # "'ascii' codec can't encode", asi que el host va en IDNA y la ruta en porcentaje
        host = host.encode("idna").decode("ascii")
        puerto = partes.port or (443 if partes.scheme == "https" else 80)
    except UnicodeError:
        raise ValueError("El host de la URL no es valido")
    except ValueError as error:
        raise ValueError(f"Puerto invalido en la URL: {error}")

    ruta = urllib.parse.quote(partes.path or "/", safe="/%:@!$&'()*+,;=-._~")
    if partes.query:
        ruta += "?" + urllib.parse.quote(partes.query, safe="%&=+/?:@!$'()*,;-._~")

    sock = _conectarSocketSeguro(host, puerto, partes.scheme == "https")
    conexion = http.client.HTTPConnection(host, puerto, timeout=TIMEOUT_LECTURA_DESCARGA_SEGUNDOS)
    conexion.sock = sock
    try:
        conexion.request(
            "GET", ruta, headers={"Host": host, "User-Agent": "WebTools-InternetDownloader/1.0", "Accept-Encoding": "identity"}
        )
        respuesta = conexion.getresponse()

        if respuesta.status in (301, 302, 303, 307, 308):
            ubicacion = respuesta.headers.get("Location")
            if not ubicacion:
                raise ValueError("Redireccion sin cabecera Location")
            return None, urllib.parse.urljoin(url, ubicacion)

        if respuesta.status != 200:
            raise ValueError(f"El servidor respondio con estado {respuesta.status}")

        longitudDeclarada = respuesta.headers.get("Content-Length")
        if longitudDeclarada and int(longitudDeclarada) > TAMANO_MAXIMO_DESCARGA_BYTES:
            raise ValueError(f"El archivo supera el limite maximo de {TAMANO_MAXIMO_DESCARGA_BYTES} bytes")

        contenido = bytearray()
        limiteTiempo = time.monotonic() + PLAZO_TOTAL_DESCARGA_SEGUNDOS
        while True:
            trozo = respuesta.read(TAMANO_CHUNK_DESCARGA_BYTES)
            if not trozo:
                break
            contenido.extend(trozo)
            if time.monotonic() > limiteTiempo:
                raise ValueError(f"La descarga supero el plazo maximo de {PLAZO_TOTAL_DESCARGA_SEGUNDOS} segundos")
            if len(contenido) > TAMANO_MAXIMO_DESCARGA_BYTES:
                raise ValueError(f"El archivo supera el limite maximo de {TAMANO_MAXIMO_DESCARGA_BYTES} bytes")

        tipoContenido = respuesta.headers.get("Content-Type", "application/octet-stream")
        resultado = {"urlFinal": url, "tipoContenido": tipoContenido, "tamanoBytes": len(contenido), "contenido": bytes(contenido)}
        return resultado, None
    except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError) as error:
        raise ValueError(f"No se pudo completar la descarga: {error}")
    finally:
        conexion.close()


def descargarUrlSegura(url):
    url = (url or "").strip()
    if not url:
        raise ValueError("Indica una URL")

    urlActual = url
    for _intento in range(MAX_REDIRECCIONES_DESCARGA + 1):
        resultado, urlRedirigida = _descargarUnaVez(urlActual)
        if resultado is not None:
            return resultado
        urlActual = urlRedirigida

    raise ValueError("Se supero el numero maximo de redirecciones permitidas")


def generarQr(texto):
    texto = (texto or "").strip()
    if not texto:
        raise ValueError("Indica un texto o URL para generar el codigo QR")
    # el QR mas grande (version 40, correccion L) admite 2953 bytes; qrcode solo lo descubre tras
    # probar todas las versiones, 2 s de CPU con 1M caracteres
    if len(texto.encode("utf-8")) > MAX_BYTES_QR:
        raise ValueError(f"El texto es demasiado largo para un codigo QR (maximo {MAX_BYTES_QR} bytes)")

    try:
        imagen = qrcode.make(texto)
    except (qrcode.exceptions.DataOverflowError, ValueError):
        # qrcode lanza "Invalid version (was 41, expected 1 to 40)" cuando no cabe en un QR
        raise ValueError(f"El texto es demasiado largo para un codigo QR ({len(texto)} caracteres)")
    buffer = io.BytesIO()
    imagen.save(buffer, format="PNG")
    return buffer.getvalue()


def leerQr(imagenBytes):
    """Lee los codigos QR de una imagen en el proceso aislado (ver ``qr_proceso.py``).

    Args:
        imagenBytes: Contenido de la imagen subida.

    Returns:
        ``{"encontrados": n, "codigos": [...]}``.

    Raises:
        ValueError: Si la imagen esta vacia, no se puede leer o agota el plazo.
    """
    if not imagenBytes:
        raise ValueError("El archivo esta vacio")
    return sandbox.ejecutar("leerQr", imagenBytes, maxPixelesImagen())


PALABRAS_LOREM_IPSUM = (
    "lorem", "ipsum", "dolor", "sit", "amet", "consectetur", "adipiscing", "elit", "sed", "do",
    "eiusmod", "tempor", "incididunt", "ut", "labore", "et", "dolore", "magna", "aliqua", "enim",
    "ad", "minim", "veniam", "quis", "nostrud", "exercitation", "ullamco", "laboris", "nisi", "aliquip",
    "ex", "ea", "commodo", "consequat", "duis", "aute", "irure", "in", "reprehenderit", "voluptate",
    "velit", "esse", "cillum", "eu", "fugiat", "nulla", "pariatur", "excepteur", "sint", "occaecat",
    "cupidatat", "non", "proident", "sunt", "culpa", "qui", "officia", "deserunt", "mollit", "anim",
    "id", "est", "laborum",
)


def _generarFraseLorem(numPalabras):
    palabras = [random.choice(PALABRAS_LOREM_IPSUM) for _ in range(numPalabras)]
    frase = " ".join(palabras)
    return frase[0].upper() + frase[1:] + "."


def generarLoremIpsum(numParrafos, numFrasesPorParrafo):
    try:
        numParrafos = int(numParrafos)
        numFrasesPorParrafo = int(numFrasesPorParrafo)
    except (TypeError, ValueError):
        raise ValueError("Numero de parrafos o frases invalido")
    if not (1 <= numParrafos <= 20):
        raise ValueError("El numero de parrafos debe estar entre 1 y 20")
    if not (1 <= numFrasesPorParrafo <= 20):
        raise ValueError("El numero de frases por parrafo debe estar entre 1 y 20")

    parrafos = []
    for indiceParrafo in range(numParrafos):
        frases = []
        if indiceParrafo == 0:
            frases.append("Lorem ipsum dolor sit amet, consectetur adipiscing elit.")
            frasesRestantes = numFrasesPorParrafo - 1
        else:
            frasesRestantes = numFrasesPorParrafo
        frases += [_generarFraseLorem(random.randint(6, 14)) for _ in range(frasesRestantes)]
        parrafos.append(" ".join(frases))

    return {"parrafos": parrafos, "texto": "\n\n".join(parrafos)}


NOMBRES_MASCULINOS = (
    "Alejandro", "Carlos", "Daniel", "Diego", "Eduardo", "Fernando", "Gabriel", "Hugo", "Ivan", "Javier",
    "Luis", "Manuel", "Mario", "Miguel", "Pablo", "Rafael", "Ruben", "Sergio", "Tomas", "Victor",
)
NOMBRES_FEMENINOS = (
    "Alicia", "Beatriz", "Carla", "Diana", "Elena", "Fernanda", "Gabriela", "Ines", "Julia", "Laura",
    "Maria", "Marta", "Natalia", "Paula", "Raquel", "Sara", "Sofia", "Teresa", "Valeria", "Veronica",
)
APELLIDOS = (
    "Garcia", "Fernandez", "Gonzalez", "Rodriguez", "Lopez", "Martinez", "Sanchez", "Perez", "Gomez", "Martin",
    "Jimenez", "Ruiz", "Hernandez", "Diaz", "Moreno", "Alvarez", "Romero", "Alonso", "Gutierrez", "Navarro",
)


def generarNombresAleatorios(cantidad, genero):
    try:
        cantidad = int(cantidad)
    except (TypeError, ValueError):
        raise ValueError("Cantidad invalida")
    if not (1 <= cantidad <= 50):
        raise ValueError("La cantidad debe estar entre 1 y 50")

    genero = (genero or "aleatorio").lower()
    if genero not in ("masculino", "femenino", "aleatorio"):
        raise ValueError(f"Genero no soportado: {genero}")

    nombres = []
    for _ in range(cantidad):
        generoElegido = random.choice(("masculino", "femenino")) if genero == "aleatorio" else genero
        listaNombres = NOMBRES_MASCULINOS if generoElegido == "masculino" else NOMBRES_FEMENINOS
        nombres.append(f"{random.choice(listaNombres)} {random.choice(APELLIDOS)} {random.choice(APELLIDOS)}")

    return {"cantidad": cantidad, "genero": genero, "nombres": nombres}


USER_AGENTS_POR_NAVEGADOR = {
    "chrome": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36",
    ),
    "firefox": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0",
        "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) Gecko/20100101 Firefox/127.0",
    ),
    "safari": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1",
    ),
    "edge": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
    ),
}


def generarUserAgent(navegador):
    navegador = (navegador or "aleatorio").lower()
    if navegador == "aleatorio":
        todos = [userAgent for lista in USER_AGENTS_POR_NAVEGADOR.values() for userAgent in lista]
        return {"navegador": "aleatorio", "userAgent": random.choice(todos)}
    if navegador not in USER_AGENTS_POR_NAVEGADOR:
        raise ValueError(f"Navegador no soportado: {navegador}. Usa: {', '.join(USER_AGENTS_POR_NAVEGADOR.keys())} o aleatorio")
    return {"navegador": navegador, "userAgent": random.choice(USER_AGENTS_POR_NAVEGADOR[navegador])}


def _hostDescargaPermitido(host):
    host = host.lower()
    return any(host == dominio or host.endswith(f".{dominio}") for dominio in DOMINIOS_DESCARGA_PERMITIDOS)


def _validarUrlDescarga(url):
    url = (url or "").strip()
    if not url:
        raise ValueError("Indica una URL")
    partes = urllib.parse.urlparse(url)
    if partes.scheme not in ("http", "https"):
        raise ValueError("Solo se permiten URLs http/https")
    if not partes.hostname or not _hostDescargaPermitido(partes.hostname):
        raise ValueError(f"Dominio no soportado. Dominios permitidos: {', '.join(DOMINIOS_DESCARGA_PERMITIDOS)}")
    return url


def _alturaDesdeCalidadDescarga(calidad):
    if calidad and calidad.endswith("p") and calidad[:-1].isdigit():
        return int(calidad[:-1])
    return None


def _bitrateDesdeCalidadDescarga(calidad):
    if calidad and calidad.endswith("kbps") and calidad[:-4].isdigit():
        return calidad[:-4]
    return "192"


def _formatoYtDlpDescarga(calidad):
    altura = _alturaDesdeCalidadDescarga(calidad)
    if altura is None:
        return "bestvideo[ext=mp4]+bestaudio[ext=m4a]/best[ext=mp4]/best"
    return f"bestvideo[ext=mp4][height<={altura}]+bestaudio[ext=m4a]/best[ext=mp4][height<={altura}]/best"


def normalizarCalidadStream(calidad: str | None) -> str:
    """Normaliza la calidad pedida para la URL directa o el stream de VLC.

    Args:
        calidad: Valor del formulario, por ejemplo "720p" o "mejor". Vacio equivale a "mejor".

    Returns:
        La calidad en minusculas y sin espacios.
    """
    return (calidad or "mejor").strip().lower()


def _formatoYtDlpStream(calidad: str) -> str:
    altura = _alturaDesdeCalidadDescarga(calidad)
    # muchos videos de YouTube ya no ofrecen ningun formato combinado (video+audio en un solo
    # stream), solo pistas separadas; sin el fallback a bestvideo+bestaudio yt-dlp falla con
    # "Requested format is not available"
    if altura is None:
        return "best[ext=mp4]/best/bestvideo[ext=mp4]+bestaudio[ext=m4a]/bestvideo+bestaudio"
    return (
        f"best[ext=mp4][height<={altura}]/best[height<={altura}]"
        f"/bestvideo[ext=mp4][height<={altura}]+bestaudio[ext=m4a]"
        f"/bestvideo[height<={altura}]+bestaudio/best/bestvideo+bestaudio"
    )


def extraerInfoVideo(url: str, calidad: str) -> dict:
    """Resuelve con yt-dlp el video y el formato que se emitira, sin descargar nada.

    Args:
        url: URL de la pagina del video; su dominio debe estar en DOMINIOS_DESCARGA_PERMITIDOS.
        calidad: Calidad ya normalizada (ver normalizarCalidadStream).

    Returns:
        El diccionario de informacion de yt-dlp, con al menos una URL directa.

    Raises:
        ValueError: Si la URL no es valida o el extractor no devuelve ninguna URL.
    """
    url = _validarUrlDescarga(url)
    opciones = {
        "format": _formatoYtDlpStream(calidad),
        "noplaylist": True,
        "quiet": True,
        "no_warnings": True,
        "socket_timeout": TIMEOUT_DESCARGA_MEDIA_SEGUNDOS,
    }
    try:
        with yt_dlp.YoutubeDL(opciones) as ydl:
            info = ydl.extract_info(url, download=False)
    except yt_dlp.utils.DownloadError as error:
        raise ValueError(f"No se pudo obtener la URL directa: {error}")

    if not isinstance(info, dict):
        raise ValueError("No se pudo obtener informacion del video")
    if not formatosDeInfo(info):
        raise ValueError("El extractor no devolvio ninguna URL directa")
    return info


def formatosDeInfo(info: dict) -> list[dict]:
    """Devuelve las pistas que hay que leer: una si el formato es combinado, dos si no.

    Args:
        info: Diccionario de informacion de yt-dlp.

    Returns:
        Lista de formatos con "url" y, si las hay, sus "http_headers".
    """
    # con pistas separadas yt-dlp devuelve una entrada por pista en requested_formats
    formatos = info.get("requested_formats") or [info]
    return [formato for formato in formatos if formato.get("url")]


def obtenerUrlDirecta(url, calidad):
    # equivalente a: yt-dlp -g -f "best[ext=mp4]" URL
    # devuelve la URL directa del stream para abrirla en VLC sin descargar nada
    calidad = normalizarCalidadStream(calidad)
    info = extraerInfoVideo(url, calidad)
    formatos = formatosDeInfo(info)
    return {
        "titulo": info.get("title", ""),
        "duracionSegundos": info.get("duration"),
        "formatoSeleccionado": info.get("format", ""),
        "calidad": calidad,
        "pistasSeparadas": len(formatos) > 1,
    }


def descargarMedia(url, formato, calidad):
    url = _validarUrlDescarga(url)
    formato = (formato or "").strip().lower()
    if formato not in FORMATOS_DESCARGA_PERMITIDOS:
        raise ValueError(f"Formato no soportado: {formato}. Usa mp4 o mp3")
    calidad = (calidad or "mejor").strip().lower()

    with tempfile.TemporaryDirectory(prefix="webtools-media-") as directorioTemporal:
        opciones = {
            "outtmpl": os.path.join(directorioTemporal, "%(id)s.%(ext)s"),
            "noplaylist": True,
            "quiet": True,
            "no_warnings": True,
            "socket_timeout": TIMEOUT_DESCARGA_MEDIA_SEGUNDOS,
            "max_filesize": TAMANO_MAXIMO_DESCARGA_MEDIA_BYTES,
            "restrictfilenames": True,
        }
        if formato == "mp3":
            opciones["format"] = "bestaudio/best"
            opciones["postprocessors"] = [{
                "key": "FFmpegExtractAudio",
                "preferredcodec": "mp3",
                "preferredquality": _bitrateDesdeCalidadDescarga(calidad),
            }]
        else:
            opciones["format"] = _formatoYtDlpDescarga(calidad)
            opciones["merge_output_format"] = "mp4"
            opciones["postprocessors"] = [{"key": "FFmpegVideoConvertor", "preferedformat": "mp4"}]

        try:
            with yt_dlp.YoutubeDL(opciones) as ydl:
                info = ydl.extract_info(url, download=True)
        except yt_dlp.utils.YoutubeDLError as error:
            # YoutubeDLError es la base de DownloadError, ExtractorError, PostProcessingError...
            raise ValueError(f"No se pudo descargar: {error}")

        archivosGenerados = glob.glob(os.path.join(directorioTemporal, "*"))
        if not archivosGenerados:
            raise ValueError("La descarga no genero ningun archivo")
        rutaArchivo = max(archivosGenerados, key=os.path.getsize)

        if os.path.getsize(rutaArchivo) > TAMANO_MAXIMO_DESCARGA_MEDIA_BYTES:
            raise ValueError(f"El archivo supera el limite maximo de {TAMANO_MAXIMO_DESCARGA_MEDIA_BYTES} bytes")

        with open(rutaArchivo, "rb") as archivo:
            contenido = archivo.read()

        titulo = (info.get("title") if isinstance(info, dict) else None) or "descarga"
        nombreArchivo = re.sub(r"[^\w\-. ]", "_", titulo).strip()[:80] or "descarga"
        extension = "mp3" if formato == "mp3" else "mp4"
        return {
            "contenido": contenido,
            "nombreArchivo": f"{nombreArchivo}.{extension}",
            "tipoContenido": "audio/mpeg" if formato == "mp3" else "video/mp4",
        }


# --- Descargador de paginas web --------------------------------------------------------------

MODOS_DESCARGA_WEB = ("pagina", "sitio")
TAMANO_MAXIMO_DESCARGA_WEB_BYTES = 100 * 1024 * 1024
TIMEOUT_DESCARGA_WEB_SEGUNDOS = 120
TIMEOUT_CONEXION_DESCARGA_WEB_SEGUNDOS = 15
NIVEL_DESCARGA_WEB_SITIO = 2
USER_AGENT_DESCARGA_WEB = "WebTools-DescargadorWeb/1.0"


def _validarUrlDescargaWeb(url):
    url = (url or "").strip()
    if not url:
        raise ValueError("Indica una URL")
    partes = urllib.parse.urlparse(url)
    if partes.scheme not in ESQUEMAS_DESCARGA_PERMITIDOS:
        raise ValueError(f"Esquema no permitido: {partes.scheme or '(vacio)'}. Solo se permiten http y https")
    if not partes.hostname:
        raise ValueError("La URL no tiene un host valido")
    # misma proteccion SSRF que InternetDownloader: se rechaza el host si resuelve a una IP
    # privada o reservada antes de lanzar wget, que hara su propia resolucion DNS
    direccionIp = _resolverIpSegura(partes.hostname)
    puerto = partes.port or (443 if partes.scheme == "https" else 80)
    return url, partes.hostname, str(direccionIp), puerto


def _entornoSinExcepcionesDeProxy() -> dict[str, str]:
    """Entorno para wget sin variables de proxy: con no_proxy podria saltarse el de IP fijada."""
    return {clave: valor for clave, valor in os.environ.items() if clave.lower() not in ("no_proxy", "http_proxy", "https_proxy")}


def descargarPaginaWeb(url, modo):
    """Baja una pagina (con sus recursos) o un sitio completo con wget y lo entrega en un zip.

    "pagina" usa --page-requisites sin recursion: la URL indicada y lo que hace falta para
    verla (css, js, imagenes). "sitio" anade --recursive limitado a un par de niveles y, como
    wget por defecto no sale del host de partida (sin --span-hosts), no puede acabar bajando
    dominios ajenos a partir de un enlace de la pagina.
    """
    url, host, direccionIp, puerto = _validarUrlDescargaWeb(url)
    modo = (modo or "pagina").strip().lower()
    if modo not in MODOS_DESCARGA_WEB:
        raise ValueError(f"Modo no soportado: {modo}. Usa: {', '.join(MODOS_DESCARGA_WEB)}")
    if shutil.which("wget") is None:
        raise ValueError("wget no esta instalado en el servidor")

    with tempfile.TemporaryDirectory(prefix="webtools-web-") as directorioTemporal:
        comando = [
            "wget", url,
            "--no-verbose",
            "--tries=1",
            # wget volveria a resolver el DNS y seguiria las redirecciones por su cuenta: una
            # respuesta 302 a una IP interna saltaria la validacion hecha arriba (SSRF)
            "--max-redirect=0",
            f"--timeout={TIMEOUT_CONEXION_DESCARGA_WEB_SEGUNDOS}",
            f"--quota={TAMANO_MAXIMO_DESCARGA_WEB_BYTES}",
            "-e", "robots=off",
            "--user-agent", USER_AGENT_DESCARGA_WEB,
            "--page-requisites", "--convert-links", "--adjust-extension", "--no-parent",
            "-P", directorioTemporal,
        ]
        if modo == "sitio":
            comando += ["--recursive", f"--level={NIVEL_DESCARGA_WEB_SITIO}"]

        # wget corre como proceso aparte mientras esta peticion espera su resultado; el timeout
        # evita que un sitio grande o lento se quede colgando el worker de gunicorn.
        # Va por un proxy local que solo conecta a la IP validada arriba: wget volveria a
        # resolver el DNS y un dominio con TTL 0 podria apuntar ya a la red interna (rebinding)
        with ProxyIpFijada(host, puerto, direccionIp, TIMEOUT_CONEXION_DESCARGA_WEB_SEGUNDOS) as proxy:
            comando += [
                "-e", "use_proxy=on", "-e", f"http_proxy={proxy.url}", "-e", f"https_proxy={proxy.url}",
                # una conexion por peticion: el proxy valida el destino al abrir cada una
                "--no-http-keep-alive",
            ]
            try:
                # visible en el panel Dev, sin boton de matar: ya lo corta su propio plazo
                with registro_procesos.registro.seguimiento("wget"):
                    proceso = subprocess.run(
                        comando, capture_output=True, text=True, timeout=TIMEOUT_DESCARGA_WEB_SEGUNDOS,
                        env=_entornoSinExcepcionesDeProxy(),
                    )
                salidaError = proceso.stderr
            except subprocess.TimeoutExpired as error:
                salidaError = (error.stderr or "") + "\n(descarga detenida: se supero el tiempo maximo)"
            except OSError as error:
                raise ValueError(f"No se pudo ejecutar wget: {error}")

        archivosDescargados = sorted(
            ruta for ruta in glob.glob(os.path.join(directorioTemporal, "**", "*"), recursive=True)
            if os.path.isfile(ruta)
        )
        if not archivosDescargados:
            raise ValueError(f"No se pudo descargar la pagina: {(salidaError or '').strip() or 'sin detalles'}")

        bufferZip = io.BytesIO()
        with zipfile.ZipFile(bufferZip, "w", zipfile.ZIP_DEFLATED) as zipArchivo:
            for ruta in archivosDescargados:
                zipArchivo.write(ruta, arcname=os.path.relpath(ruta, directorioTemporal))

        nombreZip = re.sub(r"[^\w\-.]", "_", host)[:80] or "pagina-web"
        return {
            "contenido": bufferZip.getvalue(),
            "nombreArchivo": f"{nombreZip}.zip",
            "tipoContenido": "application/zip",
        }


# --- Probador de API ------------------------------------------------------------------------

UBICACIONES_CLAVE_API = ("authorization-bearer", "x-api-key", "basica", "query-param")
METODOS_PROBADOR_API = ("GET", "POST")
TIMEOUT_PROBADOR_API_SEGUNDOS = 10
MAX_BYTES_RESPUESTA_PROBADOR_API = 2 * 1024 * 1024
PLAZO_TOTAL_PROBADOR_API_SEGUNDOS = 30
USER_AGENT_PROBADOR_API = "WebTools-ProbadorApi/1.0"
CABECERAS_RELEVANTES_PROBADOR_API = ("retry-after", "www-authenticate", "content-type", "location")


def _construirAutenticacionProbadorApi(ubicacionClave, claveApi, claveSecreta):
    headers = {}
    params = {}
    auth = None

    if ubicacionClave == "authorization-bearer":
        headers["Authorization"] = f"Bearer {claveApi}"
    elif ubicacionClave == "x-api-key":
        headers["X-API-Key"] = claveApi
        if claveSecreta:
            headers["X-API-Secret"] = claveSecreta
    elif ubicacionClave == "basica":
        auth = (claveApi, claveSecreta or "")
    else:
        params["api_key"] = claveApi
        if claveSecreta:
            params["api_secret"] = claveSecreta

    return headers, params, auth


CLAVES_MENSAJE_ERROR_CUERPO = ("error_description", "error_message", "message", "error", "detail", "reason", "msg")


def _interpretarEstadoProbadorApi(codigoEstado):
    if 200 <= codigoEstado < 300:
        return "exito", True, "La clave respondio correctamente"
    if 300 <= codigoEstado < 400:
        return "redireccion", None, (
            f"El endpoint redirige (HTTP {codigoEstado}). No se sigue para no reenviar la clave a "
            "otro destino: prueba con la URL final"
        )
    if codigoEstado == 401:
        return "rechazada", False, "La clave fue rechazada: no esta autenticada (401 Unauthorized)"
    if codigoEstado == 403:
        return "rechazada", False, "La clave fue rechazada: no tiene permisos para este recurso (403 Forbidden)"
    if codigoEstado == 404:
        return "no-encontrado", None, "El endpoint no existe (404)"
    if codigoEstado == 429:
        return "limite-alcanzado", None, "Limite de peticiones alcanzado (429)"
    if codigoEstado >= 500:
        return "error-servidor", None, f"El servidor del API fallo (HTTP {codigoEstado})"
    return "desconocido", None, f"El servidor respondio con el estado {codigoEstado}"


def _extraerMensajeErrorCuerpo(cuerpoJson):
    if not isinstance(cuerpoJson, dict):
        return None
    for clave in CLAVES_MENSAJE_ERROR_CUERPO:
        valor = cuerpoJson.get(clave)
        if isinstance(valor, str) and valor.strip():
            return valor.strip()
        if isinstance(valor, dict):
            mensaje = valor.get("message") or valor.get("description")
            if isinstance(mensaje, str) and mensaje.strip():
                return mensaje.strip()
    return None


def probarApi(url, claveApi, claveSecreta, ubicacionClave, metodo):
    url = (url or "").strip()
    if not url:
        raise ValueError("Indica la URL del endpoint")
    if urllib.parse.urlparse(url).scheme not in ("http", "https"):
        raise ValueError("La URL debe empezar por http:// o https://")

    claveApi = (claveApi or "").strip()
    if not claveApi:
        raise ValueError("Indica la clave API a probar")
    claveSecreta = (claveSecreta or "").strip() or None

    ubicacionClave = (ubicacionClave or UBICACIONES_CLAVE_API[0]).strip().lower()
    if ubicacionClave not in UBICACIONES_CLAVE_API:
        raise ValueError(f"Ubicacion no soportada: {ubicacionClave}. Usa: {', '.join(UBICACIONES_CLAVE_API)}")

    metodo = (metodo or "GET").strip().upper()
    if metodo not in METODOS_PROBADOR_API:
        raise ValueError(f"Metodo no soportado: {metodo}. Usa GET o POST")

    headers, params, auth = _construirAutenticacionProbadorApi(ubicacionClave, claveApi, claveSecreta)
    headers["User-Agent"] = USER_AGENT_PROBADOR_API

    inicio = time.time()
    limiteTiempo = time.monotonic() + PLAZO_TOTAL_PROBADOR_API_SEGUNDOS
    try:
        with httpx.Client(
            timeout=TIMEOUT_PROBADOR_API_SEGUNDOS, follow_redirects=False, headers=headers,
            transport=TransporteIpValidada(),
        ) as cliente:
            with cliente.stream(metodo, url, params=params or None, auth=auth) as respuesta:
                trozos = []
                leidos = 0
                for trozo in respuesta.iter_bytes():
                    trozos.append(trozo)
                    leidos += len(trozo)
                    if leidos >= MAX_BYTES_RESPUESTA_PROBADOR_API:
                        break
                    if time.monotonic() > limiteTiempo:
                        raise ValueError(f"La respuesta supero el plazo maximo de {PLAZO_TOTAL_PROBADOR_API_SEGUNDOS} segundos")
                cuerpoBytes = b"".join(trozos)[:MAX_BYTES_RESPUESTA_PROBADOR_API]
                codigoEstado = respuesta.status_code
                urlFinal = str(respuesta.url)
                codificacion = respuesta.charset_encoding or "utf-8"
                cabeceras = dict(respuesta.headers)
    except (httpx.HTTPError, httpx.InvalidURL) as error:
        raise ValueError(f"No se pudo conectar con el endpoint: {error}")
    duracionMs = round((time.time() - inicio) * 1000)

    try:
        cuerpoTexto = cuerpoBytes.decode(codificacion, errors="replace")
    except LookupError:
        cuerpoTexto = cuerpoBytes.decode("utf-8", errors="replace")

    cuerpoJson = None
    try:
        cuerpoJson = json.loads(cuerpoTexto)
    except ValueError:
        pass

    categoriaEstado, claveValida, resultado = _interpretarEstadoProbadorApi(codigoEstado)
    cabecerasRelevantes = {
        clave: valor for clave, valor in cabeceras.items()
        if clave.lower().startswith("x-ratelimit") or clave.lower() in CABECERAS_RELEVANTES_PROBADOR_API
    }

    if claveValida is not True:
        mensajeCuerpo = _extraerMensajeErrorCuerpo(cuerpoJson)
        if mensajeCuerpo:
            resultado = f"{resultado}. Detalle del API: {mensajeCuerpo}"
        wwwAuthenticate = next(
            (valor for clave, valor in cabecerasRelevantes.items() if clave.lower() == "www-authenticate"), None
        )
        if wwwAuthenticate:
            resultado = f"{resultado}. Cabecera WWW-Authenticate: {wwwAuthenticate}"

    return {
        "urlFinal": urlFinal,
        "metodo": metodo,
        "ubicacionClave": ubicacionClave,
        "codigoEstado": codigoEstado,
        "categoriaEstado": categoriaEstado,
        "claveValida": claveValida,
        "resultado": resultado,
        "duracionMs": duracionMs,
        "cabecerasRelevantes": cabecerasRelevantes,
        "cuerpoJson": cuerpoJson,
        "cuerpoTexto": None if cuerpoJson is not None else cuerpoTexto,
    }
