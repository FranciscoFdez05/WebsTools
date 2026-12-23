"""Analizador de logs de acceso de servidores web: trafico, ataques y escaneos.

Admite el formato comun y el combinado (nginx, Apache), tambien con el nombre del sitio delante,
y el JSON por lineas de Caddy. Corre en el proceso aislado de ``categories/archivos/sandbox.py``:
un log puede pesar cientos de MB, y recorrerlo dentro de la aplicacion frenaria a los demas.
"""

import collections
import datetime
import json
import re
import urllib.parse
from typing import NamedTuple

MAX_FILAS = 50
MAX_FILAS_ATAQUES = 200
# una linea mas larga no es de un log de acceso; se recorta para acotar el coste de cada una
MAX_CARACTERES_LINEA = 8192
# valores distintos que se cuentan de cada cosa: quien ataca puede inventarse millones de rutas
MAX_VALORES_DISTINTOS = 200_000
# a partir de cuantas respuestas de cada tipo se senala una IP
ERRORES_404_PARA_ESCANEO = 30
FALLOS_PARA_FUERZA_BRUTA = 20

_LINEA = re.compile(
    r"^(?:(?P<sitio>[\w.:\-]{1,255}) )?(?P<ip>[0-9A-Fa-f:.]{3,45}) \S{1,100} (?P<usuario>\S{1,200}) "
    r"\[(?P<fecha>[^\]]{10,40})\] \"(?P<peticion>(?:[^\"\\]|\\.)*)\" (?P<estado>\d{3}) (?P<bytes>\d{1,15}|-)"
    r"(?: \"(?P<origen>(?:[^\"\\]|\\.)*)\" \"(?P<agente>(?:[^\"\\]|\\.)*)\")?"
)

# se buscan en la ruta ya decodificada y en minusculas. El orden es la prioridad
_ATAQUES = tuple((nombre, re.compile(patron)) for nombre, patron in (
    ("Log4Shell", r"\$\{(?:jndi|lower|upper|env|::-)"),
    ("Inyeccion SQL", r"\bunion\b.{1,20}\bselect\b|\bor\b\s{1,5}['\"]?\d{1,5}['\"]?\s{0,5}=\s{0,5}['\"]?\d|"
                      r"\b(?:sleep|benchmark|pg_sleep)\s{0,3}\(|information_schema|\bwaitfor\b.{1,5}\bdelay\b|"
                      r"'\s{0,5}(?:--|#|;)|\bdrop\s{1,5}table\b"),
    ("Salto de directorio", r"(?:\.\.[/\\]){2}|/etc/(?:passwd|shadow)|\bwin\.ini\b|/proc/self/|php://(?:filter|input)|file://"),
    ("Ejecucion de comandos", r"[;|`]\s{0,3}(?:id|ls|cat|wget|curl|uname|whoami|bash|sh|nc)\b|\$\((?:id|ls|cat|wget|curl|uname|whoami)\b|"
                              r"/bin/(?:ba)?sh\b|\bcmd\.exe\b|allow_url_include|\binvokefunction\b|call_user_func"),
    ("XSS", r"<\s{0,3}script|javascript:|\bon(?:error|load|mouseover|focus)\s{0,3}=|<\s{0,3}(?:img|svg|iframe)\b"),
    ("Archivo sensible", r"/\.(?:env|git|svn|hg|aws|ssh|htpasswd|htaccess|ds_store|vscode|npmrc)\b|"
                         r"\b(?:id_rsa|wp-config\.php|config\.php\.bak|web\.config|credentials|database\.yml|docker-compose\.ya?ml)\b|"
                         r"\.(?:sql|bak|old|swp|tar\.gz)(?:$|\?)"),
    ("Busqueda de paneles", r"/(?:wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|pma|adminer|manager/html|cgi-bin|boaform|hnap1|"
                            r"actuator|solr|jenkins|owa|autodiscover|vendor/phpunit|_ignition|telescope|console/login)\b"),
))
_ESCANERES = re.compile(
    r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|feroxbuster|ffuf|wfuzz|wpscan|acunetix|nessus|openvas|"
    r"burp|hydra|whatweb|httpx - |censys|shodan|l9explore|expanse|internetmeasurement|zap/"
)
_BOTS = re.compile(r"bot\b|bot/|crawler|spider|slurp|facebookexternalhit|curl/|wget/|python-requests|go-http-client|okhttp|scrapy|libwww")
# rutas que comprueban una contrasena: un 200 repetido con POST tambien es fuerza bruta (WordPress)
_RUTA_ACCESO = re.compile(r"login|signin|xmlrpc\.php|/auth\b|/session|/acceso")


class Entrada(NamedTuple):
    """Una peticion del log."""

    ip: str
    fecha: datetime.datetime | None
    metodo: str
    ruta: str
    estado: int
    bytes: int
    agente: str


def _fechaComun(texto: str) -> datetime.datetime | None:
    try:
        return datetime.datetime.strptime(texto, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None


def _entradaJson(linea: str) -> Entrada | None:
    """Una linea del log JSON de Caddy, o None si no lo es."""
    try:
        datos = json.loads(linea)
        peticion = datos["request"]
        agentes = peticion.get("headers", {}).get("User-Agent") or [""]
        marca = datos.get("ts")
        return Entrada(
            ip=str(peticion.get("client_ip") or peticion["remote_ip"]),
            fecha=datetime.datetime.fromtimestamp(marca, datetime.timezone.utc) if isinstance(marca, (int, float)) else None,
            metodo=str(peticion["method"]),
            ruta=str(peticion["uri"]),
            estado=int(datos["status"]),
            bytes=int(datos.get("size") or 0),
            agente=str(agentes[0]),
        )
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError, OSError, RecursionError):
        # cada linea la escribe el servidor con datos del visitante: puede traer cualquier cosa
        return None


def interpretarLinea(linea: str) -> Entrada | None:
    """Interpreta una linea de un log de acceso.

    Args:
        linea: Linea en formato comun, combinado o JSON de Caddy.

    Returns:
        La peticion, o None si la linea no tiene ninguno de esos formatos.
    """
    if linea.startswith("{"):
        return _entradaJson(linea)
    coincidencia = _LINEA.match(linea)
    if coincidencia is None:
        return None
    # una peticion que no es HTTP (un saludo TLS al puerto 80) se conserva entera como ruta
    partes = coincidencia["peticion"].split(" ")
    metodo, ruta = (partes[0], " ".join(partes[1:-1]) or "-") if len(partes) >= 3 else ("-", coincidencia["peticion"] or "-")
    return Entrada(
        ip=coincidencia["ip"],
        fecha=_fechaComun(coincidencia["fecha"]),
        metodo=metodo,
        ruta=ruta,
        estado=int(coincidencia["estado"]),
        bytes=int(coincidencia["bytes"]) if coincidencia["bytes"] != "-" else 0,
        agente=coincidencia["agente"] or "",
    )


def clasificarAtaque(ruta: str, agente: str = "") -> str | None:
    """Tipo de ataque que parece una peticion, o None si parece normal.

    Args:
        ruta: Ruta con su consulta, tal como sale en el log.
        agente: User-Agent; Log4Shell tambien viaja ahi.

    Returns:
        El nombre del ataque o None.
    """
    decodificada = ruta
    if "%" in ruta or "+" in ruta:
        # dos veces: la doble codificacion (%252e) es un truco habitual para esquivar filtros
        decodificada = urllib.parse.unquote_plus(urllib.parse.unquote_plus(ruta))
    decodificada = decodificada.lower()
    for nombre, patron in _ATAQUES:
        if patron.search(decodificada):
            return nombre
    return "Log4Shell" if "${" in agente and _ATAQUES[0][1].search(agente.lower()) else None


class _Contador(collections.Counter):
    """Contador que deja de admitir valores nuevos al llegar al tope."""

    def sumar(self, valor: object, cantidad: int = 1) -> None:
        if valor in self or len(self) < MAX_VALORES_DISTINTOS:
            self[valor] += cantidad


class _Resumen:
    """Acumula las cuentas del log linea a linea."""

    def __init__(self) -> None:
        self.peticiones = self.bytes = self.bots = 0
        self.primera: datetime.datetime | None = None
        self.ultima: datetime.datetime | None = None
        self.estados, self.metodos, self.horas = _Contador(), _Contador(), _Contador()
        self.ips, self.bytesPorIp, self.rutas, self.agentes = _Contador(), _Contador(), _Contador(), _Contador()
        self.noEncontradas, self.rutas404, self.erroresServidor = _Contador(), _Contador(), _Contador()
        self.accesosFallidos, self.escaneres = _Contador(), _Contador()
        self.ataques: dict[tuple[str, str], dict] = {}
        self.totalAtaques = _Contador()

    def anadir(self, entrada: Entrada) -> None:
        self.peticiones += 1
        self.bytes += entrada.bytes
        camino = entrada.ruta.split("?", 1)[0][:200]
        agente = entrada.agente.lower()
        self.estados.sumar(entrada.estado)
        self.metodos.sumar(entrada.metodo[:20])
        self.ips.sumar(entrada.ip)
        self.bytesPorIp.sumar(entrada.ip, entrada.bytes)
        self.rutas.sumar(camino)
        self.agentes.sumar(entrada.agente[:200] or "(vacio)")
        if entrada.fecha:
            self.horas.sumar(entrada.fecha.strftime("%Y-%m-%d %H:00"))
            self.primera = self.primera or entrada.fecha
            self.ultima = entrada.fecha
        if entrada.estado == 404:
            self.noEncontradas.sumar(entrada.ip)
            self.rutas404.sumar(camino)
        elif entrada.estado >= 500:
            self.erroresServidor.sumar(camino)
        if entrada.estado == 401 or (entrada.metodo == "POST" and _RUTA_ACCESO.search(camino.lower())):
            self.accesosFallidos.sumar((entrada.ip, camino))
        if herramienta := _ESCANERES.search(agente):
            self.escaneres.sumar((entrada.ip, herramienta[0].strip(" -/")))
        elif _BOTS.search(agente):
            self.bots += 1
        if ataque := clasificarAtaque(entrada.ruta, entrada.agente):
            self._anotarAtaque(ataque, entrada)

    def _anotarAtaque(self, ataque: str, entrada: Entrada) -> None:
        self.totalAtaques.sumar(ataque)
        clave = (entrada.ip, ataque)
        fila = self.ataques.get(clave)
        if fila is None:
            if len(self.ataques) >= MAX_VALORES_DISTINTOS:
                return
            fila = self.ataques[clave] = {
                "ip": entrada.ip, "ataque": ataque, "intentos": 0, "aceptadas": 0, "ejemplo": entrada.ruta[:200],
            }
        fila["intentos"] += 1
        if entrada.estado == 200:
            # el servidor devolvio algo: es el que hay que mirar, y sirve mejor de ejemplo
            if not fila["aceptadas"]:
                fila["ejemplo"] = entrada.ruta[:200]
            fila["aceptadas"] += 1

    def avisos(self) -> list[str]:
        """Lo que conviene mirar primero."""
        avisos = []
        respondidos = sum(fila["aceptadas"] for fila in self.ataques.values())
        if respondidos:
            avisos.append(f"Peticiones de ataque que recibieron un 200: {respondidos}. Comprueba que devolvio el servidor")
        for (ip, camino), total in self.accesosFallidos.most_common(5):
            if total >= FALLOS_PARA_FUERZA_BRUTA:
                avisos.append(f"Posible fuerza bruta: {ip} hizo {total} intentos en {camino}")
        for ip, total in self.noEncontradas.most_common(5):
            if total >= ERRORES_404_PARA_ESCANEO:
                avisos.append(f"Posible busqueda de rutas: {ip} recibio {total} errores 404")
        erroresServidor = sum(self.erroresServidor.values())
        if erroresServidor:
            avisos.append(f"Respuestas con error del servidor (5xx): {erroresServidor}")
        return avisos


def _tabla(contador: collections.Counter, clave: str, maximo: int = MAX_FILAS) -> list[dict]:
    return [{clave: valor, "peticiones": total} for valor, total in contador.most_common(maximo)]


def analizar(fileBytes: bytes) -> dict:
    """Resume un log de acceso y senala los ataques, los escaneos y la fuerza bruta.

    Args:
        fileBytes: Contenido del log.

    Returns:
        Totales, avisos, ataques por IP, herramientas de escaneo y las IPs, rutas, estados,
        agentes y horas con mas peticiones.

    Raises:
        ValueError: Si esta vacio, comprimido o ninguna linea tiene un formato conocido.
    """
    if not fileBytes.strip():
        raise ValueError("Sube o pega el contenido de un log de acceso")
    if fileBytes.startswith(b"\x1f\x8b"):
        raise ValueError("El log esta comprimido: descomprimelo antes (gunzip access.log.gz)")
    resumen = _Resumen()
    lineas = inicio = 0
    # sin splitlines(): duplicaria en memoria un log de cientos de MB
    while inicio < len(fileBytes):
        final = fileBytes.find(b"\n", inicio)
        final = len(fileBytes) if final < 0 else final
        linea = fileBytes[inicio:min(final, inicio + MAX_CARACTERES_LINEA)].decode("utf-8", errors="replace").strip()
        inicio = final + 1
        if not linea:
            continue
        lineas += 1
        entrada = interpretarLinea(linea)
        if entrada is not None:
            resumen.anadir(entrada)
    if not resumen.peticiones:
        raise ValueError("Ninguna linea parece de un log de acceso de nginx, Apache (common o combined) ni Caddy (JSON)")

    # antes las que recibieron un 200 y, entre ellas, las mas insistentes
    ataques = sorted(resumen.ataques.values(), key=lambda fila: (fila["aceptadas"], fila["intentos"]), reverse=True)
    return {
        "lineas": lineas,
        "lineasReconocidas": resumen.peticiones,
        "desde": resumen.primera.isoformat(sep=" ") if resumen.primera else None,
        "hasta": resumen.ultima.isoformat(sep=" ") if resumen.ultima else None,
        "ipsDistintas": len(resumen.ips),
        "bytesEnviados": resumen.bytes,
        "peticionesDeBots": resumen.bots,
        "avisos": resumen.avisos(),
        "ataquesPorTipo": _tabla(resumen.totalAtaques, "ataque"),
        "ataques": ataques[:MAX_FILAS_ATAQUES],
        "herramientasDeEscaneo": [
            {"ip": ip, "herramienta": herramienta, "peticiones": total}
            for (ip, herramienta), total in resumen.escaneres.most_common(MAX_FILAS)
        ],
        "estados": _tabla(resumen.estados, "estado"),
        "metodos": _tabla(resumen.metodos, "metodo"),
        "ipsConMasPeticiones": [
            {"ip": ip, "peticiones": total, "bytes": resumen.bytesPorIp[ip], "noEncontradas": resumen.noEncontradas[ip]}
            for ip, total in resumen.ips.most_common(MAX_FILAS)
        ],
        "rutasMasPedidas": _tabla(resumen.rutas, "ruta"),
        "rutasNoEncontradas": _tabla(resumen.rutas404, "ruta"),
        "rutasConErrorDelServidor": _tabla(resumen.erroresServidor, "ruta"),
        "agentes": _tabla(resumen.agentes, "agente"),
        "horasConMasTrafico": _tabla(resumen.horas, "hora", 24),
    }
