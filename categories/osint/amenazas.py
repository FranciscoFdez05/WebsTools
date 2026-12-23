"""Inteligencia de amenazas: vulnerabilidades publicadas (CVE) y reputacion de hashes, IPs y dominios.

- Buscador de CVE: ficha de la NVD (que ya trae la fecha de alta en el catalogo KEV de la CISA) y
  la probabilidad de explotacion EPSS de FIRST. Ninguno de los dos pide clave.
- Reputacion: VirusTotal y AbuseIPDB, con la clave de quien consulta o la del servidor. Solo se
  envia el hash, la IP o el dominio; nunca un archivo.
"""

import concurrent.futures
import datetime
import ipaddress
import json
import logging
import re

import httpx

from config import Config

from .logic import validarLongitudDominio

logger = logging.getLogger(__name__)

AGENTE = "WebsTools"
MAX_BYTES_RESPUESTA = 10 * 1024 * 1024
# la NVD tarda a menudo mas que el timeout general de OSINT
TIMEOUT_NVD_SEGUNDOS = 20


class ServicioNoDisponible(ValueError):
    """Un servicio externo no respondio o rechazo la consulta; el texto es para el usuario."""


def _obtenerJson(servicio: str, url: str, parametros: dict | None = None, cabeceras: dict | None = None,
                 timeout: float | None = None) -> dict | None:
    """GET de un JSON de una API externa, con el tamano acotado y sin seguir redirecciones.

    No seguirlas evita que la clave de la cabecera acabe en otro servidor.

    Args:
        servicio: Nombre para los mensajes de error.
        url: Direccion de la API.
        parametros: Parametros de la consulta.
        cabeceras: Cabeceras adicionales (la clave de la API).
        timeout: Segundos maximos de espera; por defecto, el de OSINT.

    Returns:
        El objeto JSON, o None si el servicio responde 404.

    Raises:
        ServicioNoDisponible: Si no responde, rechaza la clave, agota la cuota o no devuelve JSON.
    """
    try:
        with httpx.stream("GET", url, params=parametros, headers={"User-Agent": AGENTE, "Accept": "application/json", **(cabeceras or {})},
                          timeout=timeout or Config.osintTimeoutSegundos, follow_redirects=False) as respuesta:
            estado = respuesta.status_code
            cuerpo = bytearray()
            if estado == 200:
                for trozo in respuesta.iter_bytes():
                    cuerpo += trozo
                    if len(cuerpo) > MAX_BYTES_RESPUESTA:
                        raise ServicioNoDisponible(f"{servicio} devolvio una respuesta demasiado grande")
    except httpx.HTTPError as error:
        raise ServicioNoDisponible(f"No se pudo consultar {servicio}: {type(error).__name__}") from error
    if estado == 404:
        return None
    if estado == 401 or (estado == 403 and cabeceras):
        raise ServicioNoDisponible(f"{servicio} rechazo la clave de API")
    if estado in (403, 429):
        raise ServicioNoDisponible(f"{servicio} ha limitado las consultas: espera un momento y vuelve a intentarlo")
    if estado != 200:
        raise ServicioNoDisponible(f"{servicio} respondio con el estado {estado}")
    try:
        datos = json.loads(cuerpo)
    except ValueError as error:
        raise ServicioNoDisponible(f"{servicio} devolvio una respuesta que no es JSON") from error
    if not isinstance(datos, dict):
        raise ServicioNoDisponible(f"{servicio} devolvio una respuesta inesperada")
    return datos


# --- Buscador de CVE ---------------------------------------------------------------------------

URL_NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
URL_EPSS = "https://api.first.org/data/v1/epss"
# sin clave, la NVD admite 5 consultas cada 30 segundos por IP
MAX_CVES_POR_CONSULTA = 5
MAX_RESULTADOS_BUSQUEDA = 20
LONGITUD_BUSQUEDA = (3, 100)
MAX_REFERENCIAS = 15
MAX_PRODUCTOS = 30
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,10}\b", re.IGNORECASE)
_METRICAS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")
_SEVERIDADES = {"CRITICAL": "critica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja", "NONE": "ninguna"}


def _cvss(metricas: dict) -> dict | None:
    """La puntuacion de la version mas reciente de CVSS, con preferencia por la de la NVD."""
    for nombre in _METRICAS:
        medidas = metricas.get(nombre)
        if not medidas:
            continue
        medida = next((candidata for candidata in medidas if candidata.get("type") == "Primary"), medidas[0])
        datos = medida.get("cvssData", {})
        severidad = datos.get("baseSeverity") or medida.get("baseSeverity") or ""
        return {
            "puntuacion": datos.get("baseScore"),
            "severidad": _SEVERIDADES.get(severidad.upper(), severidad.lower() or None),
            "version": datos.get("version"),
            "vector": datos.get("vectorString"),
        }
    return None


def _descripcion(cve: dict) -> str:
    # la NVD publica muchas descripciones tambien en espanol
    textos = {descripcion.get("lang"): descripcion.get("value", "") for descripcion in cve.get("descriptions", [])}
    return textos.get("es") or textos.get("en") or ""


def _rangoVersiones(coincidencia: dict) -> str:
    partes = [
        f"{simbolo} {coincidencia[clave]}"
        for clave, simbolo in (
            ("versionStartIncluding", ">="), ("versionStartExcluding", ">"),
            ("versionEndIncluding", "<="), ("versionEndExcluding", "<"),
        )
        if coincidencia.get(clave)
    ]
    return ", ".join(partes)


def _productosAfectados(cve: dict) -> list[dict]:
    """Productos y versiones vulnerables segun las configuraciones CPE de la NVD."""
    productos = {}
    for configuracion in cve.get("configurations", []):
        for nodo in configuracion.get("nodes", []):
            for coincidencia in nodo.get("cpeMatch", []):
                # cpe:2.3:a:fabricante:producto:version:..., con los ":" del nombre como "\:"
                partes = re.split(r"(?<!\\):", coincidencia.get("criteria", ""))
                if not coincidencia.get("vulnerable") or len(partes) < 6:
                    continue
                version = _rangoVersiones(coincidencia) or {"*": "todas", "-": "sin indicar"}.get(partes[5], partes[5])
                fila = tuple(re.sub(r"\\(.)", r"\1", valor) for valor in (partes[3], partes[4], version))
                productos[fila] = None
    texto = _descripcion(cve).lower()
    # un fallo de una biblioteca arrastra cientos de productos ajenos: delante, el que nombra la descripcion
    ordenados = sorted(productos, key=lambda fila: (fila[1].replace("_", " ").lower() not in texto, fila[0].replace("_", " ").lower() not in texto))
    return [{"fabricante": fabricante, "producto": producto, "versiones": version} for fabricante, producto, version in ordenados]


def _consultarEpss(identificadores: list[str]) -> dict[str, dict]:
    """Probabilidad de explotacion en 30 dias de cada CVE; vacio si FIRST no responde."""
    try:
        datos = _obtenerJson("EPSS", URL_EPSS, {"cve": ",".join(identificadores)}) or {}
        return {
            fila["cve"]: {
                "probabilidad": f"{float(fila['epss']) * 100:.2f} %",
                "percentil": f"{float(fila['percentile']) * 100:.1f}",
                "_valor": float(fila["epss"]),
            }
            for fila in datos.get("data", [])
        }
    except (ServicioNoDisponible, KeyError, TypeError, ValueError) as error:
        # es un dato de apoyo: sin el, la ficha de la NVD sigue siendo util
        logger.info("EPSS no disponible: %s", error)
        return {}


def _prioridad(cvss: dict | None, epss: dict | None, explotada: bool) -> str:
    puntuacion = (cvss or {}).get("puntuacion") or 0
    probabilidad = (epss or {}).get("_valor", 0)
    if explotada:
        return "urgente: se esta explotando"
    if probabilidad >= 0.1 or puntuacion >= 9:
        return "alta"
    if puntuacion >= 7:
        return "media"
    return "normal" if cvss else "sin puntuar todavia"


def _fichaCve(cve: dict, epss: dict | None) -> dict:
    identificador = cve.get("id", "")
    cvss = _cvss(cve.get("metrics", {}))
    productos = _productosAfectados(cve)
    referencias = list(dict.fromkeys(referencia["url"] for referencia in cve.get("references", []) if referencia.get("url")))
    ficha = {
        "cve": identificador,
        "prioridad": _prioridad(cvss, epss, bool(cve.get("cisaExploitAdd"))),
        "descripcion": _descripcion(cve),
        "publicada": (cve.get("published") or "")[:10],
        "modificada": (cve.get("lastModified") or "")[:10],
        "estado": cve.get("vulnStatus"),
        "cvss": cvss,
        "epss": {clave: valor for clave, valor in epss.items() if not clave.startswith("_")} if epss else None,
        "explotacionConocida": {"enCatalogoKev": False},
        "debilidades": sorted({
            descripcion["value"] for debilidad in cve.get("weaknesses", []) for descripcion in debilidad.get("description", [])
            if descripcion.get("value", "").startswith("CWE-")
        }),
        "productosAfectados": productos[:MAX_PRODUCTOS],
        "referencias": referencias[:MAX_REFERENCIAS],
        "enlace": f"https://nvd.nist.gov/vuln/detail/{identificador}",
    }
    if cve.get("cisaExploitAdd"):
        ficha["explotacionConocida"] = {
            "enCatalogoKev": True,
            "desde": cve["cisaExploitAdd"],
            "plazoDeCorreccion": cve.get("cisaActionDue"),
            "accion": cve.get("cisaRequiredAction"),
        }
    if len(productos) > MAX_PRODUCTOS:
        ficha["productosSinMostrar"] = len(productos) - MAX_PRODUCTOS
    return ficha


def _consultarNvd(parametros: dict) -> dict:
    datos = _obtenerJson("la NVD", URL_NVD, parametros, timeout=TIMEOUT_NVD_SEGUNDOS)
    return datos or {"totalResults": 0, "vulnerabilities": []}


def _vulnerabilidades(datos: dict) -> list[dict]:
    return [entrada["cve"] for entrada in datos.get("vulnerabilities", []) if isinstance(entrada.get("cve"), dict)]


def _consultarIdentificadores(identificadores: list[str]) -> dict:
    if len(identificadores) > MAX_CVES_POR_CONSULTA:
        raise ValueError(f"Como maximo {MAX_CVES_POR_CONSULTA} CVE por consulta: es el limite de la NVD")
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CVES_POR_CONSULTA + 1) as ejecutor:
        futuroEpss = ejecutor.submit(_consultarEpss, identificadores)
        futuros = [ejecutor.submit(_consultarNvd, {"cveId": identificador}) for identificador in identificadores]
        encontradas = {cve.get("id"): cve for futuro in futuros for cve in _vulnerabilidades(futuro.result())}
        epss = futuroEpss.result()
    fichas = [_fichaCve(encontradas[identificador], epss.get(identificador)) for identificador in identificadores if identificador in encontradas]
    noEncontradas = [identificador for identificador in identificadores if identificador not in encontradas]
    if not fichas:
        raise ValueError(f"La NVD no tiene ninguna ficha de {', '.join(noEncontradas)}")
    if len(identificadores) == 1:
        return fichas[0]
    resultado = {"vulnerabilidades": len(fichas)}
    if noEncontradas:
        resultado["noEncontradas"] = noEncontradas
    # una seccion por CVE: en una tabla no caben los productos ni las referencias
    return resultado | {ficha["cve"]: ficha for ficha in fichas}


def _buscarPorProducto(texto: str) -> dict:
    minimo, maximo = LONGITUD_BUSQUEDA
    if not minimo <= len(texto) <= maximo:
        raise ValueError(f"Indica un CVE (ej. CVE-2021-44228) o un producto de {minimo} a {maximo} caracteres")
    parametros = {"keywordSearch": texto, "resultsPerPage": MAX_RESULTADOS_BUSQUEDA}
    datos = _consultarNvd(parametros)
    total = int(datos.get("totalResults") or 0)
    if total > MAX_RESULTADOS_BUSQUEDA:
        # la NVD ordena de la mas antigua a la mas nueva: interesa la ultima pagina
        datos = _consultarNvd(parametros | {"startIndex": total - MAX_RESULTADOS_BUSQUEDA})
    vulnerabilidades = sorted(_vulnerabilidades(datos), key=lambda cve: cve.get("published") or "", reverse=True)
    epss = _consultarEpss([cve["id"] for cve in vulnerabilidades if cve.get("id")]) if vulnerabilidades else {}
    filas = []
    for cve in vulnerabilidades:
        cvss = _cvss(cve.get("metrics", {})) or {}
        filas.append({
            "cve": cve.get("id"),
            "publicada": (cve.get("published") or "")[:10],
            "cvss": cvss.get("puntuacion"),
            "severidad": cvss.get("severidad"),
            "epss": epss.get(cve.get("id"), {}).get("probabilidad"),
            "explotada": bool(cve.get("cisaExploitAdd")),
            "descripcion": _descripcion(cve)[:300],
        })
    return {
        "busqueda": texto,
        "total": total,
        "mostradas": len(filas),
        "vulnerabilidades": filas,
        "nota": "Se muestran las mas recientes. La busqueda es por palabras de la descripcion: comprueba en cada ficha si tu version esta afectada.",
    }


def buscarCve(consulta: str) -> dict:
    """Ficha de uno o varios CVE, o las vulnerabilidades mas recientes de un producto.

    Args:
        consulta: Identificadores CVE (sueltos o dentro de un texto) o el nombre de un producto.

    Returns:
        La ficha del CVE, una por cada uno si hay varios, o la tabla de la busqueda.

    Raises:
        ValueError: Si la consulta no es valida, no hay resultados o la NVD no responde.
    """
    consulta = " ".join((consulta or "").split())
    if not consulta:
        raise ValueError("Indica un CVE o el nombre de un producto")
    identificadores = list(dict.fromkeys(identificador.upper() for identificador in _CVE.findall(consulta)))
    return _consultarIdentificadores(identificadores) if identificadores else _buscarPorProducto(consulta)


# --- Reputacion --------------------------------------------------------------------------------

URL_VIRUSTOTAL = "https://www.virustotal.com/api/v3/"
URL_ABUSEIPDB = "https://api.abuseipdb.com/api/v2/check"
DIAS_ABUSEIPDB = 90
MAX_DETECCIONES = 30
_CLAVE_API = re.compile(r"[A-Za-z0-9_-]{20,200}")
_HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")
_DOMINIO = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){1,20}[a-z][a-z0-9-]{0,61}[a-z0-9]")


def _tipoObjetivo(texto: str) -> tuple[str, str]:
    """Distingue un hash, una IP publica o un dominio.

    Returns:
        El tipo y el objetivo normalizado.

    Raises:
        ValueError: Si no es ninguno de los tres o la IP no es publica.
    """
    objetivo = (texto or "").strip().lower().rstrip(".")
    if not objetivo:
        raise ValueError("Indica un hash, una IP o un dominio")
    if _HASH.fullmatch(objetivo):
        return "hash", objetivo
    try:
        ip = ipaddress.ip_address(objetivo)
    except ValueError:
        ip = None
    if ip is not None:
        if not ip.is_global:
            raise ValueError("Es una IP privada o reservada: estos servicios solo conocen IPs publicas")
        return "ip", str(ip)
    validarLongitudDominio(objetivo)
    if _DOMINIO.fullmatch(objetivo):
        return "dominio", objetivo
    raise ValueError("No es un hash (MD5, SHA1 o SHA256), una IP ni un dominio")


def _elegirClave(enviada: str, delServidor: str, servicio: str) -> str:
    clave = (enviada or "").strip() or delServidor
    if clave and not _CLAVE_API.fullmatch(clave):
        # sin repetirla en el mensaje: puede ser una clave real mal pegada
        raise ValueError(f"La clave de {servicio} no tiene un formato valido")
    return clave


def _fecha(marca: object) -> str | None:
    if not isinstance(marca, (int, float)):
        return None
    return datetime.datetime.fromtimestamp(marca, datetime.timezone.utc).strftime("%Y-%m-%d")


def _consultarVirusTotal(tipo: str, objetivo: str, clave: str) -> dict:
    coleccion = {"hash": "files", "ip": "ip_addresses", "dominio": "domains"}[tipo]
    datos = _obtenerJson("VirusTotal", f"{URL_VIRUSTOTAL}{coleccion}/{objetivo}", cabeceras={"x-apikey": clave}, timeout=TIMEOUT_NVD_SEGUNDOS)
    enlace = f"https://www.virustotal.com/gui/{ {'hash': 'file', 'ip': 'ip-address', 'dominio': 'domain'}[tipo] }/{objetivo}"
    if datos is None:
        return {"encontrado": False, "nota": "VirusTotal no lo conoce: no significa que sea seguro.", "enlace": enlace}
    atributos = datos.get("data", {}).get("attributes", {})
    recuento = atributos.get("last_analysis_stats", {})
    detecciones = [
        {"motor": motor, "resultado": analisis.get("result") or analisis.get("category")}
        for motor, analisis in sorted(atributos.get("last_analysis_results", {}).items())
        if analisis.get("category") in ("malicious", "suspicious")
    ]
    resultado = {
        "encontrado": True,
        "malicioso": recuento.get("malicious", 0),
        "sospechoso": recuento.get("suspicious", 0),
        "motores": sum(valor for valor in recuento.values() if isinstance(valor, int)),
        "ultimoAnalisis": _fecha(atributos.get("last_analysis_date")),
        "nombre": atributos.get("meaningful_name"),
        "tipoDeArchivo": atributos.get("type_description"),
        "amenaza": atributos.get("popular_threat_classification", {}).get("suggested_threat_label"),
        "primeraVez": _fecha(atributos.get("first_submission_date")),
        "propietario": atributos.get("as_owner"),
        "pais": atributos.get("country"),
        "registrador": atributos.get("registrar"),
        "creado": _fecha(atributos.get("creation_date")) if tipo == "dominio" else None,
    }
    # cada tipo de objetivo trae unos datos: los que no tiene no se pintan como "sin dato"
    resultado = {campo: valor for campo, valor in resultado.items() if valor is not None}
    return resultado | {"detecciones": detecciones[:MAX_DETECCIONES], "enlace": enlace}


def _consultarAbuseIpdb(ip: str, clave: str) -> dict:
    datos = _obtenerJson("AbuseIPDB", URL_ABUSEIPDB, {"ipAddress": ip, "maxAgeInDays": DIAS_ABUSEIPDB}, {"Key": clave}, TIMEOUT_NVD_SEGUNDOS)
    ficha = (datos or {}).get("data", {})
    return {
        "confianzaDeAbuso": f"{ficha.get('abuseConfidenceScore', 0)} %",
        "denuncias": ficha.get("totalReports", 0),
        "denunciantes": ficha.get("numDistinctUsers", 0),
        "ultimaDenuncia": ficha.get("lastReportedAt"),
        "proveedor": ficha.get("isp"),
        "uso": ficha.get("usageType"),
        "pais": ficha.get("countryCode"),
        "nodoTor": bool(ficha.get("isTor")),
        "enlace": f"https://www.abuseipdb.com/check/{ip}",
        "_puntuacion": ficha.get("abuseConfidenceScore", 0) or 0,
    }


def _veredicto(virusTotal: dict | None, abuseIpdb: dict | None) -> str:
    maliciosos = (virusTotal or {}).get("malicioso", 0)
    puntuacion = (abuseIpdb or {}).get("_puntuacion", 0)
    if maliciosos >= 5 or puntuacion >= 75:
        return "malicioso"
    if maliciosos or (virusTotal or {}).get("sospechoso") or puntuacion >= 25:
        return "sospechoso"
    if (virusTotal or {}).get("encontrado") or abuseIpdb:
        return "sin detecciones"
    return "desconocido"


def consultarReputacion(objetivo: str, claveVirusTotal: str = "", claveAbuseIpdb: str = "") -> dict:
    """Reputacion de un hash, una IP o un dominio en VirusTotal y AbuseIPDB.

    Args:
        objetivo: Hash MD5, SHA1 o SHA256, IP publica o dominio.
        claveVirusTotal: Clave de quien consulta; vacia usa la del servidor, si la hay.
        claveAbuseIpdb: Igual para AbuseIPDB, que solo admite IPs.

    Returns:
        El veredicto, lo que dice cada servicio y los que han fallado.

    Raises:
        ValueError: Si el objetivo no es valido, no hay ninguna clave util o todos los
            servicios fallan.
    """
    tipo, objetivo = _tipoObjetivo(objetivo)
    claveVirusTotal = _elegirClave(claveVirusTotal, Config.virusTotalClave, "VirusTotal")
    claveAbuseIpdb = _elegirClave(claveAbuseIpdb, Config.abuseIpdbClave, "AbuseIPDB")
    consultas = {}
    if claveVirusTotal:
        consultas["virustotal"] = lambda: _consultarVirusTotal(tipo, objetivo, claveVirusTotal)
    if claveAbuseIpdb and tipo == "ip":
        consultas["abuseipdb"] = lambda: _consultarAbuseIpdb(objetivo, claveAbuseIpdb)
    if not consultas:
        servicios = "VirusTotal o de AbuseIPDB" if tipo == "ip" else "VirusTotal"
        raise ValueError(f"Hace falta una clave de API de {servicios}: es gratuita al crear una cuenta en su web")

    respuestas, errores = {}, []
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(consultas)) as ejecutor:
        futuros = {nombre: ejecutor.submit(consulta) for nombre, consulta in consultas.items()}
        for nombre, futuro in futuros.items():
            try:
                respuestas[nombre] = futuro.result()
            except ServicioNoDisponible as error:
                errores.append(str(error))
    if not respuestas:
        raise ValueError(". ".join(errores))
    resultado = {"objetivo": objetivo, "tipo": tipo, "veredicto": _veredicto(respuestas.get("virustotal"), respuestas.get("abuseipdb"))}
    if errores:
        resultado["errores"] = errores
    for nombre, respuesta in respuestas.items():
        resultado[nombre] = {campo: valor for campo, valor in respuesta.items() if not campo.startswith("_")}
    return resultado
