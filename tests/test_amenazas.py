"""Tests del buscador de CVE y de la reputacion, con las APIs externas simuladas."""

import httpx
import pytest

from app import app, limiter
from categories.osint import amenazas
from config import Config

CLAVE = "a1b2c3d4e5" * 4
HASH = "44d88612fea8a8f36de82e1278abb02f"
CVE_LOG4J = {
    "id": "CVE-2021-44228", "published": "2021-12-10T10:15:09.143", "lastModified": "2026-02-20T16:15:00.000", "vulnStatus": "Analyzed",
    "cisaExploitAdd": "2021-12-10", "cisaActionDue": "2021-12-24", "cisaRequiredAction": "Actualizar",
    "descriptions": [{"lang": "en", "value": "English"}, {"lang": "es", "value": "Las funciones JNDI..."}],
    "metrics": {
        "cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"version": "3.1", "baseScore": 9.0, "baseSeverity": "CRITICAL", "vectorString": "S"}},
            {"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 10.0, "baseSeverity": "CRITICAL", "vectorString": "P"}},
        ],
        "cvssMetricV2": [{"type": "Primary", "baseSeverity": "HIGH", "cvssData": {"version": "2.0", "baseScore": 9.3}}],
    },
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-502"}, {"lang": "en", "value": "NVD-CWE-Other"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionStartIncluding": "2.0.1", "versionEndExcluding": "2.3.1"},
        {"vulnerable": True, "criteria": r"cpe:2.3:a:acme:a\:b:1.0:*:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},
    ]}]}],
    "references": [{"url": "https://a.example"}, {"url": "https://a.example"}],
}
CVE_VIEJO = {
    "id": "CVE-2014-0001", "published": "2014-01-01T00:00:00", "descriptions": [{"lang": "en", "value": "Old bug"}],
    "metrics": {"cvssMetricV2": [{"type": "Primary", "baseSeverity": "MEDIUM", "cvssData": {"version": "2.0", "baseScore": 5.0}}]},
}


@pytest.fixture
def apis(monkeypatch):
    """Sustituye la red por un transporte de httpx: {host: funcion(peticion) -> Response}."""
    respuestas, peticiones = {}, []

    def atender(peticion: httpx.Request) -> httpx.Response:
        peticiones.append(peticion)
        return respuestas[peticion.url.host](peticion)

    def stream(metodo, url, follow_redirects, timeout, **opciones):
        assert follow_redirects is False
        return httpx.Client(transport=httpx.MockTransport(atender)).stream(metodo, url, **opciones)

    monkeypatch.setattr(amenazas.httpx, "stream", stream)
    monkeypatch.setattr(Config, "virusTotalClave", "")
    monkeypatch.setattr(Config, "abuseIpdbClave", "")
    respuestas["api.first.org"] = lambda p: httpx.Response(200, json={"data": [{"cve": "CVE-2021-44228", "epss": "0.99999", "percentile": "1.0"}]})
    return respuestas, peticiones


def _nvd(*cves: dict, total: int | None = None):
    def responder(peticion: httpx.Request) -> httpx.Response:
        pedido = peticion.url.params.get("cveId")
        elegidas = [cve for cve in cves if pedido in (None, cve["id"])]
        return httpx.Response(200, json={"totalResults": len(elegidas) if total is None else total, "vulnerabilities": [{"cve": cve} for cve in elegidas]})
    return responder


def test_fichaDeUnCve(apis):
    apis[0]["services.nvd.nist.gov"] = _nvd(CVE_LOG4J)
    ficha = amenazas.buscarCve("  cve-2021-44228 ")

    assert ficha["cve"] == "CVE-2021-44228"
    assert ficha["prioridad"].startswith("urgente")
    assert ficha["descripcion"] == "Las funciones JNDI..."
    assert ficha["cvss"] == {"puntuacion": 10.0, "severidad": "critica", "version": "3.1", "vector": "P"}
    assert ficha["epss"] == {"probabilidad": "100.00 %", "percentil": "100.0"}
    assert ficha["explotacionConocida"]["enCatalogoKev"] is True
    assert ficha["debilidades"] == ["CWE-502"]
    assert ficha["productosAfectados"] == [
        {"fabricante": "apache", "producto": "log4j", "versiones": ">= 2.0.1, < 2.3.1"},
        {"fabricante": "acme", "producto": "a:b", "versiones": "1.0"},
    ]
    assert ficha["referencias"] == ["https://a.example"]


def test_primeroElProductoDeLaDescripcion():
    criterios = [f"cpe:2.3:a:siemens:equipo_{n}:1:*:*:*:*:*:*:*" for n in range(40)] + ["cpe:2.3:a:apache:http_server:2.4:*:*:*:*:*:*:*"]
    cve = {
        "descriptions": [{"lang": "en", "value": "A flaw in Apache HTTP Server"}],
        "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": criterio} for criterio in criterios]}]}],
    }

    assert amenazas._productosAfectados(cve)[0]["producto"] == "http_server"


def test_variosCvesDentroDeUnTexto(apis):
    apis[0]["services.nvd.nist.gov"] = _nvd(CVE_LOG4J, CVE_VIEJO)
    resultado = amenazas.buscarCve("mira CVE-2021-44228, CVE-2014-0001 y CVE-2020-9999; otra vez CVE-2021-44228")

    assert resultado["vulnerabilidades"] == 2
    assert resultado["noEncontradas"] == ["CVE-2020-9999"]
    assert resultado["CVE-2014-0001"]["cvss"]["severidad"] == "media"


def test_sinEpssLaFichaSigueSaliendo(apis):
    apis[0]["services.nvd.nist.gov"] = _nvd(CVE_LOG4J)
    apis[0]["api.first.org"] = lambda p: httpx.Response(500)

    assert amenazas.buscarCve("CVE-2021-44228")["epss"] is None


def test_busquedaPorProductoPideLaUltimaPagina(apis):
    respuestas, peticiones = apis
    respuestas["services.nvd.nist.gov"] = _nvd(CVE_VIEJO, CVE_LOG4J, total=120)
    resultado = amenazas.buscarCve("apache log4j")

    assert [p.url.params.get("startIndex") for p in peticiones if p.url.host == "services.nvd.nist.gov"] == [None, "100"]
    assert [fila["cve"] for fila in resultado["vulnerabilidades"]] == ["CVE-2021-44228", "CVE-2014-0001"]
    assert resultado["total"] == 120


@pytest.mark.parametrize("consulta, mensaje", [
    ("", "Indica un CVE"), ("ab", "de 3 a 100"), ("x" * 101, "de 3 a 100"),
    (" ".join(f"CVE-2024-100{n}" for n in range(6)), "Como maximo 5"), ("CVE-2020-9999", "no tiene ninguna ficha"),
])
def test_consultasNoValidas(apis, consulta, mensaje):
    apis[0]["services.nvd.nist.gov"] = _nvd()
    with pytest.raises(ValueError, match=mensaje):
        amenazas.buscarCve(consulta)


@pytest.mark.parametrize("respuesta, mensaje", [
    (httpx.Response(403), "limitado las consultas"), (httpx.Response(503), "estado 503"), (httpx.Response(302, headers={"Location": "https://x"}), "estado 302"),
    (httpx.Response(200, text="<html>"), "no es JSON"), (httpx.Response(200, json=[1]), "inesperada"),
])
def test_fallosDeLaNvd(apis, respuesta, mensaje):
    apis[0]["services.nvd.nist.gov"] = lambda p: respuesta
    with pytest.raises(ValueError, match=mensaje):
        amenazas.buscarCve("CVE-2021-44228")


def _virusTotal(maliciosos: int, **atributos):
    return lambda p: httpx.Response(200, json={"data": {"attributes": {
        "last_analysis_stats": {"malicious": maliciosos, "suspicious": 0, "undetected": 60},
        "last_analysis_results": {"MotorA": {"category": "malicious", "result": "EICAR"}, "MotorB": {"category": "undetected", "result": None}}, **atributos,
    }}})


def test_reputacionDeHash(apis):
    respuestas, peticiones = apis
    respuestas["www.virustotal.com"] = _virusTotal(62, meaningful_name="eicar.com")
    resultado = amenazas.consultarReputacion(HASH.upper(), CLAVE)

    assert resultado["veredicto"] == "malicioso"
    assert resultado["virustotal"]["motores"] == 122
    assert resultado["virustotal"]["detecciones"] == [{"motor": "MotorA", "resultado": "EICAR"}]
    assert peticiones[0].url.path == f"/api/v3/files/{HASH}"
    assert peticiones[0].headers["x-apikey"] == CLAVE


def test_reputacionDeIpUsaLosDosServicios(apis):
    apis[0]["www.virustotal.com"] = _virusTotal(0)
    apis[0]["api.abuseipdb.com"] = lambda p: httpx.Response(200, json={"data": {"abuseConfidenceScore": 100, "totalReports": 9, "isTor": True}})
    resultado = amenazas.consultarReputacion("8.8.8.8", CLAVE, CLAVE)

    assert resultado["veredicto"] == "malicioso"
    assert resultado["abuseipdb"]["confianzaDeAbuso"] == "100 %"
    assert "_puntuacion" not in resultado["abuseipdb"]


def test_siFallaUnServicioSeMuestraElOtro(apis):
    apis[0]["www.virustotal.com"] = _virusTotal(0)
    apis[0]["api.abuseipdb.com"] = lambda p: httpx.Response(401)
    resultado = amenazas.consultarReputacion("8.8.8.8", CLAVE, CLAVE)

    assert resultado["veredicto"] == "sin detecciones"
    assert resultado["errores"] == ["AbuseIPDB rechazo la clave de API"]


def test_desconocidoNoEsSeguro(apis):
    apis[0]["www.virustotal.com"] = lambda p: httpx.Response(404)
    assert amenazas.consultarReputacion("ejemplo.com", CLAVE)["veredicto"] == "desconocido"


def test_claveDelServidorSoloSiNoSeEnviaOtra(apis, monkeypatch):
    respuestas, peticiones = apis
    monkeypatch.setattr(Config, "virusTotalClave", "s" * 64)
    respuestas["www.virustotal.com"] = _virusTotal(0)
    resultado = amenazas.consultarReputacion(HASH)
    amenazas.consultarReputacion(HASH, CLAVE)

    assert [p.headers["x-apikey"] for p in peticiones] == ["s" * 64, CLAVE]
    assert "s" * 64 not in str(resultado)


@pytest.mark.parametrize("objetivo, clave, mensaje", [
    ("", CLAVE, "Indica un hash"), ("192.168.1.1", CLAVE, "IP privada"), ("no es nada", CLAVE, "No es un hash"),
    ("a/../b.com", CLAVE, "No es un hash"), (HASH, "", "Hace falta una clave"), (HASH, "clave ñ secreta con espacios", "formato valido"),
])
def test_reputacionNoValida(apis, objetivo, clave, mensaje):
    with pytest.raises(ValueError, match=mensaje) as error:
        amenazas.consultarReputacion(objetivo, clave)
    assert not clave or clave not in str(error.value)


def test_clavesMarcadasComoSensibles():
    with app.app_context():
        limiter.reset()
    html = app.test_client().get("/osint/reputacion").get_data(as_text=True)

    assert html.count('type="password"') == 2
