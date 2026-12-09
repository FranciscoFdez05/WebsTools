"""Tests de cabeceras de correo, certificado TLS, Pwned Passwords, DNSBL, typosquatting y politicas.

Ninguno sale a internet: DNS y HTTP se sustituyen por dobles, y el certificado TLS se prueba
contra un servidor local con un certificado autofirmado.
"""

import hashlib
import io
import ipaddress
import socket
import ssl
import threading

import pytest

from categories.criptografia import logic as logicCripto
from categories.osint import dominios, recon


# --- Cabeceras de correo ---------------------------------------------------------------------

CABECERAS_PHISHING = """\
Received: from mx.victima.es (mx.victima.es [10.0.0.5]) by buzon.victima.es; Tue, 8 Dec 2026 10:00:05 +0100
Received: from mail.malo.example (unknown [93.184.216.34]) by mx.victima.es with ESMTPS; Tue, 8 Dec 2026 10:00:01 +0100
Authentication-Results: mx.victima.es; spf=fail smtp.mailfrom=malo.example; dkim=pass header.d=malo.example; dmarc=fail
DKIM-Signature: v=1; a=rsa-sha256; d=malo.example; s=s1; b=abc
From: "Banco" <avisos@banco.es>
Return-Path: <rebote@malo.example>
Reply-To: soporte@otro.example
Subject: Verifique su cuenta
Date: Tue, 8 Dec 2026 10:00:00 +0100

Cuerpo del mensaje
"""


def test_analizarCabecerasCorreo_phishing():
    resultado = dominios.analizarCabecerasCorreo(CABECERAS_PHISHING)
    assert resultado["ipOrigen"] == "93.184.216.34"
    assert resultado["autenticacion"] == {"spf": "fail", "dkim": "pass", "dmarc": "fail"}
    assert resultado["dominioDkim"] == "malo.example"
    assert [salto["desde"] for salto in resultado["camino"]] == ["mail.malo.example", "mx.victima.es"]
    assert resultado["camino"][1]["retrasoSegundos"] == 4
    avisos = " | ".join(resultado["avisos"])
    for texto in ("SPF = fail", "DMARC = fail", "Return-Path", "Reply-To", "firma DKIM es de malo.example"):
        assert texto in avisos


def test_analizarCabecerasCorreo_legitimoSinAvisos():
    cabeceras = (
        "Received: from mail.empresa.es (mail.empresa.es [8.8.4.4]) by mx.otro.es; Tue, 8 Dec 2026 10:00:00 +0000\n"
        "Authentication-Results: mx.otro.es; spf=pass; dkim=pass; dmarc=pass\n"
        "DKIM-Signature: v=1; d=empresa.es; s=s1; b=x\n"
        "From: Ana <ana@empresa.es>\nReturn-Path: <rebotes@mail.empresa.es>\nSubject: Hola\n"
    )
    resultado = dominios.analizarCabecerasCorreo(cabeceras)
    assert resultado["avisos"] == []
    assert resultado["ipOrigen"] == "8.8.4.4"


@pytest.mark.parametrize("texto", ["", "   "])
def test_analizarCabecerasCorreo_vacias(texto):
    with pytest.raises(ValueError):
        dominios.analizarCabecerasCorreo(texto)


def test_analizarCabecerasCorreo_demasiadoGrandes():
    with pytest.raises(ValueError, match="supera"):
        dominios.analizarCabecerasCorreo("x" * (dominios.MAX_CARACTERES_CABECERAS + 1))


# --- Certificado TLS -------------------------------------------------------------------------

@pytest.fixture
def servidorTlsAutofirmado(tmp_path):
    """Servidor TLS en 127.0.0.1 con un certificado autofirmado; devuelve su puerto."""
    generado = logicCripto.generarCertificadoAutofirmado("servidor.prueba", 30, 2048)
    rutaCertificado = tmp_path / "cert.pem"
    rutaClave = tmp_path / "clave.pem"
    rutaCertificado.write_text(generado["certificadoPem"])
    rutaClave.write_text(generado["clavePrivadaPem"])
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(rutaCertificado, rutaClave)
    escucha = socket.create_server(("127.0.0.1", 0))
    escucha.settimeout(10)
    parar = threading.Event()

    def atender():
        while not parar.is_set():
            try:
                conexion, _ = escucha.accept()
            except OSError:
                return
            try:
                with contexto.wrap_socket(conexion, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

    hilo = threading.Thread(target=atender, daemon=True)
    hilo.start()
    yield escucha.getsockname()[1]
    parar.set()
    escucha.close()


# pytest restablece los filtros en cada test: el que pone dominios.py para TLS 1.0/1.1 no llega aqui
@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1:DeprecationWarning")
def test_certificadoTlsHost_autofirmado(monkeypatch, servidorTlsAutofirmado):
    # el servidor de prueba es local: se salta solo la proteccion SSRF, no la logica TLS
    monkeypatch.setattr(recon, "verificarHostPermitido", lambda host: ipaddress.ip_address("127.0.0.1"))
    resultado = dominios.certificadoTlsHost(f"servidor.prueba:{servidorTlsAutofirmado}")
    assert resultado["valido"] is False
    assert "Un navegador rechazaria" in resultado["avisos"][0]
    assert resultado["certificado"]["sujeto"] == "CN=servidor.prueba"
    assert resultado["certificado"]["autofirmado"] is True
    assert resultado["pem"].startswith("-----BEGIN CERTIFICATE-----")
    assert resultado["versionesAceptadas"]["TLSv1.2"] is True


@pytest.mark.parametrize("destino, puerto", [("", ""), ("example.com", "70000"), ("example.com", "abc"), ("a" * 300 + ".com", "")])
def test_certificadoTlsHost_entradasInvalidas(destino, puerto):
    with pytest.raises(ValueError):
        dominios.certificadoTlsHost(destino, puerto)


def test_certificadoTlsHost_rechazaRedesInternas():
    with pytest.raises(ValueError, match="no permitida"):
        dominios.certificadoTlsHost("127.0.0.1")


def test_separarHostPuerto():
    assert dominios._separarHostPuerto("https://Example.com:8443/ruta", "") == ("example.com", 8443)
    assert dominios._separarHostPuerto("example.com", "993") == ("example.com", 993)
    assert dominios._separarHostPuerto("[2001:db8::1]:444", "") == ("2001:db8::1", 444)


# --- Pwned Passwords -------------------------------------------------------------------------

class _RespuestaFalsa(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


def test_comprobarContrasenaFiltrada_soloEnviaElPrefijo(monkeypatch):
    resumen = hashlib.sha1(b"ClaveMuySecreta").hexdigest().upper()
    enviadas = []

    def urlopenFalso(peticion, timeout):
        enviadas.append(peticion)
        return _RespuestaFalsa(f"0000000000000000000000000000000000A:0\r\n{resumen[5:]}:12345\r\n".encode())

    monkeypatch.setattr(dominios.urllib.request, "urlopen", urlopenFalso)
    resultado = dominios.comprobarContrasenaFiltrada("ClaveMuySecreta")
    assert resultado == {**resultado, "filtrada": True, "apariciones": 12345, "prefijoEnviado": resumen[:5]}
    assert enviadas[0].full_url.endswith("/range/" + resumen[:5])
    assert "ClaveMuySecreta" not in enviadas[0].full_url
    assert resumen[5:] not in enviadas[0].full_url
    assert enviadas[0].get_header("Add-padding") == "true"


def test_comprobarContrasenaFiltrada_noFiltrada(monkeypatch):
    monkeypatch.setattr(dominios.urllib.request, "urlopen", lambda peticion, timeout: _RespuestaFalsa(b"ABC:1\r\n"))
    assert dominios.comprobarContrasenaFiltrada("x" * 40)["filtrada"] is False


def test_comprobarContrasenaFiltrada_errores(monkeypatch):
    with pytest.raises(ValueError):
        dominios.comprobarContrasenaFiltrada("")

    def fallar(*args, **kwargs):
        raise OSError("sin red")

    monkeypatch.setattr(dominios.urllib.request, "urlopen", fallar)
    with pytest.raises(ValueError, match="Pwned"):
        dominios.comprobarContrasenaFiltrada("secreto")


# --- DNSBL -----------------------------------------------------------------------------------

def _dnsFalso(registros: dict[tuple[str, str], list[str]]):
    def consultar(nombre, tipo, timeout=None):
        return registros.get((nombre, tipo), [])
    return consultar


def test_comprobarListasNegras_ipListadaYRechazada(monkeypatch):
    monkeypatch.setattr(dominios, "_consultar", _dnsFalso({
        ("4.3.2.1.bl.spamcop.net", "A"): ["127.0.0.2"],
        ("4.3.2.1.bl.spamcop.net", "TXT"): ['"Blocked"'],
        ("4.3.2.1.zen.spamhaus.org", "A"): ["127.255.255.254"],
    }))
    resultado = dominios.comprobarListasNegras("1.2.3.4")
    porZona = {fila["zona"]: fila for fila in resultado["resultados"]}
    assert resultado["listada"] == 1
    assert porZona["bl.spamcop.net"]["motivo"] == '"Blocked"'
    assert porZona["zen.spamhaus.org"]["listada"] is None
    assert porZona["b.barracudacentral.org"]["listada"] is False


def test_comprobarListasNegras_dominioConsultaSusIps(monkeypatch):
    monkeypatch.setattr(dominios, "_consultar", _dnsFalso({("ejemplo.com", "A"): ["5.6.7.8"], ("ejemplo.com.dbl.spamhaus.org", "A"): ["127.0.1.2"]}))
    resultado = dominios.comprobarListasNegras("Ejemplo.com.")
    assert resultado["ipsComprobadas"] == ["5.6.7.8"]
    assert resultado["listasConsultadas"] == len(dominios.LISTAS_NEGRAS_DOMINIO) + len(dominios.LISTAS_NEGRAS_IP)
    assert resultado["listada"] == 1


@pytest.mark.parametrize("objetivo", ["", "2001:db8::1"])
def test_comprobarListasNegras_invalidos(objetivo):
    with pytest.raises(ValueError):
        dominios.comprobarListasNegras(objetivo)


# --- Typosquatting ---------------------------------------------------------------------------

def test_generarVariantes_tecnicas():
    variantes = dominios.generarVariantes("banco.es")
    assert variantes["baco.es"] == "omision"
    assert variantes["bbanco.es"] == "repeticion"
    assert variantes["abnco.es"] == "transposicion"
    assert variantes["banc0.es"] == "homoglifo"
    assert variantes["banco.com"] == "otra extension"
    assert "banco.es" not in variantes
    assert len(variantes) <= dominios.MAX_VARIANTES_TYPOSQUATTING


def test_generarVariantes_conservaSubdominio():
    assert all(variante.startswith("www.") for variante in dominios.generarVariantes("www.banco.es"))


def test_buscarTyposquatting_clasificaResultados(monkeypatch):
    def consultar(nombre, tipo, timeout=None):
        if nombre == "banc0.es":
            return ["1.2.3.4"] if tipo == "A" else ["10 mail.banc0.es."]
        if nombre == "baco.es" and tipo == "A":
            return ["5.6.7.8"]
        if nombre == "bnaco.es":
            raise ValueError("timeout")
        return []

    monkeypatch.setattr(dominios, "_consultar", consultar)
    resultado = dominios.buscarTyposquatting("banco.es")
    assert [fila["dominio"] for fila in resultado["resultados"]] == ["banc0.es", "baco.es"]
    assert resultado["conCorreo"] == 1
    assert resultado["resultados"][0]["tecnica"] == "homoglifo"
    assert resultado["sinRespuesta"] == ["bnaco.es"]


@pytest.mark.parametrize("dominio", ["", "sinextension"])
def test_buscarTyposquatting_invalidos(dominio):
    with pytest.raises(ValueError):
        dominios.buscarTyposquatting(dominio)


# --- Politicas del dominio -------------------------------------------------------------------

def test_comprobarPoliticasDominio(monkeypatch):
    monkeypatch.setattr(dominios, "_consultar", _dnsFalso({
        ("ejemplo.com", "SOA"): ["ns1. admin. 1 2 3 4 5"],
        ("ejemplo.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("ejemplo.com", "DNSKEY"): ["257 3 13 abc"],
        ("_mta-sts.ejemplo.com", "TXT"): ['"v=STSv1; id=1"'],
        ("_smtp._tls.ejemplo.com", "TXT"): ['"v=TLSRPTv1; rua=mailto:a@ejemplo.com"'],
    }))
    paginas = {
        "https://mta-sts.ejemplo.com/.well-known/mta-sts.txt": "version: STSv1\nmode: enforce\nmax_age: 604800\n",
        "https://ejemplo.com/.well-known/security.txt": "Contact: mailto:seg@ejemplo.com\nExpires: 2000-01-01T00:00:00z\n",
    }
    monkeypatch.setattr(dominios, "_descargarTexto", lambda url, seguirRedirecciones: (200, paginas[url]) if url in paginas else (404, ""))
    resultado = dominios.comprobarPoliticasDominio("ejemplo.com")
    assert resultado["caa"]["configurado"] is True
    assert resultado["dnssec"] == {"firmado": True, "delegacionDs": False, "activo": False, "nota": resultado["dnssec"]["nota"]}
    assert "cadena de confianza" in resultado["dnssec"]["nota"]
    assert resultado["mtaSts"]["modo"] == "enforce"
    assert resultado["tlsRpt"]["registro"].startswith("v=TLSRPTv1")
    assert resultado["bimi"]["registro"] is None
    assert resultado["securityTxt"]["contacto"] == ["mailto:seg@ejemplo.com"]
    assert resultado["securityTxt"]["caducado"] is True
    assert resultado["puntuacion"] == "4/6"


def test_comprobarPoliticasDominio_dominioInexistente(monkeypatch):
    monkeypatch.setattr(dominios, "_consultar", _dnsFalso({}))
    with pytest.raises(ValueError, match="no existe"):
        dominios.comprobarPoliticasDominio("noexiste.example")
