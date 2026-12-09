"""Tests de claves poscuanticas ML-KEM (FIPS 203) y ML-DSA (FIPS 204)."""

import base64

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app import app, limiter
from categories.criptografia import poscuanticas


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _pemEc() -> tuple[str, str]:
    clave = ec.generate_private_key(ec.SECP256R1())
    privada = clave.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    publica = clave.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return privada.decode("ascii"), publica.decode("ascii")


# --- Generar ---------------------------------------------------------------------------------

@pytest.mark.parametrize("algoritmo, bytesPublica, nivel", [
    ("ML-KEM-768", 1184, 3), ("ML-KEM-1024", 1568, 5),
    ("ML-DSA-44", 1312, 2), ("ML-DSA-65", 1952, 3), ("ML-DSA-87", 2592, 5),
])
def test_generar_cadaAlgoritmoDaPemCargableYTamanosDelEstandar(algoritmo, bytesPublica, nivel):
    resultado = poscuanticas.generarClavesPoscuanticas(algoritmo)
    assert resultado["bytesClavePublica"] == bytesPublica
    assert resultado["nivelNist"] == nivel
    assert resultado["clavePrivadaPem"].startswith("-----BEGIN PRIVATE KEY-----")
    assert resultado["clavePublicaPem"].startswith("-----BEGIN PUBLIC KEY-----")
    assert len(resultado["huellaSha256"]) == 64
    assert "aviso" in resultado
    privada = serialization.load_pem_private_key(resultado["clavePrivadaPem"].encode(), password=None)
    publicaDerivada = privada.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert publicaDerivada.decode("ascii") == resultado["clavePublicaPem"]


def test_generar_dosVecesDaClavesDistintas():
    primera = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    segunda = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    assert primera["clavePublicaPem"] != segunda["clavePublicaPem"]


def test_generar_conFraseCifraLaPrivada():
    resultado = poscuanticas.generarClavesPoscuanticas("ML-DSA-65", "frase segura")
    assert resultado["cifradaConFrase"] is True
    assert "ENCRYPTED PRIVATE KEY" in resultado["clavePrivadaPem"]
    assert "aviso" not in resultado
    assert serialization.load_pem_private_key(resultado["clavePrivadaPem"].encode(), password=b"frase segura")


@pytest.mark.parametrize("algoritmo", ["", "ML-KEM-512", "RSA", "ml-kem-768"])
def test_generar_algoritmoNoValido_lanzaValueError(algoritmo):
    with pytest.raises(ValueError, match="Algoritmo no valido"):
        poscuanticas.generarClavesPoscuanticas(algoritmo)


# --- ML-KEM ----------------------------------------------------------------------------------

@pytest.mark.parametrize("algoritmo", list(poscuanticas.ALGORITMOS_KEM))
def test_kem_encapsularYDesencapsularDanElMismoSecreto(algoritmo):
    par = poscuanticas.generarClavesPoscuanticas(algoritmo)
    encapsulado = poscuanticas.encapsular(par["clavePublicaPem"])
    recuperado = poscuanticas.desencapsular(par["clavePrivadaPem"], "", encapsulado["textoCifradoBase64"])
    assert encapsulado["algoritmo"] == recuperado["algoritmo"] == algoritmo
    assert recuperado["secretoCompartidoBase64"] == encapsulado["secretoCompartidoBase64"]
    assert len(base64.b64decode(encapsulado["secretoCompartidoBase64"])) == 32


def test_kem_conClavePrivadaCifrada_necesitaLaFrase():
    par = poscuanticas.generarClavesPoscuanticas("ML-KEM-768", "clave")
    textoCifrado = poscuanticas.encapsular(par["clavePublicaPem"])["textoCifradoBase64"]
    with pytest.raises(ValueError, match="escribe su frase"):
        poscuanticas.desencapsular(par["clavePrivadaPem"], "", textoCifrado)
    with pytest.raises(ValueError, match="frase incorrecta"):
        poscuanticas.desencapsular(par["clavePrivadaPem"], "otra", textoCifrado)
    assert poscuanticas.desencapsular(par["clavePrivadaPem"], "clave", textoCifrado)["secretoCompartidoHex"]


def test_kem_fraseConClaveSinCifrar_lanzaValueError():
    par = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    textoCifrado = poscuanticas.encapsular(par["clavePublicaPem"])["textoCifradoBase64"]
    with pytest.raises(ValueError, match="no esta cifrada"):
        poscuanticas.desencapsular(par["clavePrivadaPem"], "sobra", textoCifrado)


def test_kem_textoCifradoDeOtraClave_daOtroSecretoSinError():
    par = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    otro = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    encapsulado = poscuanticas.encapsular(otro["clavePublicaPem"])
    recuperado = poscuanticas.desencapsular(par["clavePrivadaPem"], "", encapsulado["textoCifradoBase64"])
    assert recuperado["secretoCompartidoBase64"] != encapsulado["secretoCompartidoBase64"]


@pytest.mark.parametrize("textoCifrado, error", [
    ("", "Falta"), ("no es base64!", "Base64"), (base64.b64encode(b"corto").decode(), "no valido para ML-KEM-768"),
])
def test_kem_textoCifradoInvalido_lanzaValueError(textoCifrado, error):
    par = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    with pytest.raises(ValueError, match=error):
        poscuanticas.desencapsular(par["clavePrivadaPem"], "", textoCifrado)


def test_kem_conClaveDeFirma_lanzaValueError():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-65")
    with pytest.raises(ValueError, match="no sirve para encapsular"):
        poscuanticas.encapsular(par["clavePublicaPem"])


# --- ML-DSA ----------------------------------------------------------------------------------

@pytest.mark.parametrize("algoritmo", list(poscuanticas.ALGORITMOS_FIRMA))
def test_firma_firmarYVerificar(algoritmo):
    par = poscuanticas.generarClavesPoscuanticas(algoritmo)
    firmado = poscuanticas.firmar(par["clavePrivadaPem"], "", "mensaje con tilde: cañón")
    assert firmado["huellaSha256"] == par["huellaSha256"]
    assert poscuanticas.verificar(par["clavePublicaPem"], "mensaje con tilde: cañón", firmado["firmaBase64"])["valida"] is True


def test_firma_mensajeAlterado_noEsValida():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-44")
    firma = poscuanticas.firmar(par["clavePrivadaPem"], "", "original")["firmaBase64"]
    assert poscuanticas.verificar(par["clavePublicaPem"], "alterado", firma)["valida"] is False


def test_firma_contextoDistinto_noEsValida():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-44")
    firma = poscuanticas.firmar(par["clavePrivadaPem"], "", "hola", "app-v1")["firmaBase64"]
    assert poscuanticas.verificar(par["clavePublicaPem"], "hola", firma, "app-v1")["valida"] is True
    assert poscuanticas.verificar(par["clavePublicaPem"], "hola", firma, "app-v2")["valida"] is False
    assert poscuanticas.verificar(par["clavePublicaPem"], "hola", firma)["valida"] is False


def test_firma_contextoEnElLimite():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-44")
    contexto = "x" * poscuanticas.MAX_BYTES_CONTEXTO_MLDSA
    firma = poscuanticas.firmar(par["clavePrivadaPem"], "", "hola", contexto)["firmaBase64"]
    assert poscuanticas.verificar(par["clavePublicaPem"], "hola", firma, contexto)["valida"] is True
    with pytest.raises(ValueError, match="255 bytes"):
        poscuanticas.firmar(par["clavePrivadaPem"], "", "hola", contexto + "x")


def test_firma_firmaDeOtroTamano_noEsValida():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-44")
    assert poscuanticas.verificar(par["clavePublicaPem"], "hola", base64.b64encode(b"x" * 10).decode())["valida"] is False


def test_firma_conClaveKem_lanzaValueError():
    par = poscuanticas.generarClavesPoscuanticas("ML-KEM-768")
    with pytest.raises(ValueError, match="no sirve para firmar"):
        poscuanticas.firmar(par["clavePrivadaPem"], "", "hola")


# --- Claves no validas -----------------------------------------------------------------------

def test_clavesClasicas_lanzanValueError():
    privada, publica = _pemEc()
    with pytest.raises(ValueError, match="no es ML-KEM ni ML-DSA"):
        poscuanticas.encapsular(publica)
    with pytest.raises(ValueError, match="no es ML-KEM ni ML-DSA"):
        poscuanticas.firmar(privada, "", "hola")


@pytest.mark.parametrize("pem", ["", "basura", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----"])
def test_clavePublicaMalformada_lanzaValueError(pem):
    with pytest.raises(ValueError):
        poscuanticas.encapsular(pem)


def test_clavePublicaDondeVaPrivada_lanzaValueError():
    par = poscuanticas.generarClavesPoscuanticas("ML-DSA-65")
    with pytest.raises(ValueError, match="clave privada"):
        poscuanticas.firmar(par["clavePublicaPem"], "", "hola")


def test_accionNoValida_lanzaValueError():
    with pytest.raises(ValueError, match="Accion no valida"):
        poscuanticas.gestionarClavesPoscuanticas("borrar")


# --- API -------------------------------------------------------------------------------------

def test_api_flujoCompletoKemSinCache(cliente):
    par = cliente.post("/criptografia/api/claves-poscuanticas", json={"accion": "generar", "algoritmo": "ML-KEM-1024"})
    assert par.status_code == 200
    assert par.headers["Cache-Control"] == "no-store"
    encapsulado = cliente.post("/criptografia/api/claves-poscuanticas",
                               json={"accion": "encapsular", "clave": par.json["clavePublicaPem"]}).json
    recuperado = cliente.post("/criptografia/api/claves-poscuanticas", json={
        "accion": "desencapsular", "clave": par.json["clavePrivadaPem"], "datosBase64": encapsulado["textoCifradoBase64"],
    }).json
    assert recuperado["secretoCompartidoBase64"] == encapsulado["secretoCompartidoBase64"]


def test_api_flujoCompletoFirma(cliente):
    par = cliente.post("/criptografia/api/claves-poscuanticas", json={"accion": "generar", "algoritmo": "ML-DSA-87", "frase": "f"}).json
    firma = cliente.post("/criptografia/api/claves-poscuanticas", json={
        "accion": "firmar", "clave": par["clavePrivadaPem"], "frase": "f", "mensaje": "hola", "contexto": "c",
    }).json["firmaBase64"]
    verificado = cliente.post("/criptografia/api/claves-poscuanticas", json={
        "accion": "verificar", "clave": par["clavePublicaPem"], "mensaje": "hola", "contexto": "c", "datosBase64": firma,
    }).json
    assert verificado["valida"] is True


def test_api_errorDeEntrada_responde400(cliente):
    respuesta = cliente.post("/criptografia/api/claves-poscuanticas", json={"accion": "encapsular", "clave": "basura"})
    assert respuesta.status_code == 400
    assert "error" in respuesta.json


def test_api_secretoKemSirveParaAesGcm(cliente):
    par = cliente.post("/criptografia/api/claves-poscuanticas", json={"accion": "generar"}).json
    secreto = cliente.post("/criptografia/api/claves-poscuanticas",
                           json={"accion": "encapsular", "clave": par["clavePublicaPem"]}).json["secretoCompartidoBase64"]
    cifrado = cliente.post("/criptografia/api/aes-cifrar", json={"texto": "hola", "claveBase64": secreto})
    assert cifrado.status_code == 200
