"""Tests de certificados, TOTP, claves SSH, hashes de contrasena y cifrados clasicos."""

import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes as hashesCrypto
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app import app, limiter
from categories.criptografia import certificados, clasicos, claves, hashes, logic


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


# --- Certificados y CSR ----------------------------------------------------------------------

def _csrPem(nombre: str = "web.local") -> str:
    clave = ec.generate_private_key(ec.SECP256R1())
    peticion = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, nombre)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(nombre), x509.DNSName(f"www.{nombre}")]), critical=False)
        .sign(clave, hashesCrypto.SHA256())
    )
    return peticion.public_bytes(serialization.Encoding.PEM).decode("ascii")


def test_decodificarPem_certificadoAutofirmado():
    pem = logic.generarCertificadoAutofirmado("prueba.local", 10, 2048)["certificadoPem"]
    elemento = certificados.decodificarPem(pem)["elementos"][0]
    assert elemento["tipo"] == "certificado"
    assert elemento["sujeto"] == "CN=prueba.local"
    assert elemento["autofirmado"] is True
    assert elemento["clavePublica"] == {"tipo": "RSA", "bits": 2048}
    assert elemento["caducaPronto"] is True
    assert elemento["caducado"] is False
    assert len(elemento["huellaSha256"].split(":")) == 32


def test_decodificarPem_cadenaYCsr():
    certificado = logic.generarCertificadoAutofirmado("a.local", 365, 2048)["certificadoPem"]
    resultado = certificados.decodificarPem(f"texto previo\n{certificado}\n{_csrPem()}")
    assert [elemento["tipo"] for elemento in resultado["elementos"]] == ["certificado", "csr"]
    csr = resultado["elementos"][1]
    assert csr["nombresAlternativos"] == ["web.local", "www.web.local"]
    assert csr["firmaValida"] is True
    assert csr["clavePublica"]["curva"] == "secp256r1"


def test_describirCertificado_caducado():
    pem = logic.generarCertificadoAutofirmado("viejo.local", 1, 2048)["certificadoPem"]
    certificado = x509.load_pem_x509_certificate(pem.encode())
    futuro = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=5)
    descripcion = certificados.describirCertificado(certificado, futuro)
    assert descripcion["caducado"] is True
    assert descripcion["diasRestantes"] < 0


@pytest.mark.parametrize("texto", ["", "no es pem", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"])
def test_decodificarPem_invalido(texto):
    with pytest.raises(ValueError):
        certificados.decodificarPem(texto)


# --- TOTP ------------------------------------------------------------------------------------

# vectores de la RFC 6238 (apendice B) con el secreto ASCII "12345678901234567890"
SECRETO_RFC = b"12345678901234567890"


@pytest.mark.parametrize("momento, codigo", [(59, "94287082"), (1111111109, "07081804"), (1234567890, "89005924"), (20000000000, "65353130")])
def test_calcularCodigoTotp_vectoresRfc6238(momento, codigo):
    assert claves.calcularCodigoTotp(SECRETO_RFC, momento, 8) == codigo


def test_gestionarTotp_generarDevuelveSecretoYUri():
    resultado = claves.gestionarTotp("generar", cuenta="ana@ejemplo.com", emisor="Mi App", momento=1000)
    assert len(resultado["secreto"]) == 32
    assert resultado["uri"].startswith("otpauth://totp/Mi%20App%3Aana%40ejemplo.com?secret=")
    assert "issuer=Mi+App" in resultado["uri"]
    assert resultado["segundosRestantes"] == 20


def test_gestionarTotp_secretoToleraEspaciosYMinusculas():
    secreto = "GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ"
    resultado = claves.gestionarTotp("codigo-actual", secreto.lower(), digitos=8, momento=59)
    assert resultado["codigoActual"] == "94287082"


def test_gestionarTotp_verificaConVentana():
    secreto = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    codigoAnterior = claves.calcularCodigoTotp(SECRETO_RFC, 1000 - 30)
    assert claves.gestionarTotp("verificar", secreto, codigoAnterior, momento=1000) == {"valido": True, "desfasePeriodos": -1}
    codigoLejano = claves.calcularCodigoTotp(SECRETO_RFC, 1000 - 120)
    assert claves.gestionarTotp("verificar", secreto, codigoLejano, momento=1000)["valido"] is False


@pytest.mark.parametrize("accion, secreto, codigo, digitos, algoritmo", [
    ("otra", "GEZDGNBV", "", 6, "SHA1"),
    ("codigo-actual", "", "", 6, "SHA1"),
    ("codigo-actual", "no-base32!", "", 6, "SHA1"),
    ("codigo-actual", "GEZDGNBV", "", 7, "SHA1"),
    ("codigo-actual", "GEZDGNBV", "", 6, "MD5"),
    ("verificar", "GEZDGNBV", "abc", 6, "SHA1"),
])
def test_gestionarTotp_invalidos(accion, secreto, codigo, digitos, algoritmo):
    with pytest.raises(ValueError):
        claves.gestionarTotp(accion, secreto, codigo, digitos=digitos, algoritmo=algoritmo)


def test_apiTotp_qrDevuelvePng(cliente):
    respuesta = cliente.post("/criptografia/api/totp", json={"accion": "qr", "secreto": "GEZDGNBVGY3TQOJQ", "cuenta": "a@b.c"})
    assert respuesta.status_code == 200
    assert respuesta.mimetype == "image/png"
    assert respuesta.data.startswith(b"\x89PNG")


def test_apiTotp_qrSinSecreto(cliente):
    respuesta = cliente.post("/criptografia/api/totp", json={"accion": "qr"})
    assert respuesta.status_code == 400


# --- Claves SSH ------------------------------------------------------------------------------

def test_gestionarClaveSsh_generarEd25519():
    resultado = claves.gestionarClaveSsh("generar", "ed25519", "paco@servidor")
    assert resultado["clavePublica"].startswith("ssh-ed25519 AAAA")
    assert resultado["clavePublica"].endswith(" paco@servidor")
    assert resultado["clavePrivada"].startswith("-----BEGIN OPENSSH PRIVATE KEY-----")
    assert resultado["huellaSha256"].startswith("SHA256:")
    assert "aviso" in resultado


def test_gestionarClaveSsh_conFraseSeCifra():
    resultado = claves.gestionarClaveSsh("generar", "ed25519", "", "frase segura")
    clave = serialization.load_ssh_private_key(resultado["clavePrivada"].encode(), password=b"frase segura")
    assert clave is not None
    # cryptography 42 lanzaba ValueError y la 51 lanza TypeError al faltar la frase
    with pytest.raises((TypeError, ValueError)):
        serialization.load_ssh_private_key(resultado["clavePrivada"].encode(), password=None)


def test_gestionarClaveSsh_huellaCoincideConLaGenerada():
    generada = claves.gestionarClaveSsh("generar", "ed25519", "equipo")
    huella = claves.gestionarClaveSsh("huella", clavePublica=generada["clavePublica"])
    assert huella["huellaSha256"] == generada["huellaSha256"]
    assert huella["tipo"] == "Ed25519"
    assert huella["comentario"] == "equipo"


@pytest.mark.parametrize("accion, tipo, comentario, clavePublica", [
    ("otra", "ed25519", "", ""), ("generar", "dsa", "", ""), ("generar", "ed25519", "a\nb", ""),
    ("huella", "ed25519", "", ""), ("huella", "ed25519", "", "ssh-ed25519 no-es-base64"),
])
def test_gestionarClaveSsh_invalidos(accion, tipo, comentario, clavePublica):
    with pytest.raises(ValueError):
        claves.gestionarClaveSsh(accion, tipo, comentario, "", clavePublica)


# --- Identificar hash ------------------------------------------------------------------------

@pytest.mark.parametrize("valor, esperado", [
    ("5f4dcc3b5aa765d61d8327deb882cf99", "MD5"),
    ("5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8", "SHA-1"),
    ("5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", "SHA-256"),
    ("$2y$10$" + "a" * 53, "bcrypt"),
    ("$6$salt$" + "a" * 86, "SHA-512 crypt (Linux /etc/shadow)"),
    ("$apr1$abc$" + "a" * 22, "Apache MD5 (apr1, .htpasswd)"),
    ("*" + "A" * 40, "MySQL 4.1+ (mysql_native_password)"),
])
def test_identificarHashes_primerCandidato(valor, esperado):
    resultado = hashes.identificarHashes(valor)["resultados"][0]
    assert resultado["candidatos"][0]["algoritmo"] == esperado


def test_identificarHashes_md5TieneVariosCandidatos():
    candidatos = hashes.identificarHashes("5f4dcc3b5aa765d61d8327deb882cf99")["resultados"][0]["candidatos"]
    assert [candidato["hashcat"] for candidato in candidatos] == [0, 1000, 900]


def test_identificarHashes_lineaDeShadow():
    resultado = hashes.identificarHashes("root:$6$salt$" + "a" * 86 + ":19000:0:99999:7:::")["resultados"][0]
    assert resultado["identificado"] is True
    assert resultado["hash"].startswith("$6$salt$")


def test_identificarHashes_desconocidoYLimites():
    assert hashes.identificarHashes("zzz")["resultados"][0]["identificado"] is False
    with pytest.raises(ValueError):
        hashes.identificarHashes("")
    with pytest.raises(ValueError):
        hashes.identificarHashes("\n".join(["a" * 32] * (hashes.MAX_HASHES_A_IDENTIFICAR + 1)))


# --- Hash de contrasena ----------------------------------------------------------------------

@pytest.mark.parametrize("algoritmo, prefijo", [("argon2id", "$argon2id$"), ("bcrypt", "$2b$12$")])
def test_gestionarHashContrasena_generarYVerificar(algoritmo, prefijo):
    generado = hashes.gestionarHashContrasena("generar", "secreto", algoritmo)
    assert generado["hash"].startswith(prefijo)
    assert hashes.gestionarHashContrasena("verificar", "secreto", hashGuardado=generado["hash"])["coincide"] is True
    assert hashes.gestionarHashContrasena("verificar", "otra", hashGuardado=generado["hash"])["coincide"] is False


def test_gestionarHashContrasena_verificaBcryptDePhp():
    generado = hashes.gestionarHashContrasena("generar", "secreto", "bcrypt")["hash"]
    comoPhp = "$2y$" + generado[4:]
    assert hashes.gestionarHashContrasena("verificar", "secreto", hashGuardado=comoPhp)["coincide"] is True


def test_gestionarHashContrasena_rechazaCostesAbusivos():
    with pytest.raises(ValueError, match="demasiado alto"):
        hashes.gestionarHashContrasena("verificar", "x", hashGuardado="$2b$31$" + "a" * 53)
    with pytest.raises(ValueError, match="demasiado altos"):
        hashes.gestionarHashContrasena("verificar", "x", hashGuardado="$argon2id$v=19$m=4194304,t=3,p=4$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo")


@pytest.mark.parametrize("accion, contrasena, algoritmo, hashGuardado", [
    ("generar", "", "argon2id", ""), ("generar", "x", "md5", ""), ("otra", "x", "argon2id", ""),
    ("generar", "x" * 73, "bcrypt", ""), ("verificar", "x", "argon2id", "5f4dcc3b5aa765d61d8327deb882cf99"),
    ("verificar", "x", "argon2id", "$argon2id$roto"),
])
def test_gestionarHashContrasena_invalidos(accion, contrasena, algoritmo, hashGuardado):
    with pytest.raises(ValueError):
        hashes.gestionarHashContrasena(accion, contrasena, algoritmo, hashGuardado)


# --- Cifrados clasicos -----------------------------------------------------------------------

@pytest.mark.parametrize("algoritmo, clave, original, cifrado", [
    ("cesar", "3", "Hola, Mundo", "Krod, Pxqgr"),
    ("rot13", "", "Hola", "Ubyn"),
    ("rot47", "", "Hello!", "w6==@P"),
    ("atbash", "", "abc XYZ", "zyx CBA"),
    ("vigenere", "LEMON", "ATTACK AT DAWN", "LXFOPV EF RNHR"),
])
def test_cifradosClasicos_idaYVuelta(algoritmo, clave, original, cifrado):
    assert clasicos.aplicarCifradoClasico(original, algoritmo, "cifrar", clave)["resultado"] == cifrado
    assert clasicos.aplicarCifradoClasico(cifrado, algoritmo, "descifrar", clave)["resultado"] == original


def test_cifradosClasicos_xorIdaYVuelta():
    cifrado = clasicos.aplicarCifradoClasico("mensaje", "xor", "cifrar", "0x2a")["resultado"]
    assert cifrado == bytes(byte ^ 0x2A for byte in b"mensaje").hex()
    assert clasicos.aplicarCifradoClasico(cifrado, "xor", "descifrar", "2a")["resultado"] == "mensaje"
    assert clasicos.aplicarCifradoClasico("hola", "xor", "cifrar", "clave")["resultado"] == clasicos.xorBytes(b"hola", b"clave").hex()


def test_cifradosClasicos_fuerzaBrutaCesar():
    cifrado = clasicos.cesar("esto es un mensaje secreto de prueba", 7)
    mejor = clasicos.aplicarCifradoClasico(cifrado, "cesar", "fuerza-bruta")["candidatos"][0]
    assert mejor["clave"] == 7
    assert mejor["texto"] == "esto es un mensaje secreto de prueba"


def test_cifradosClasicos_fuerzaBrutaXor():
    cifrado = clasicos.xorBytes(b"el ataque empieza al amanecer", b"\x5a").hex()
    mejor = clasicos.aplicarCifradoClasico(cifrado, "xor", "fuerza-bruta")["candidatos"][0]
    assert mejor["clave"] == "0x5a"


@pytest.mark.parametrize("texto, algoritmo, accion, clave", [
    ("", "cesar", "cifrar", "3"), ("a", "enigma", "cifrar", ""), ("a", "cesar", "romper", ""),
    ("a", "cesar", "cifrar", "tres"), ("a", "vigenere", "cifrar", "123"), ("a", "vigenere", "fuerza-bruta", ""),
    ("zz", "xor", "descifrar", "0x01"), ("a", "xor", "cifrar", " "),
])
def test_cifradosClasicos_invalidos(texto, algoritmo, accion, clave):
    with pytest.raises(ValueError):
        clasicos.aplicarCifradoClasico(texto, algoritmo, accion, clave)


def test_cifradosClasicos_textoDemasiadoLargo():
    with pytest.raises(ValueError, match="supera"):
        clasicos.aplicarCifradoClasico("a" * (clasicos.MAX_CARACTERES_CLASICO + 1), "rot13")
