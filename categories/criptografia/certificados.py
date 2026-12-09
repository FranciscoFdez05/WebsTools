"""Lectura de certificados X.509 y peticiones de firma (CSR).

``describirCertificado`` es la pieza comun: la usan el decodificador de PEM de esta categoria y
la herramienta OSINT que descarga el certificado de un servidor TLS, para que ambas muestren
exactamente los mismos campos.
"""

import datetime
import re

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import ExtensionOID

MAX_CERTIFICADOS_PEM = 20
# a partir de aqui un certificado se marca como "caduca pronto"
DIAS_AVISO_CADUCIDAD = 30
_BLOQUE_PEM = re.compile(
    r"-----BEGIN (?P<tipo>CERTIFICATE|CERTIFICATE REQUEST|NEW CERTIFICATE REQUEST)-----.+?-----END (?P=tipo)-----",
    re.DOTALL,
)


def describirClavePublica(clave: object) -> dict:
    """Tipo y tamano de una clave publica de cryptography.

    Args:
        clave: Clave publica (RSA, EC, Ed25519, Ed448 o DSA).

    Returns:
        Diccionario con ``tipo`` y ``bits`` (y ``curva`` en las de curva eliptica).
    """
    if isinstance(clave, rsa.RSAPublicKey):
        return {"tipo": "RSA", "bits": clave.key_size}
    if isinstance(clave, ec.EllipticCurvePublicKey):
        return {"tipo": "EC", "bits": clave.curve.key_size, "curva": clave.curve.name}
    if isinstance(clave, ed25519.Ed25519PublicKey):
        return {"tipo": "Ed25519", "bits": 256}
    if isinstance(clave, ed448.Ed448PublicKey):
        return {"tipo": "Ed448", "bits": 456}
    if isinstance(clave, dsa.DSAPublicKey):
        return {"tipo": "DSA", "bits": clave.key_size}
    return {"tipo": type(clave).__name__, "bits": None}


def _extension(certificado: object, oid: x509.ObjectIdentifier) -> object | None:
    try:
        return certificado.extensions.get_extension_for_oid(oid).value
    except x509.ExtensionNotFound:
        return None


def _nombresAlternativos(objeto: object) -> list[str]:
    san = _extension(objeto, ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
    if san is None:
        return []
    return [str(nombre.value) for nombre in san]


def _usosDeClave(certificado: x509.Certificate) -> list[str]:
    uso = _extension(certificado, ExtensionOID.KEY_USAGE)
    if uso is None:
        return []
    atributos = ("digital_signature", "content_commitment", "key_encipherment", "data_encipherment",
                 "key_agreement", "key_cert_sign", "crl_sign")
    usos = [atributo for atributo in atributos if getattr(uso, atributo)]
    if uso.key_agreement:
        # encipher_only y decipher_only solo existen (y solo se pueden leer) con key_agreement
        usos += [atributo for atributo in ("encipher_only", "decipher_only") if getattr(uso, atributo)]
    return usos


def _firmadoPorSiMismo(certificado: x509.Certificate) -> bool:
    if certificado.issuer != certificado.subject:
        return False
    try:
        certificado.verify_directly_issued_by(certificado)
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


def describirCertificado(certificado: x509.Certificate, ahora: datetime.datetime | None = None) -> dict:
    """Campos relevantes de un certificado X.509.

    Args:
        certificado: Certificado ya cargado.
        ahora: Momento de referencia para la caducidad (UTC); por defecto, el actual.

    Returns:
        Sujeto, emisor, validez, dias restantes, nombres alternativos, clave, huellas y usos.
    """
    ahora = ahora or datetime.datetime.now(datetime.timezone.utc)
    desde = certificado.not_valid_before_utc
    hasta = certificado.not_valid_after_utc
    restricciones = _extension(certificado, ExtensionOID.BASIC_CONSTRAINTS)
    usosExtendidos = _extension(certificado, ExtensionOID.EXTENDED_KEY_USAGE)
    diasRestantes = (hasta - ahora).days
    return {
        "sujeto": certificado.subject.rfc4514_string(),
        "emisor": certificado.issuer.rfc4514_string(),
        "numeroSerie": format(certificado.serial_number, "X"),
        "validoDesde": desde.isoformat(),
        "validoHasta": hasta.isoformat(),
        "diasRestantes": diasRestantes,
        "caducado": ahora > hasta,
        "aunNoValido": ahora < desde,
        "caducaPronto": 0 <= diasRestantes <= DIAS_AVISO_CADUCIDAD,
        "nombresAlternativos": _nombresAlternativos(certificado),
        "clavePublica": describirClavePublica(certificado.public_key()),
        "algoritmoFirma": getattr(certificado.signature_algorithm_oid, "_name", None) or certificado.signature_algorithm_oid.dotted_string,
        "esCa": bool(restricciones and restricciones.ca),
        "autofirmado": _firmadoPorSiMismo(certificado),
        "usosClave": _usosDeClave(certificado),
        "usosExtendidos": [getattr(uso, "_name", None) or uso.dotted_string for uso in usosExtendidos] if usosExtendidos else [],
        "huellaSha256": certificado.fingerprint(hashes.SHA256()).hex(":").upper(),
        "huellaSha1": certificado.fingerprint(hashes.SHA1()).hex(":").upper(),
    }


def _describirCsr(peticion: x509.CertificateSigningRequest) -> dict:
    return {
        "sujeto": peticion.subject.rfc4514_string(),
        "nombresAlternativos": _nombresAlternativos(peticion),
        "clavePublica": describirClavePublica(peticion.public_key()),
        "algoritmoFirma": getattr(peticion.signature_algorithm_oid, "_name", None) or peticion.signature_algorithm_oid.dotted_string,
        "firmaValida": peticion.is_signature_valid,
    }


def decodificarPem(texto: str) -> dict:
    """Decodifica uno o varios certificados o CSR en formato PEM.

    Una cadena completa (fullchain.pem) se lee entera, en el orden en que viene.

    Args:
        texto: Uno o varios bloques PEM.

    Returns:
        Lista de elementos con su tipo (certificado o csr) y sus campos.

    Raises:
        ValueError: Si no hay ningun bloque PEM valido o hay demasiados.
    """
    bloques = list(_BLOQUE_PEM.finditer(texto or ""))
    if not bloques:
        raise ValueError("No se encontro ningun bloque PEM (-----BEGIN CERTIFICATE----- o CERTIFICATE REQUEST)")
    if len(bloques) > MAX_CERTIFICADOS_PEM:
        raise ValueError(f"Maximo {MAX_CERTIFICADOS_PEM} bloques PEM")
    elementos = []
    for numero, bloque in enumerate(bloques, start=1):
        datos = bloque.group(0).encode("ascii", errors="replace")
        try:
            if bloque.group("tipo") == "CERTIFICATE":
                elementos.append({"tipo": "certificado", **describirCertificado(x509.load_pem_x509_certificate(datos))})
            else:
                elementos.append({"tipo": "csr", **_describirCsr(x509.load_pem_x509_csr(datos))})
        except ValueError as error:
            raise ValueError(f"El bloque PEM {numero} no es valido: {error}")
    return {"total": len(elementos), "elementos": elementos}


def certificadoAPem(certificado: x509.Certificate) -> str:
    """El certificado en PEM, para mostrarlo o descargarlo."""
    return certificado.public_bytes(serialization.Encoding.PEM).decode("ascii")
