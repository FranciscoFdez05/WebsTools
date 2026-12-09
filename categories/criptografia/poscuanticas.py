"""Claves poscuanticas: ML-KEM (FIPS 203) para acordar secretos y ML-DSA (FIPS 204) para firmar.

Usa las implementaciones de ``cryptography`` (OpenSSL 3.5 empaquetado en sus ruedas), que son de
tiempo constante y estan auditadas; una implementacion en Python puro no lo seria. Las claves se
serializan en PEM PKCS#8 / SubjectPublicKeyInfo con los OID del NIST, el mismo formato que
``openssl genpkey -algorithm ML-KEM-768``, para que se puedan usar fuera de WebsTools.
"""

import base64
import binascii
import hashlib

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem

# el primero de cada tabla es el que se ofrece por defecto: el nivel 3 del NIST, que es el que
# recomiendan la NSA (CNSA 2.0 pide 1024/87) y la mayoria de guias para uso general
ALGORITMOS_KEM = {
    "ML-KEM-768": (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 3),
    "ML-KEM-1024": (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 5),
}
ALGORITMOS_FIRMA = {
    "ML-DSA-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 3),
    "ML-DSA-44": (mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 2),
    "ML-DSA-87": (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 5),
}
ALGORITMOS_POSCUANTICOS = {**ALGORITMOS_KEM, **ALGORITMOS_FIRMA}
ACCIONES_POSCUANTICAS = ("generar", "encapsular", "desencapsular", "firmar", "verificar")
# limite de FIPS 204 para la cadena de contexto de ML-DSA
MAX_BYTES_CONTEXTO_MLDSA = 255


def _algoritmoDeClave(clave: object, publica: bool) -> str:
    """Nombre del algoritmo poscuantico de una clave ya cargada.

    Raises:
        ValueError: Si la clave no es ML-KEM ni ML-DSA.
    """
    posicion = 1 if publica else 0
    for nombre, clases in ALGORITMOS_POSCUANTICOS.items():
        if isinstance(clave, clases[posicion]):
            return nombre
    raise ValueError("La clave no es ML-KEM ni ML-DSA (para RSA, EC o Ed25519 usa las otras herramientas)")


def _cargarClavePrivada(pem: str, frase: str) -> tuple[object, str]:
    """Carga una clave privada PEM poscuantica, cifrada o no.

    Raises:
        ValueError: Si el PEM no es valido, la frase no cuadra o la clave no es poscuantica.
    """
    if "PRIVATE KEY" not in (pem or ""):
        raise ValueError("Pega la clave privada en PEM (-----BEGIN PRIVATE KEY-----)")
    try:
        clave = serialization.load_pem_private_key(pem.encode("utf-8"), password=frase.encode("utf-8") if frase else None)
    except TypeError:
        # cryptography usa TypeError tanto si falta la frase como si sobra
        if frase:
            raise ValueError("La clave privada no esta cifrada: deja vacia la frase de paso")
        raise ValueError("La clave privada esta cifrada: escribe su frase de paso")
    except (ValueError, UnsupportedAlgorithm) as error:
        raise ValueError(f"Clave privada no valida o frase incorrecta: {error}")
    return clave, _algoritmoDeClave(clave, publica=False)


def _cargarClavePublica(pem: str) -> tuple[object, str]:
    """Carga una clave publica PEM poscuantica.

    Raises:
        ValueError: Si el PEM no es valido o la clave no es poscuantica.
    """
    if "PUBLIC KEY" not in (pem or ""):
        raise ValueError("Pega la clave publica en PEM (-----BEGIN PUBLIC KEY-----)")
    try:
        clave = serialization.load_pem_public_key(pem.encode("utf-8"))
    except (ValueError, UnsupportedAlgorithm) as error:
        raise ValueError(f"Clave publica no valida: {error}")
    return clave, _algoritmoDeClave(clave, publica=True)


def _exigirTipo(algoritmo: str, tabla: dict, uso: str) -> None:
    if algoritmo not in tabla:
        raise ValueError(f"{algoritmo} no sirve para {uso}: usa una clave {' o '.join(tabla)}")


def _decodificarBase64(texto: str, nombre: str) -> bytes:
    limpio = "".join((texto or "").split())
    if not limpio:
        raise ValueError(f"Falta {nombre} en Base64")
    try:
        return base64.b64decode(limpio, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{nombre.capitalize()} no es Base64 valido")


def _contexto(contexto: str) -> bytes | None:
    datos = (contexto or "").encode("utf-8")
    if len(datos) > MAX_BYTES_CONTEXTO_MLDSA:
        raise ValueError(f"El contexto admite como mucho {MAX_BYTES_CONTEXTO_MLDSA} bytes")
    return datos or None


def _huellaPublica(clavePublica: object) -> str:
    """SHA-256 del SubjectPublicKeyInfo en DER, igual que ``openssl pkey -pubout -outform DER | sha256sum``."""
    der = clavePublica.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def generarClavesPoscuanticas(algoritmo: str, frase: str = "") -> dict:
    """Genera un par de claves ML-KEM o ML-DSA en PEM.

    Args:
        algoritmo: Uno de ``ALGORITMOS_POSCUANTICOS``.
        frase: Frase de paso para cifrar la clave privada (opcional).

    Returns:
        Claves privada y publica en PEM, nivel de seguridad del NIST, tamanos y huella.

    Raises:
        ValueError: Si el algoritmo no es valido.

    Example:
        >>> generarClavesPoscuanticas("ML-KEM-768")["nivelNist"]
        3
    """
    if algoritmo not in ALGORITMOS_POSCUANTICOS:
        raise ValueError(f"Algoritmo no valido. Usa uno de: {', '.join(ALGORITMOS_POSCUANTICOS)}")
    clasePrivada, _, nivel = ALGORITMOS_POSCUANTICOS[algoritmo]
    clavePrivada = clasePrivada.generate()
    clavePublica = clavePrivada.public_key()
    cifrado = serialization.BestAvailableEncryption(frase.encode("utf-8")) if frase else serialization.NoEncryption()
    resultado = {
        "algoritmo": algoritmo,
        "uso": "Encapsular un secreto compartido (KEM)" if algoritmo in ALGORITMOS_KEM else "Firma digital",
        "nivelNist": nivel,
        "clavePrivadaPem": clavePrivada.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, cifrado).decode("ascii"),
        "clavePublicaPem": clavePublica.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode("ascii"),
        "bytesClavePublica": len(clavePublica.public_bytes_raw()),
        "huellaSha256": _huellaPublica(clavePublica),
        "cifradaConFrase": bool(frase),
    }
    if not frase:
        resultado["aviso"] = "La clave privada no tiene frase de paso: cualquiera que copie el archivo podra usarla"
    return resultado


def encapsular(clavePublicaPem: str) -> dict:
    """Genera un secreto compartido y lo encapsula con la clave publica ML-KEM del destinatario.

    Raises:
        ValueError: Si la clave no es una publica ML-KEM valida.
    """
    clavePublica, algoritmo = _cargarClavePublica(clavePublicaPem)
    _exigirTipo(algoritmo, ALGORITMOS_KEM, "encapsular")
    secreto, textoCifrado = clavePublica.encapsulate()
    return {
        "algoritmo": algoritmo,
        "secretoCompartidoBase64": base64.b64encode(secreto).decode("ascii"),
        "secretoCompartidoHex": secreto.hex(),
        "textoCifradoBase64": base64.b64encode(textoCifrado).decode("ascii"),
        "nota": "Envia el texto cifrado al dueno de la clave privada; al desencapsularlo obtendra el mismo secreto. "
                "Son 32 bytes: sirven directamente como clave para Cifrar AES-GCM.",
    }


def desencapsular(clavePrivadaPem: str, frase: str, textoCifradoBase64: str) -> dict:
    """Recupera el secreto compartido de un texto cifrado ML-KEM con la clave privada.

    Raises:
        ValueError: Si la clave, la frase o el texto cifrado no son validos.
    """
    clavePrivada, algoritmo = _cargarClavePrivada(clavePrivadaPem, frase)
    _exigirTipo(algoritmo, ALGORITMOS_KEM, "desencapsular")
    textoCifrado = _decodificarBase64(textoCifradoBase64, "el texto cifrado")
    try:
        secreto = clavePrivada.decapsulate(textoCifrado)
    except ValueError as error:
        raise ValueError(f"Texto cifrado no valido para {algoritmo}: {error}")
    return {
        "algoritmo": algoritmo,
        "secretoCompartidoBase64": base64.b64encode(secreto).decode("ascii"),
        "secretoCompartidoHex": secreto.hex(),
        # rechazo implicito de FIPS 203: un texto cifrado ajeno no da error, da otro secreto
        "nota": "ML-KEM no avisa si el texto cifrado se hizo con otra clave o se altero: devuelve un secreto distinto. "
                "Compara el resultado con el del otro extremo.",
    }


def firmar(clavePrivadaPem: str, frase: str, mensaje: str, contexto: str = "") -> dict:
    """Firma un mensaje con una clave privada ML-DSA.

    Raises:
        ValueError: Si la clave, la frase o el contexto no son validos.
    """
    clavePrivada, algoritmo = _cargarClavePrivada(clavePrivadaPem, frase)
    _exigirTipo(algoritmo, ALGORITMOS_FIRMA, "firmar")
    firma = clavePrivada.sign((mensaje or "").encode("utf-8"), _contexto(contexto))
    return {
        "algoritmo": algoritmo,
        "firmaBase64": base64.b64encode(firma).decode("ascii"),
        "bytesFirma": len(firma),
        "huellaSha256": _huellaPublica(clavePrivada.public_key()),
    }


def verificar(clavePublicaPem: str, mensaje: str, firmaBase64: str, contexto: str = "") -> dict:
    """Comprueba una firma ML-DSA con la clave publica del firmante.

    Raises:
        ValueError: Si la clave, la firma o el contexto no son validos.
    """
    clavePublica, algoritmo = _cargarClavePublica(clavePublicaPem)
    _exigirTipo(algoritmo, ALGORITMOS_FIRMA, "verificar firmas")
    firma = _decodificarBase64(firmaBase64, "la firma")
    try:
        clavePublica.verify(firma, (mensaje or "").encode("utf-8"), _contexto(contexto))
    except InvalidSignature:
        return {"algoritmo": algoritmo, "valida": False,
                "nota": "La firma no corresponde a este mensaje, clave y contexto (el contexto debe ser identico al de la firma)"}
    return {"algoritmo": algoritmo, "valida": True}


def gestionarClavesPoscuanticas(accion: str, algoritmo: str = "ML-KEM-768", frase: str = "", clave: str = "",
                                mensaje: str = "", contexto: str = "", datosBase64: str = "") -> dict:
    """Punto de entrada de la herramienta: reparte cada accion a su funcion.

    Args:
        accion: Una de ``ACCIONES_POSCUANTICAS``.
        algoritmo: Algoritmo al generar; en el resto se deduce de la clave.
        frase: Frase de paso de la clave privada (generar, desencapsular, firmar).
        clave: Clave PEM: publica para encapsular y verificar, privada para desencapsular y firmar.
        mensaje: Texto a firmar o verificar.
        contexto: Cadena de contexto ML-DSA (opcional).
        datosBase64: Texto cifrado KEM (desencapsular) o firma (verificar).

    Returns:
        El resultado de la accion.

    Raises:
        ValueError: Si la accion o sus datos no son validos.
    """
    acciones = {
        "generar": lambda: generarClavesPoscuanticas(algoritmo, frase),
        "encapsular": lambda: encapsular(clave),
        "desencapsular": lambda: desencapsular(clave, frase, datosBase64),
        "firmar": lambda: firmar(clave, frase, mensaje, contexto),
        "verificar": lambda: verificar(clave, mensaje, datosBase64, contexto),
    }
    if accion not in acciones:
        raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_POSCUANTICAS)}")
    return acciones[accion]()
