"""Formato age v1 con contrasena (https://age-encryption.org/v1).

Cabecera de texto con la clave del archivo envuelta con scrypt, y cuerpo en bloques de 64 KB
con ChaCha20-Poly1305.
"""

import base64
import binascii
import hmac
import os
import re

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .cifrado_comun import ERROR_CONTRASENA

FIRMA = b"age-encryption.org/v1\n"
FIRMA_ARMADURA = b"-----BEGIN AGE ENCRYPTED FILE-----"
FIN_ARMADURA = b"-----END AGE ENCRYPTED FILE-----"
ETIQUETA_SCRYPT = b"age-encryption.org/v1/scrypt"
# 128 MB por intento, como el formato propio
LOG_N = 17
# 1 GB: lo que cabe en el proceso aislado
MAX_LOG_N = 20
TAMANO_CLAVE_ARCHIVO = 16
TAMANO_SAL = 16
TAMANO_BLOQUE = 64 * 1024
TAMANO_ETIQUETA = 16
# version, una unica estrofa scrypt y el MAC; con contrasena la especificacion no admite mas
_CABECERA = re.compile(
    rb"age-encryption\.org/v1\n-> scrypt ([A-Za-z0-9+/]{22}) ([1-9][0-9]?)\n([A-Za-z0-9+/]{43})\n---( ([A-Za-z0-9+/]{43})\n)"
)


def _aBase64(datos: bytes) -> bytes:
    return base64.b64encode(datos).rstrip(b"=")


def _deBase64(texto: bytes) -> bytes:
    return base64.b64decode(texto + b"=" * (-len(texto) % 4))


def _hkdf(clave: bytes, sal: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, sal, info).derive(clave)


def _claveDeEnvoltura(contrasena: bytes, sal: bytes, logN: int) -> ChaCha20Poly1305:
    return ChaCha20Poly1305(Scrypt(ETIQUETA_SCRYPT + sal, 32, 2**logN, 8, 1).derive(contrasena))


def _macCabecera(claveArchivo: bytes, cabecera: bytes) -> bytes:
    return hmac.digest(_hkdf(claveArchivo, b"", b"header"), cabecera, "sha256")


def _nonceBloque(numero: int, ultimo: bool) -> bytes:
    return numero.to_bytes(11, "big") + bytes([ultimo])


def cifrar(datos: bytes, contrasena: bytes) -> bytes:
    """Cifra como ``age -p``."""
    claveArchivo, sal, nonce = os.urandom(TAMANO_CLAVE_ARCHIVO), os.urandom(TAMANO_SAL), os.urandom(16)
    envuelta = _claveDeEnvoltura(contrasena, sal, LOG_N).encrypt(bytes(12), claveArchivo, None)
    cabecera = FIRMA + b"-> scrypt %s %d\n%s\n---" % (_aBase64(sal), LOG_N, _aBase64(envuelta))
    partes = [cabecera, b" ", _aBase64(_macCabecera(claveArchivo, cabecera)), b"\n", nonce]
    cifrador = ChaCha20Poly1305(_hkdf(claveArchivo, nonce, b"payload"))
    for numero, inicio in enumerate(range(0, len(datos) or 1, TAMANO_BLOQUE)):
        ultimo = inicio + TAMANO_BLOQUE >= len(datos)
        partes.append(cifrador.encrypt(_nonceBloque(numero, ultimo), datos[inicio:inicio + TAMANO_BLOQUE], None))
    return b"".join(partes)


def _quitarArmadura(archivo: bytes) -> bytes:
    cuerpo, fin, _ = archivo[len(FIRMA_ARMADURA):].partition(FIN_ARMADURA)
    try:
        if not fin:
            raise binascii.Error("sin linea final")
        return base64.b64decode(b"".join(cuerpo.split()), validate=True)
    except binascii.Error as error:
        raise ValueError("El Base64 del archivo age esta danado") from error


def descifrar(archivo: bytes, contrasena: bytes) -> bytes:
    """Descifra un archivo age protegido con contrasena, binario o con armadura de texto.

    Raises:
        ValueError: Si se cifro para una clave publica, la contrasena no es correcta o esta danado.
    """
    if archivo.startswith(FIRMA_ARMADURA):
        archivo = _quitarArmadura(archivo)
    cabecera = _CABECERA.match(archivo)
    if cabecera is None:
        raise ValueError("El archivo age no esta protegido con contrasena (se cifro para una clave publica) o esta danado")
    logN = int(cabecera[2])
    if logN > MAX_LOG_N:
        raise ValueError(f"El archivo age exige demasiada memoria (scrypt 2^{logN}); el maximo es 2^{MAX_LOG_N}")
    try:
        claveArchivo = _claveDeEnvoltura(contrasena, _deBase64(cabecera[1]), logN).decrypt(bytes(12), _deBase64(cabecera[3]), None)
        if not hmac.compare_digest(_macCabecera(claveArchivo, archivo[:cabecera.start(4)]), _deBase64(cabecera[5])):
            raise ValueError(ERROR_CONTRASENA)
        return _descifrarCuerpo(claveArchivo, archivo[cabecera.end():])
    except InvalidTag as error:
        raise ValueError(ERROR_CONTRASENA) from error


def _descifrarCuerpo(claveArchivo: bytes, cuerpo: bytes) -> bytes:
    if len(cuerpo) < 16 + TAMANO_ETIQUETA:
        raise ValueError("El archivo cifrado esta incompleto")
    descifrador = ChaCha20Poly1305(_hkdf(claveArchivo, cuerpo[:16], b"payload"))
    tamanoCifrado = TAMANO_BLOQUE + TAMANO_ETIQUETA
    partes = []
    for numero, inicio in enumerate(range(16, len(cuerpo), tamanoCifrado)):
        ultimo = inicio + tamanoCifrado >= len(cuerpo)
        partes.append(descifrador.decrypt(_nonceBloque(numero, ultimo), cuerpo[inicio:inicio + tamanoCifrado], None))
    # un ultimo bloque vacio solo es valido si el archivo entero esta vacio
    if len(partes) > 1 and not partes[-1]:
        raise ValueError("El archivo cifrado esta danado")
    return b"".join(partes)
