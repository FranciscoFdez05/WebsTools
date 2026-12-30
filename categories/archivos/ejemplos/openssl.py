# Uso: CONTRASENA=... python descifrar.py archivo.enc salida
import os
import sys

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

BYTES_CLAVE = @BYTES_CLAVE@
ITERACIONES = @ITERACIONES@

with open(sys.argv[1], "rb") as archivo:
    datos = archivo.read()
if datos[:8] != b"Salted__":
    sys.exit("No es un archivo de openssl enc")

material = PBKDF2HMAC(hashes.SHA256(), BYTES_CLAVE + 16, datos[8:16], ITERACIONES).derive(os.environ["CONTRASENA"].encode())
descifrador = Cipher(algorithms.AES(material[:BYTES_CLAVE]), modes.CBC(material[BYTES_CLAVE:])).decryptor()
relleno = padding.PKCS7(128).unpadder()
claro = relleno.update(descifrador.update(datos[16:]) + descifrador.finalize()) + relleno.finalize()

with open(sys.argv[2], "wb") as archivo:
    archivo.write(claro)
