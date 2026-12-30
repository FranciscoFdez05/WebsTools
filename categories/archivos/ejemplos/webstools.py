# Uso: CONTRASENA=... python descifrar.py archivo.cifrado salida
import os
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

with open(sys.argv[1], "rb") as archivo:
    datos = archivo.read()
# firma (4) | version (1) | sal (16) | nonce (12) | cuerpo
if datos[:5] != b"WTSC\x01":
    sys.exit("No es un archivo .cifrado de WebsTools")

clave = Scrypt(salt=datos[5:21], length=32, n=2**17, r=8, p=1).derive(os.environ["CONTRASENA"].encode())
cuerpo = AESGCM(clave).decrypt(datos[21:33], datos[33:], datos[:33])

# el cuerpo empieza por el nombre original: longitud (2) y texto UTF-8
inicio = 2 + int.from_bytes(cuerpo[:2], "big")
print("Nombre original:", ascii(cuerpo[2:inicio].decode()))
with open(sys.argv[2], "wb") as archivo:
    archivo.write(cuerpo[inicio:])
