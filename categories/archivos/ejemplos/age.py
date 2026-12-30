# Uso: pip install pyrage
# CONTRASENA=... python descifrar.py archivo.age salida
import os
import sys

from pyrage import passphrase

with open(sys.argv[1], "rb") as archivo:
    claro = passphrase.decrypt(archivo.read(), os.environ["CONTRASENA"])
with open(sys.argv[2], "wb") as archivo:
    archivo.write(claro)
