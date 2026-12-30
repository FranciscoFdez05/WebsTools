# Uso: pip install pyzipper
# CONTRASENA=... python descifrar.py archivo.zip carpeta
import os
import sys

import pyzipper

with pyzipper.AESZipFile(sys.argv[1]) as comprimido:
    comprimido.extractall(sys.argv[2], pwd=os.environ["CONTRASENA"].encode())
