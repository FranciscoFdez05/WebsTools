"""Codigo para descifrar desde otros lenguajes los archivos de Cifrar / Descifrar Archivo.

Cada ejemplo es un archivo de ``ejemplos/`` llamado ``<formato>.<extension>``; las marcas
``@NOMBRE@`` se sustituyen por los parametros elegidos.
"""

from pathlib import Path
from typing import NamedTuple

from .cifrado_comun import (
    FORMATO_AGE,
    FORMATO_OPENPGP,
    FORMATO_OPENSSL_128,
    FORMATO_OPENSSL_256,
    FORMATO_WEBSTOOLS,
    FORMATO_ZIP,
    ITERACIONES_OPENSSL,
    validarFormato,
    validarIteraciones,
)

CARPETA_EJEMPLOS = Path(__file__).resolve().parent / "ejemplos"
PYTHON, NODE, PHP, JAVA, CSHARP, GO, RUBY, TERMINAL = "Python", "Node.js", "PHP", "Java", "C#", "Go", "Ruby", "Terminal"
EXTENSIONES = {PYTHON: "py", NODE: "js", PHP: "php", JAVA: "java", CSHARP: "cs", GO: "go", RUBY: "rb", TERMINAL: "txt"}
LENGUAJES = tuple(EXTENSIONES)
SIN_DEPENDENCIAS = "Ninguno: usa la biblioteca estandar"
_OPENSSL = {
    PYTHON: "pip install cryptography",
    NODE: SIN_DEPENDENCIAS,
    PHP: "Extension openssl de PHP",
    JAVA: "Java 11 o superior, sin bibliotecas",
    CSHARP: ".NET 10 o superior, sin bibliotecas",
    GO: "Go 1.24 o superior, sin bibliotecas",
    RUBY: SIN_DEPENDENCIAS,
    TERMINAL: "OpenSSL 1.1.1 o superior",
}
_CONTRASENA_PROGRAMA = 'En la variable de entorno CONTRASENA. En PowerShell: $env:CONTRASENA = "..."'
_CONTRASENA_TERMINAL = "La pide el programa al ejecutarlo"
_NOTA_OPENSSL = "Este formato no detecta si alguien modifica el archivo. Si necesitas esa garantia, usa otro."


class _Coleccion(NamedTuple):
    prefijo: str
    # lenguaje -> lo que hay que instalar
    requisitos: dict[str, str]
    nota: str


_EJEMPLOS = {
    FORMATO_WEBSTOOLS: _Coleccion("webstools", {
        PYTHON: "pip install cryptography",
        NODE: SIN_DEPENDENCIAS,
        GO: "go get golang.org/x/crypto/scrypt",
        RUBY: SIN_DEPENDENCIAS,
    }, "El nombre original va cifrado dentro del archivo. No lo uses como ruta de destino sin comprobarlo."),
    FORMATO_OPENPGP: _Coleccion("openpgp", {
        NODE: "npm install openpgp",
        GO: "go get github.com/ProtonMail/go-crypto/openpgp",
        TERMINAL: "GnuPG 2; con ventanas, Kleopatra (Gpg4win) o GPG Suite",
    }, "El archivo guarda el nombre original, que gpg solo usa si se le pide."),
    FORMATO_AGE: _Coleccion("age", {
        PYTHON: "pip install pyrage",
        NODE: "npm install age-encryption",
        GO: "go get filippo.io/age",
        TERMINAL: "age 1.0 o superior, o rage",
    }, "age no guarda el nombre original del archivo."),
    FORMATO_ZIP: _Coleccion("zip", {
        PYTHON: "pip install pyzipper",
        PHP: "Extension zip de PHP (libzip 1.2 o superior)",
        TERMINAL: "7-Zip; con ventanas, tambien WinRAR, WinZip o Keka",
    }, "El Explorador de Windows y el comando unzip no abren ZIP con AES. El nombre del archivo queda a la vista."),
    FORMATO_OPENSSL_256: _Coleccion("openssl", _OPENSSL, _NOTA_OPENSSL),
    FORMATO_OPENSSL_128: _Coleccion("openssl", _OPENSSL, _NOTA_OPENSSL),
}


def obtenerEjemplo(formato: str, lenguaje: str, iteraciones: int | str = ITERACIONES_OPENSSL) -> dict[str, str]:
    """Codigo listo para usar que descifra un formato.

    Args:
        formato: Uno de ``cifrado_comun.FORMATOS``.
        lenguaje: Uno de ``LENGUAJES``.
        iteraciones: Iteraciones de PBKDF2; solo aparecen en los ejemplos de OpenSSL.

    Returns:
        El formato, el lenguaje, lo que hay que instalar, por donde se da la contrasena, el
        codigo y una nota.

    Raises:
        ValueError: Si el formato no existe, no hay ejemplo en ese lenguaje o las iteraciones no
            son validas.
    """
    coleccion = _EJEMPLOS[validarFormato(formato)]
    if lenguaje not in coleccion.requisitos:
        raise ValueError(f"No hay codigo en ese lenguaje para {formato}. Disponibles: {', '.join(coleccion.requisitos)}")
    codigo = (CARPETA_EJEMPLOS / f"{coleccion.prefijo}.{EXTENSIONES[lenguaje]}").read_text(encoding="utf-8")
    if coleccion.prefijo == "openssl":
        bytesClave = 16 if formato == FORMATO_OPENSSL_128 else 32
        for marca, valor in {"BYTES_CLAVE": bytesClave, "BITS_CLAVE": bytesClave * 8, "ITERACIONES": validarIteraciones(iteraciones)}.items():
            codigo = codigo.replace(f"@{marca}@", str(valor))
    return {
        "formato": formato,
        "lenguaje": lenguaje,
        "requisitos": coleccion.requisitos[lenguaje],
        "contrasena": _CONTRASENA_TERMINAL if lenguaje == TERMINAL else _CONTRASENA_PROGRAMA,
        "codigo": codigo.strip(),
        "nota": coleccion.nota,
    }
