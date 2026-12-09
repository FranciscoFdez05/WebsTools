"""Genera la base de fabricantes por MAC (OUI) que usa la herramienta "Fabricante por MAC".

Descarga los registros publicos del IEEE (MA-L, MA-M y MA-S) y los reduce a un fichero de
texto con una linea por prefijo: ``PREFIJO<TAB>FABRICANTE``. El prefijo va en hexadecimal en
mayusculas y sin separadores, con 6 (MA-L), 7 (MA-M) o 9 (MA-S) digitos; la herramienta busca
siempre el prefijo mas largo que coincide, porque un bloque MA-M o MA-S se asigna dentro de un
MA-L que el IEEE marca como "IEEE Registration Authority".

La base va embebida en el repositorio para que la herramienta funcione sin conexion; este
script solo se ejecuta para refrescarla de vez en cuando.

Solo biblioteca estandar.

Uso: python tools/generar_oui.py [ruta_de_salida]
"""

import csv
import io
import logging
import sys
import urllib.request
from pathlib import Path

logger = logging.getLogger(__name__)

REGISTROS_IEEE = (
    "https://standards-oui.ieee.org/oui/oui.csv",
    "https://standards-oui.ieee.org/oui28/mam.csv",
    "https://standards-oui.ieee.org/oui36/oui36.csv",
)
SALIDA_POR_DEFECTO = Path(__file__).resolve().parent.parent / "categories" / "redes" / "oui.txt"
TIMEOUT_SEGUNDOS = 60
# el IEEE responde 418 a los clientes sin User-Agent de navegador
USER_AGENT = "Mozilla/5.0 (compatible; generador-oui)"
MAX_LONGITUD_FABRICANTE = 80


def descargarCsv(url: str) -> str:
    """Descarga uno de los CSV del IEEE.

    Args:
        url: Direccion del registro.

    Returns:
        El contenido del CSV como texto.

    Raises:
        OSError: Si la descarga falla.
    """
    peticion = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(peticion, timeout=TIMEOUT_SEGUNDOS) as respuesta:
        return respuesta.read().decode("utf-8", errors="replace")


def parsearRegistro(texto: str) -> dict[str, str]:
    """Extrae prefijo y fabricante de un CSV del IEEE.

    Args:
        texto: CSV con las columnas Registry, Assignment y Organization Name.

    Returns:
        Diccionario prefijo hexadecimal -> nombre del fabricante.
    """
    prefijos = {}
    for fila in csv.DictReader(io.StringIO(texto)):
        prefijo = (fila.get("Assignment") or "").strip().upper()
        fabricante = " ".join((fila.get("Organization Name") or "").split())
        if prefijo and fabricante and all(caracter in "0123456789ABCDEF" for caracter in prefijo):
            # tabuladores y saltos romperian el formato de una linea por prefijo
            prefijos[prefijo] = fabricante.replace("\t", " ")[:MAX_LONGITUD_FABRICANTE]
    return prefijos


def generar(salida: Path) -> int:
    """Descarga los tres registros y escribe la base compacta.

    Args:
        salida: Fichero de destino.

    Returns:
        Numero de prefijos escritos.
    """
    prefijos = {}
    for url in REGISTROS_IEEE:
        logger.info("Descargando %s", url)
        prefijos.update(parsearRegistro(descargarCsv(url)))
    lineas = [f"{prefijo}\t{fabricante}" for prefijo, fabricante in sorted(prefijos.items())]
    salida.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    return len(lineas)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    destino = Path(sys.argv[1]) if len(sys.argv) > 1 else SALIDA_POR_DEFECTO
    total = generar(destino)
    logger.info("%s prefijos escritos en %s", total, destino)
