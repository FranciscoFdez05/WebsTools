"""Lectura de los codigos QR de una imagen subida, dentro del proceso aislado.

Pillow y zbar son bibliotecas nativas que recorren una imagen elegida por quien la sube: un
fallo en cualquiera de las dos dejaria ejecutar codigo en la aplicacion. Por eso
``logic.leerQr`` no llama aqui directamente, sino a traves de ``categories/archivos/sandbox.py``.
"""

import io
import warnings

from PIL import Image
from pyzbar import pyzbar

# por encima, Pillow trata la imagen como bomba de descompresion
MAX_PIXELES_QR = 40_000_000
warnings.filterwarnings("error", category=Image.DecompressionBombWarning)


def leerQr(imagenBytes: bytes) -> dict:
    """Decodifica los codigos QR y de barras de una imagen.

    Args:
        imagenBytes: Contenido de la imagen.

    Returns:
        ``{"encontrados": n, "codigos": [...]}`` con el texto de cada codigo.

    Raises:
        ValueError: Si la imagen esta vacia o no se puede leer.
    """
    if not imagenBytes:
        raise ValueError("El archivo esta vacio")
    # es un global de Pillow: fijado al importar, en el servidor de fork lo pisaria el ultimo
    # modulo cargado. Aqui, justo antes de abrir y en un proceso de un solo uso, no afecta a nadie
    Image.MAX_IMAGE_PIXELS = MAX_PIXELES_QR
    try:
        imagen = Image.open(io.BytesIO(imagenBytes))
        imagen.load()
    except Exception as error:
        raise ValueError(f"No se pudo leer la imagen: {error}")

    codigosEncontrados = pyzbar.decode(imagen)
    codigos = [codigo.data.decode("utf-8", errors="replace") for codigo in codigosEncontrados]
    return {"encontrados": len(codigos), "codigos": codigos}
