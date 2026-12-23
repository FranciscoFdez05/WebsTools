"""Escaneo de un archivo con reglas YARA, incluidas o del usuario.

Corre en el proceso aislado de ``sandbox.py``: el archivo es hostil y las reglas, que pega el
usuario, se compilan con una biblioteca en C. Las reglas no pueden incluir otros archivos.

``yara-python`` se importa sin exigirla: "Traer cambios ahora" no instala paquetes, y si falta
solo debe dejar de funcionar esta herramienta y no la categoria entera.
"""

from pathlib import Path

try:
    import yara
except ImportError:
    yara = None

RUTA_REGLAS_INCLUIDAS = Path(__file__).resolve().parent / "reglas_yara.yar"
# se lee al importar el modulo: encerrado, el proceso ya no debe depender del disco
REGLAS_INCLUIDAS = RUTA_REGLAS_INCLUIDAS.read_text(encoding="utf-8")

# por debajo del plazo del sandbox, para poder responder con un mensaje propio
PLAZO_ESCANEO_SEGUNDOS = 30
MAX_CARACTERES_REGLAS = 5_000_000
MAX_REGLAS_MOSTRADAS = 100
MAX_CADENAS_POR_REGLA = 20
MAX_BYTES_CADENA = 60
# variables que usan las colecciones publicas (Neo23x0, YARA-Forge): sin definirlas no compilan
VARIABLES_EXTERNAS = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}


def _textoCadena(datos: bytes) -> str:
    recorte = datos[:MAX_BYTES_CADENA]
    # las cadenas "wide" (UTF-16) se leen mejor sin los ceros intercalados
    if len(recorte) > 3 and not any(recorte[1::2]):
        recorte = recorte[::2]
    if all(32 <= byte < 127 for byte in recorte):
        texto = recorte.decode("ascii")
    else:
        texto = recorte.hex(" ")
    return texto + ("..." if len(datos) > MAX_BYTES_CADENA else "")


def _filasCadenas(coincidencia: "yara.Match") -> list[dict]:
    filas = []
    for cadena in coincidencia.strings:
        for instancia in cadena.instances:
            if len(filas) >= MAX_CADENAS_POR_REGLA:
                return filas
            filas.append({"regla": coincidencia.rule, "cadena": cadena.identifier, "desplazamiento": f"0x{instancia.offset:x}", "contenido": _textoCadena(instancia.matched_data)})
    return filas


def _compilar(reglasUsuario: str, usarIncluidas: bool) -> "yara.Rules":
    fuentes = {}
    if usarIncluidas:
        fuentes["incluidas"] = REGLAS_INCLUIDAS
    if reglasUsuario.strip():
        # espacio de nombres propio: una regla con el mismo nombre que una incluida no choca
        fuentes["propias"] = reglasUsuario
    if not fuentes:
        raise ValueError("Pega o sube alguna regla, o activa las reglas incluidas")
    try:
        return yara.compile(sources=fuentes, includes=False, externals=VARIABLES_EXTERNAS)
    except yara.Error as error:
        raise ValueError(f"Las reglas no compilan: {str(error)[:500]}") from error


def escanear(fileBytes: bytes, nombre: str, reglasUsuario: str, usarIncluidas: bool) -> dict:
    """Busca en un archivo las reglas YARA incluidas, las del usuario o ambas.

    Args:
        fileBytes: Contenido del archivo.
        nombre: Nombre original, disponible en las reglas como ``filename``.
        reglasUsuario: Texto con reglas YARA; puede estar vacio.
        usarIncluidas: Si se aplican tambien las reglas que trae WebsTools.

    Returns:
        Cuantas reglas se han aplicado y, de cada una que coincide, sus metadatos y las
        cadenas encontradas con su posicion.

    Raises:
        ValueError: Si el archivo esta vacio, no hay reglas, no compilan o el escaneo se pasa
            del plazo.
    """
    if yara is None:
        raise ValueError("Falta la biblioteca yara-python: haz una actualizacion completa de WebsTools para instalarla")
    if not fileBytes:
        raise ValueError("El archivo esta vacio")
    if len(reglasUsuario) > MAX_CARACTERES_REGLAS:
        raise ValueError(f"Las reglas superan el maximo de {MAX_CARACTERES_REGLAS} caracteres")
    reglas = _compilar(reglasUsuario, usarIncluidas)
    extension = f".{nombre.rsplit('.', 1)[1]}" if "." in nombre else ""
    try:
        coincidencias = reglas.match(
            data=fileBytes, timeout=PLAZO_ESCANEO_SEGUNDOS, externals={**VARIABLES_EXTERNAS, "filename": nombre, "extension": extension},
        )
    except yara.TimeoutError as error:
        raise ValueError(f"El escaneo supero el plazo de {PLAZO_ESCANEO_SEGUNDOS} s: prueba con menos reglas o reglas mas concretas") from error
    except yara.Error as error:
        raise ValueError(f"No se pudo escanear: {str(error)[:300]}") from error

    # tres tablas y no una con otras dentro: anidadas no caben en el panel de resultados
    detalles, cadenas, metadatosReglas = [], [], []
    for coincidencia in coincidencias[:MAX_REGLAS_MOSTRADAS]:
        metadatos = {str(clave): str(valor)[:300] for clave, valor in coincidencia.meta.items()}
        detalles.append({
            "regla": coincidencia.rule,
            "origen": coincidencia.namespace,
            "descripcion": metadatos.pop("descripcion", None) or metadatos.pop("description", None),
            "gravedad": metadatos.pop("gravedad", None) or metadatos.pop("severity", None),
            "etiquetas": ", ".join(coincidencia.tags),
        })
        cadenas += _filasCadenas(coincidencia)
        metadatosReglas += [{"regla": coincidencia.rule, "dato": clave, "valor": valor} for clave, valor in metadatos.items()]
    resultado = {
        "coincide": bool(coincidencias),
        "reglasAplicadas": sum(1 for _ in reglas),
        "reglasQueCoinciden": len(coincidencias),
        "coincidencias": detalles,
        "cadenasEncontradas": cadenas,
        "nota": "Una coincidencia es un indicio y no una prueba. Que no haya ninguna solo dice que estas reglas no reconocen el archivo.",
    }
    return resultado | {"metadatosDeLasReglas": metadatosReglas} if metadatosReglas else resultado
