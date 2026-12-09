"""Proceso aislado que analiza las macros de un documento de Office con olevba (oletools).

Un documento malicioso esta hecho para romper a quien lo lee, y olevba recorre estructuras OLE
y XML que vienen del atacante. Por eso no se analiza dentro de la aplicacion: ``macros.py``
lanza este script, le pasa el archivo por la entrada estandar y lo mata si se pasa del plazo.

Entrada: los bytes del documento por stdin y su nombre como unico argumento (olevba lo usa
para elegir el formato). Salida: un JSON por stdout con el resultado o con ``error``.
"""

import json
import re
import sys
import warnings

MAX_CARACTERES_CODIGO = 20_000
MAX_MODULOS = 50
MAX_MEMORIA_BYTES = 1024 * 1024 * 1024
# codigo VBA suelto (un .bas o lo que exporta el editor de macros): alguna cabecera o funcion
_PARECE_VBA = re.compile(rb"(?im)^[ \t]*(?:Attribute VB_|(?:Private |Public )?(?:Sub|Function)[ \t]+\w)")


def _limitarMemoria() -> None:
    try:
        import resource
    except ImportError:
        return
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORIA_BYTES, MAX_MEMORIA_BYTES))


def analizar(datos: bytes, nombre: str) -> dict:
    """Extrae las macros VBA y XLM y clasifica sus indicadores.

    Args:
        datos: Bytes del documento.
        nombre: Nombre del archivo (olevba deduce el formato por extension y contenido).

    Returns:
        Si tiene macros, los modulos con su codigo (recortado) y los indicadores por tipo.

    Raises:
        ValueError: Si olevba no reconoce el formato.
    """
    # pyparsing avisa de API obsoleta en oletools 0.60; no aporta nada al resultado
    warnings.simplefilter("ignore")
    from oletools.olevba import VBA_Parser

    try:
        analizador = VBA_Parser(nombre or "documento", data=datos)
    except Exception as error:
        # olevba lanza FileOpenError, TypeError o errores de olefile segun el formato: todos
        # significan que no es un documento que sepa leer
        raise ValueError(f"No es un documento de Office reconocible: {error}")
    try:
        # olevba trata como "texto VBA" cualquier archivo que no reconoce: sin esto una imagen
        # o un PDF saldrian como documentos con macros
        if analizador.type == "Text" and not _PARECE_VBA.search(datos):
            raise ValueError("No es un documento de Office ni codigo VBA")
        tieneVba = analizador.detect_vba_macros()
        tieneXlm = bool(getattr(analizador, "detect_xlm_macros", lambda: False)())
        modulos = []
        if tieneVba:
            for _, ruta, nombreVba, codigo in analizador.extract_macros():
                if len(modulos) >= MAX_MODULOS:
                    break
                texto = codigo if isinstance(codigo, str) else codigo.decode("latin-1", errors="replace")
                modulos.append({"flujo": ruta, "modulo": nombreVba, "lineas": texto.count("\n") + 1, "codigo": texto[:MAX_CARACTERES_CODIGO]})
        indicadores = []
        if tieneVba or tieneXlm:
            for tipo, palabra, descripcion in analizador.analyze_macros():
                indicadores.append({"tipo": tipo, "palabra": str(palabra)[:200], "descripcion": str(descripcion)[:300]})
        return {
            "formato": analizador.type,
            "tieneMacrosVba": bool(tieneVba),
            "tieneMacrosXlm": tieneXlm,
            "modulos": modulos,
            "indicadores": indicadores,
        }
    finally:
        analizador.close()


def main() -> None:
    _limitarMemoria()
    nombre = sys.argv[1] if len(sys.argv) > 1 else "documento"
    try:
        respuesta = analizar(sys.stdin.buffer.read(), nombre)
    except ValueError as error:
        respuesta = {"error": str(error)}
    except MemoryError:
        respuesta = {"error": "El documento necesita demasiada memoria para analizarlo"}
    sys.stdout.write(json.dumps(respuesta))


if __name__ == "__main__":
    main()
