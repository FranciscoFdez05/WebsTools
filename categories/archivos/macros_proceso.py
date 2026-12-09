"""Extraccion de las macros de un documento de Office con olevba (oletools).

Un documento malicioso esta hecho para romper a quien lo lee, y olevba recorre estructuras OLE
y XML que vienen del atacante. Por eso no se analiza dentro de la aplicacion: ``macros.py``
pide ``analizar`` al proceso aislado (ver ``sandbox.py``), que lo mata si se pasa del plazo.
"""

import re
import warnings

MAX_CARACTERES_CODIGO = 20_000
MAX_MODULOS = 50
# codigo VBA suelto (un .bas o lo que exporta el editor de macros): alguna cabecera o funcion
_PARECE_VBA = re.compile(rb"(?im)^[ \t]*(?:Attribute VB_|(?:Private |Public )?(?:Sub|Function)[ \t]+\w)")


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
