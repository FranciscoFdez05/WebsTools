"""Analisis de macros de documentos de Office (Word, Excel, PowerPoint).

Las macros son la via clasica de entrada de malware por correo. olevba (de oletools) extrae el
codigo VBA y las macros XLM de Excel 4.0 y senala lo peligroso: ejecucion automatica al abrir,
llamadas a shell, descargas, ofuscacion e indicadores como URLs o IPs.

El codigo de ``macros_proceso.py`` corre en el proceso aislado de ``sandbox.py``, con su propio plazo,
porque el documento lo ha preparado el atacante para romper al programa que lo lea.
"""

import os
import subprocess

from . import sandbox

PLAZO_MACROS_SEGUNDOS = 30
_CARACTERES_NOMBRE_SEGURO = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")


def _nombreSeguro(nombre: str) -> str:
    """Solo el nombre base con caracteres inocuos: olevba lo usa para deducir el formato."""
    base = os.path.basename((nombre or "").replace("\\", "/"))
    limpio = "".join(caracter if caracter in _CARACTERES_NOMBRE_SEGURO else "_" for caracter in base)[-100:]
    return limpio.lstrip("-.") or "documento"


def _valorarRiesgo(resultado: dict) -> tuple[str, list[str]]:
    tipos = {indicador["tipo"] for indicador in resultado["indicadores"]}
    autoejecucion = [indicador["palabra"] for indicador in resultado["indicadores"] if indicador["tipo"] == "AutoExec"]
    sospechosas = [indicador["palabra"] for indicador in resultado["indicadores"] if indicador["tipo"] == "Suspicious"]
    avisos = []
    if autoejecucion:
        avisos.append(f"Se ejecuta sola al abrir o cerrar el documento ({', '.join(autoejecucion[:5])})")
    if sospechosas:
        avisos.append(f"Usa funciones peligrosas ({', '.join(sospechosas[:8])})")
    if "IOC" in tipos:
        avisos.append("Contiene URLs, IPs o nombres de ejecutables")
    if tipos & {"Hex String", "Base64 String", "Dridex String", "VBA string"}:
        avisos.append("Contiene cadenas codificadas u ofuscadas")
    if resultado["tieneMacrosXlm"]:
        avisos.append("Tiene macros XLM de Excel 4.0, muy usadas por el malware actual")
    if autoejecucion and sospechosas or resultado["tieneMacrosXlm"]:
        return "alto", avisos
    if resultado["tieneMacrosVba"]:
        return "medio" if sospechosas or autoejecucion else "bajo", avisos
    return "ninguno", avisos


def analizarMacros(datos: bytes, nombre: str = "") -> dict:
    """Extrae y valora las macros de un documento de Office.

    Args:
        datos: Bytes del documento (.doc, .docm, .xls, .xlsm, .ppt, .pptm, RTF, XML de Office 2003...).
        nombre: Nombre original, para deducir el formato.

    Returns:
        Riesgo (ninguno, bajo, medio, alto), avisos, modulos con su codigo e indicadores.

    Raises:
        ValueError: Si el archivo esta vacio, no es un documento de Office o el analisis
            supera el plazo.
    """
    if not datos:
        raise ValueError("El archivo esta vacio")
    try:
        resultado = sandbox.solicitar("extraerMacros", datos, _nombreSeguro(nombre), plazoSegundos=PLAZO_MACROS_SEGUNDOS)
    except subprocess.TimeoutExpired:
        raise ValueError(f"El analisis supero el plazo de {PLAZO_MACROS_SEGUNDOS} s: el documento puede estar manipulado para bloquear analizadores")
    riesgo, avisos = _valorarRiesgo(resultado)
    return {"riesgo": riesgo, "avisos": avisos, **resultado}
