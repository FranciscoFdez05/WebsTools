"""Analisis de macros de documentos de Office (Word, Excel, PowerPoint).

Las macros son la via clasica de entrada de malware por correo. olevba (de oletools) extrae el
codigo VBA y las macros XLM de Excel 4.0 y senala lo peligroso: ejecucion automatica al abrir,
llamadas a shell, descargas, ofuscacion e indicadores como URLs o IPs.

El analisis corre en ``macros_proceso.py``, un proceso aparte con plazo y tope de memoria,
porque el documento lo ha preparado el atacante para romper al programa que lo lea.
"""

import json
import logging
import os
import subprocess
import sys

logger = logging.getLogger(__name__)

RUTA_PROCESO_MACROS = os.path.join(os.path.dirname(__file__), "macros_proceso.py")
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
        # -I aisla el interprete del directorio actual y de las variables PYTHON*; las
        # dependencias del entorno virtual siguen disponibles porque son su site-packages
        proceso = subprocess.run(
            [sys.executable, "-I", RUTA_PROCESO_MACROS, _nombreSeguro(nombre)],
            input=datos, capture_output=True, timeout=PLAZO_MACROS_SEGUNDOS, check=False,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(f"El analisis supero el plazo de {PLAZO_MACROS_SEGUNDOS} s: el documento puede estar manipulado para bloquear analizadores")
    try:
        resultado = json.loads(proceso.stdout.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        logger.error("El analisis de macros termino sin respuesta valida (codigo %s): %s", proceso.returncode, proceso.stderr[-500:])
        raise ValueError("No se pudo analizar el documento (el proceso de analisis termino sin respuesta)")
    if "error" in resultado:
        raise ValueError(resultado["error"])
    riesgo, avisos = _valorarRiesgo(resultado)
    return {"riesgo": riesgo, "avisos": avisos, **resultado}
