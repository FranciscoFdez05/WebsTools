"""Respuestas JSON de las herramientas que cuidan el orden de sus campos.

``jsonify`` ordena las claves alfabeticamente y la pagina pinta el resultado en el orden en que
llega. Un analisis largo tiene que empezar por lo que importa (el veredicto, los avisos) y no por
el campo que empiece por "a".
"""

import json

from flask import Response


def jsonOrdenado(datos: dict) -> Response:
    """Respuesta JSON que conserva el orden de las claves.

    Args:
        datos: Resultado de la herramienta, serializable a JSON.

    Returns:
        La respuesta, con estado 200.
    """
    return Response(json.dumps(datos), mimetype="application/json")
