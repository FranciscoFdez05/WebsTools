"""Version publicada de WebsTools.

Unica fuente de la version: la leen el pie de pagina, la pantalla de ajustes y el
comprobador de actualizaciones, que la compara con la ultima release de GitHub (ver
version_remota.py). Publicar una version nueva es cambiar este valor y subir una etiqueta con
el mismo numero precedido de "v" (por ejemplo, v1.0.0): release.yml hace el resto.
"""

VERSION = "2.5.0"
