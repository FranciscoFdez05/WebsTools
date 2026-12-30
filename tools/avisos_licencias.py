"""Genera THIRD-PARTY-NOTICES.txt con las licencias de lo que lleva dentro la imagen Docker.

Lo ejecuta el Dockerfile con los paquetes ya instalados, asi que siempre coincide con las versiones
de cada imagen:

    python tools/avisos_licencias.py THIRD-PARTY-NOTICES.txt
"""

import re
import sys
from importlib.metadata import Distribution, distributions
from pathlib import Path

SEPARADOR = "=" * 80
RUTA_GPL3 = Path("/usr/share/common-licenses/GPL-3")
_ARCHIVO_LICENCIA = re.compile(r"(licen[cs]e|copying|notice)[^/]*$", re.IGNORECASE)

CABECERA = """WebsTools: avisos de terceros

El codigo de WebsTools se publica con la licencia MIT (archivo LICENSE). Esta imagen incluye ademas
los componentes de abajo, cada uno con su propia licencia.

holehe y pcodedmp se distribuyen con la GNU GPL version 3: la imagen, que los combina con WebsTools,
se distribuye en conjunto segun esa licencia. Su codigo fuente completo esta en la propia imagen
(son paquetes de Python sin compilar) y en la pagina de cada proyecto. El codigo fuente de WebsTools
esta en https://github.com/FranciscoFdez05/WebsTools

Los programas del sistema (ffmpeg, exiftool, git, wget, nmap, traceroute, libmagic, zbar y los demas
paquetes de Debian) conservan su licencia en /usr/share/doc/<paquete>/copyright. Su codigo fuente
esta en https://sources.debian.org y, para cada version exacta, en https://snapshot.debian.org
"""

DATOS_INCLUIDOS = """Datos incluidos en WebsTools

- categories/osint/sherlock_sites.json: proyecto Sherlock, https://github.com/sherlock-project/sherlock
  (licencia MIT, abajo).
- categories/criptografia/bip39_*.txt: listas de palabras de BIP-0039, https://github.com/bitcoin/bips
- categories/redes/oui.txt: registros publicos de asignacion de MAC del IEEE.

MIT License

Copyright (c) 2019 Sherlock Project

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""


def _licencia(paquete: Distribution) -> str:
    datos = paquete.metadata
    declarada = datos.get("License-Expression") or ""
    if not declarada:
        clasificadores = [valor.rsplit(" :: ", 1)[-1] for valor in datos.get_all("Classifier") or [] if valor.startswith("License ::")]
        # hay paquetes que pegan aqui el texto entero de la licencia
        declarada = ", ".join(clasificadores) or (datos.get("License") or "no declarada").strip().splitlines()[0]
    return declarada


def _direccion(paquete: Distribution) -> str:
    direcciones = [valor.partition(", ")[2] for valor in paquete.metadata.get_all("Project-URL") or []]
    return paquete.metadata.get("Home-page") or next(iter(direcciones), "") or f"https://pypi.org/project/{paquete.metadata['Name']}/"


def _textos(paquete: Distribution) -> list[str]:
    rutas = [ruta for ruta in paquete.files or [] if ruta.suffix not in (".py", ".pyc") and _ARCHIVO_LICENCIA.search(ruta.as_posix())]
    return [Path(ruta.locate()).read_text(encoding="utf-8", errors="replace").strip() for ruta in rutas]


def generar() -> str:
    """Texto completo de los avisos, con un apartado por paquete de Python instalado."""
    partes = [CABECERA, DATOS_INCLUIDOS]
    for paquete in sorted(distributions(), key=lambda candidato: candidato.metadata["Name"].lower()):
        ficha = f"{paquete.metadata['Name']} {paquete.version}\nLicencia: {_licencia(paquete)}\n{_direccion(paquete)}\n"
        textos = _textos(paquete) or ["El paquete no incluye el texto de la licencia; esta en la pagina del proyecto."]
        partes.append("\n\n".join([ficha, *textos]) + "\n")
    if RUTA_GPL3.exists():
        partes.append(RUTA_GPL3.read_text(encoding="utf-8"))
    return f"\n{SEPARADOR}\n\n".join(partes)


if __name__ == "__main__":
    Path(sys.argv[1]).write_text(generar(), encoding="utf-8")
