"""Garantiza que Ajustes tenga contrasena: si no hay ninguna, genera una y la guarda en .env.

Lo usan docker-up.sh, docker-update.sh e install.sh, en el host, antes de arrancar la app.
Desde la auditoria de seguridad, la app rechaza Ajustes (actualizar, recargar modulos, HTTPS)
sin contrasena salvo desde la propia maquina, asi que una instalacion que no la tuviera se
quedaria sin poder entrar. Este script la crea en ese caso y no toca nada si ya existe, sea
en .env (AJUSTES_PASSWORD) o en config.ini ([app] ajustesPassword).

Imprime la contrasena generada por la salida estandar (y nada si no ha generado ninguna),
para que el script que lo llama decida como mostrarla.

Solo biblioteca estandar: corre con el Python del host o con la imagen base si el host no tiene.

Uso: python tools/password_ajustes.py [raiz_del_proyecto]
"""

import configparser
import os
import secrets
import sys
from pathlib import Path

CLAVE_ENV = "AJUSTES_PASSWORD"
BYTES_PASSWORD = 12
RUTA_PASSWORD_WEB = Path("data") / "ajustes" / "password.json"


def passwordEnEnv(lineas: list[str]) -> str:
    """Devuelve el valor de AJUSTES_PASSWORD en las lineas de un .env, o cadena vacia.

    Args:
        lineas: Lineas del archivo .env.

    Returns:
        El valor sin comillas ni espacios, o "" si no esta o esta vacio.
    """
    for linea in lineas:
        if linea.startswith(f"{CLAVE_ENV}="):
            return linea.split("=", 1)[1].strip().strip("'\"")
    return ""


def passwordEnConfig(rutaConfig: Path) -> str:
    """Devuelve [app] ajustesPassword de config.ini, o cadena vacia.

    Args:
        rutaConfig: Ruta de config.ini.

    Returns:
        La contrasena configurada o "".
    """
    parser = configparser.ConfigParser()
    parser.read(rutaConfig, encoding="utf-8")
    return parser.get("app", "ajustesPassword", fallback="").strip()


def conPassword(lineas: list[str], password: str) -> list[str]:
    """Devuelve las lineas del .env con AJUSTES_PASSWORD fijada (la anade si falta).

    Args:
        lineas: Lineas actuales del .env, sin salto final.
        password: Contrasena a escribir.

    Returns:
        Nuevas lineas del archivo.
    """
    nuevas = [f"{CLAVE_ENV}={password}" if linea.startswith(f"{CLAVE_ENV}=") else linea for linea in lineas]
    if nuevas == lineas:
        nuevas.append(f"{CLAVE_ENV}={password}")
    return nuevas


def asegurarPassword(raiz: Path) -> str:
    """Genera y guarda una contrasena de Ajustes si no hay ninguna configurada.

    Args:
        raiz: Raiz del proyecto (donde estan .env y config.ini).

    Returns:
        La contrasena generada, o "" si ya habia una o no existe .env.
    """
    rutaEnv = raiz / ".env"
    if not rutaEnv.is_file():
        return ""
    lineas = rutaEnv.read_text(encoding="utf-8").splitlines()
    # data/ajustes/password.json: la elegida desde la web, que gana a las otras dos
    if passwordEnEnv(lineas) or passwordEnConfig(raiz / "config.ini") or (raiz / RUTA_PASSWORD_WEB).is_file():
        return ""

    # token_urlsafe: sin caracteres que haya que escapar en el .env ni al escribirla a mano
    password = secrets.token_urlsafe(BYTES_PASSWORD)
    rutaTemporal = rutaEnv.with_suffix(".tmp")
    rutaTemporal.write_text("\n".join(conPassword(lineas, password)) + "\n", encoding="utf-8")
    # el temporal nace con la umask: sin esto un .env 600 (install.sh) pasaria a ser legible por todos
    os.chmod(rutaTemporal, rutaEnv.stat().st_mode)
    os.replace(rutaTemporal, rutaEnv)
    return password


if __name__ == "__main__":
    print(asegurarPassword(Path(sys.argv[1] if len(sys.argv) > 1 else ".")))
