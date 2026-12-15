"""Proceso aislado que ejecuta una expresion regular del usuario.

El modulo ``re`` no admite un tiempo maximo y una expresion con retroceso catastrofico
(``(a+)+$`` contra "aaaa...b") bloquea el hilo, con el GIL tomado, durante minutos. Por eso el
probador de regex no la ejecuta en el proceso de la aplicacion: pide ``ejecutar`` al proceso
aislado de ``categories/archivos/sandbox.py``, que lo mata si se pasa del plazo (ver
``logic.probarRegex``).

Ejecutado como script, lee por la entrada estandar un JSON con ``patron``, ``texto``,
``flags``, ``accion``, ``reemplazo`` y ``maxCoincidencias``, y escribe por la salida estandar un
JSON con el resultado o con ``error``.

Solo biblioteca estandar: corre aislado, sin el entorno de la aplicacion.
"""

import json
import re
import sys

# tope de memoria del proceso en Linux: una expresion puede reservar mucho al devolver grupos
# de un texto grande. En Windows no existe el modulo resource y solo queda el plazo
MAX_MEMORIA_BYTES = 512 * 1024 * 1024
FLAGS_ADMITIDAS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE, "a": re.ASCII}


def _limitarMemoria() -> None:
    try:
        import resource
    except ImportError:
        return
    resource.setrlimit(resource.RLIMIT_AS, (MAX_MEMORIA_BYTES, MAX_MEMORIA_BYTES))


def compilar(patron: str, flags: str) -> re.Pattern:
    """Compila el patron con las flags indicadas por letras (``imsxa``).

    Args:
        patron: Expresion regular.
        flags: Letras de las flags; las desconocidas se rechazan.

    Returns:
        El patron compilado.

    Raises:
        ValueError: Si una flag no existe o el patron no compila.
    """
    valor = 0
    for letra in flags.lower():
        if letra not in FLAGS_ADMITIDAS:
            raise ValueError(f"Flag desconocida: {letra!r} (usa i, m, s, x o a)")
        valor |= FLAGS_ADMITIDAS[letra]
    try:
        return re.compile(patron, valor)
    except re.error as error:
        raise ValueError(f"Expresion no valida: {error}")


def _describirCoincidencia(coincidencia: re.Match) -> dict:
    return {
        "inicio": coincidencia.start(),
        "fin": coincidencia.end(),
        "texto": coincidencia.group(0),
        "grupos": list(coincidencia.groups()),
        "gruposConNombre": coincidencia.groupdict(),
    }


def ejecutar(peticion: dict) -> dict:
    """Aplica la expresion al texto segun la accion pedida.

    Args:
        peticion: Diccionario con patron, texto, flags, accion, reemplazo y maxCoincidencias.

    Returns:
        Coincidencias (buscar), texto resultante (reemplazar) o trozos (dividir).

    Raises:
        ValueError: Si la expresion, las flags, la accion o el reemplazo no son validos.
    """
    expresion = compilar(peticion["patron"], peticion.get("flags", ""))
    texto = peticion["texto"]
    accion = peticion.get("accion", "buscar")
    maximo = int(peticion.get("maxCoincidencias", 1000))

    if accion == "buscar":
        coincidencias = []
        for coincidencia in expresion.finditer(texto):
            if len(coincidencias) >= maximo:
                return {"total": len(coincidencias), "truncado": True, "coincidencias": coincidencias}
            coincidencias.append(_describirCoincidencia(coincidencia))
        return {"total": len(coincidencias), "truncado": False, "coincidencias": coincidencias}
    if accion == "reemplazar":
        try:
            resultado, cambios = expresion.subn(peticion.get("reemplazo", ""), texto)
        except (re.error, IndexError) as error:
            raise ValueError(f"Reemplazo no valido: {error}")
        return {"reemplazos": cambios, "resultado": resultado}
    if accion == "dividir":
        trozos = expresion.split(texto)
        return {"total": len(trozos), "trozos": trozos[:maximo], "truncado": len(trozos) > maximo}
    raise ValueError(f"Accion desconocida: {accion!r}")


def main() -> None:
    _limitarMemoria()
    try:
        respuesta = ejecutar(json.loads(sys.stdin.read()))
    except (ValueError, KeyError, TypeError) as error:
        respuesta = {"error": str(error)}
    except MemoryError:
        respuesta = {"error": "La expresion necesita demasiada memoria"}
    sys.stdout.write(json.dumps(respuesta))


if __name__ == "__main__":
    main()
