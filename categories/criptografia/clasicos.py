"""Cifrados clasicos y XOR, pensados para retos CTF y docencia.

Ninguno es seguro: sirven para resolver retos, entender por que se rompen y descifrar
ofuscaciones sencillas de malware (XOR de un byte). La fuerza bruta de Cesar y XOR ordena los
candidatos por lo mucho que se parecen a un texto en castellano o en ingles.
"""

import binascii
import string

ALGORITMOS_CLASICOS = ("cesar", "rot13", "rot47", "atbash", "vigenere", "xor")
ACCIONES_CLASICAS = ("cifrar", "descifrar", "fuerza-bruta")
ALGORITMOS_CON_FUERZA_BRUTA = ("cesar", "xor")
MAX_CARACTERES_CLASICO = 100_000
# en la fuerza bruta basta con puntuar el comienzo: con unos cientos de caracteres el orden de
# los candidatos ya no cambia, y XOR prueba 256 claves
MAX_CARACTERES_PUNTUACION = 2_000
CANDIDATOS_FUERZA_BRUTA = 10
# frecuencia aproximada (%) de las letras mas comunes en castellano e ingles mezclados; basta
# para separar el texto con sentido del ruido
FRECUENCIAS = {
    "e": 12.5, "a": 10.0, "o": 8.0, "s": 7.0, "t": 6.5, "n": 6.8, "i": 6.8, "r": 6.6, "l": 4.8,
    "d": 4.6, "c": 4.0, "u": 3.6, "m": 2.9, "h": 2.7, "p": 2.3, "g": 1.6, "b": 1.5, "f": 1.4,
    "y": 1.4, "v": 1.0, "w": 0.8, "k": 0.4, "q": 0.6, "j": 0.4, "x": 0.2, "z": 0.4, " ": 15.0,
}


def _desplazarLetra(caracter: str, desplazamiento: int) -> str:
    for alfabeto in (string.ascii_lowercase, string.ascii_uppercase):
        if caracter in alfabeto:
            return alfabeto[(alfabeto.index(caracter) + desplazamiento) % 26]
    return caracter


def cesar(texto: str, desplazamiento: int) -> str:
    """Desplaza cada letra ASCII; el resto de caracteres queda igual."""
    return "".join(_desplazarLetra(caracter, desplazamiento) for caracter in texto)


def rot47(texto: str) -> str:
    """ROT47: rota los 94 caracteres imprimibles de ASCII (es su propio inverso)."""
    return "".join(chr(33 + (ord(caracter) - 33 + 47) % 94) if 33 <= ord(caracter) <= 126 else caracter for caracter in texto)


def atbash(texto: str) -> str:
    """Atbash: a<->z, b<->y... (es su propio inverso)."""
    tabla = str.maketrans(
        string.ascii_lowercase + string.ascii_uppercase,
        string.ascii_lowercase[::-1] + string.ascii_uppercase[::-1],
    )
    return texto.translate(tabla)


def vigenere(texto: str, clave: str, descifrar: bool = False) -> str:
    """Vigenere sobre letras ASCII; la clave solo avanza con las letras del texto.

    Raises:
        ValueError: Si la clave no tiene ninguna letra.
    """
    desplazamientos = [ord(letra) - ord("a") for letra in clave.lower() if letra in string.ascii_lowercase]
    if not desplazamientos:
        raise ValueError("La clave de Vigenere debe tener al menos una letra (a-z)")
    signo = -1 if descifrar else 1
    resultado = []
    posicion = 0
    for caracter in texto:
        if caracter in string.ascii_letters:
            resultado.append(_desplazarLetra(caracter, signo * desplazamientos[posicion % len(desplazamientos)]))
            posicion += 1
        else:
            resultado.append(caracter)
    return "".join(resultado)


def _claveXor(clave: str) -> bytes:
    """Clave XOR en hexadecimal (0x41, 41ff) o, si no lo es, como texto UTF-8."""
    limpia = clave.strip()
    hexadecimal = limpia[2:] if limpia.lower().startswith("0x") else limpia
    if hexadecimal and len(hexadecimal) % 2 == 0 and all(caracter in string.hexdigits for caracter in hexadecimal):
        return bytes.fromhex(hexadecimal)
    if not limpia:
        raise ValueError("Indica la clave XOR (hexadecimal como 0x41, o texto)")
    return limpia.encode("utf-8")


def xorBytes(datos: bytes, clave: bytes) -> bytes:
    """XOR con clave repetida."""
    return bytes(byte ^ clave[indice % len(clave)] for indice, byte in enumerate(datos))


def _bytesDeEntradaXor(texto: str) -> bytes:
    """Al descifrar, el texto llega en hexadecimal (la salida de cifrar)."""
    limpio = "".join(texto.split())
    try:
        return bytes.fromhex(limpio[2:] if limpio.lower().startswith("0x") else limpio)
    except ValueError:
        raise ValueError("Para descifrar o romper XOR el texto debe estar en hexadecimal (la salida de cifrar)")


def puntuarTexto(texto: str) -> float:
    """Parecido a un texto natural: suma de frecuencias, penalizando los no imprimibles."""
    muestra = texto[:MAX_CARACTERES_PUNTUACION].lower()
    if not muestra:
        return 0.0
    puntos = sum(FRECUENCIAS.get(caracter, 0.0) for caracter in muestra)
    raros = sum(1 for caracter in muestra if caracter not in string.printable)
    return (puntos - raros * 20) / len(muestra)


def _fuerzaBruta(algoritmo: str, texto: str) -> list[dict]:
    if algoritmo == "cesar":
        candidatos = [{"clave": desplazamiento, "texto": cesar(texto, -desplazamiento)} for desplazamiento in range(1, 26)]
    else:
        datos = _bytesDeEntradaXor(texto)
        candidatos = [
            {"clave": f"0x{clave:02x}", "texto": xorBytes(datos, bytes([clave])).decode("latin-1")}
            for clave in range(1, 256)
        ]
    for candidato in candidatos:
        candidato["puntuacion"] = round(puntuarTexto(candidato["texto"]), 2)
    candidatos.sort(key=lambda candidato: candidato["puntuacion"], reverse=True)
    return candidatos[:CANDIDATOS_FUERZA_BRUTA]


def _desplazamientoCesar(clave: str) -> int:
    try:
        return int(clave.strip() or 3)
    except ValueError:
        raise ValueError("La clave de Cesar es el desplazamiento: un numero (ej. 3)")


def aplicarCifradoClasico(texto: str, algoritmo: str, accion: str = "cifrar", clave: str = "") -> dict:
    """Cifra, descifra o rompe por fuerza bruta un texto con un cifrado clasico.

    Args:
        texto: Texto de entrada (en hexadecimal al descifrar o romper XOR).
        algoritmo: cesar, rot13, rot47, atbash, vigenere o xor.
        accion: cifrar, descifrar o fuerza-bruta (solo cesar y xor).
        clave: Desplazamiento (cesar), palabra (vigenere) o clave hex/texto (xor).

    Returns:
        El resultado, o los candidatos mas probables de la fuerza bruta.

    Raises:
        ValueError: Si algun parametro no es valido.
    """
    if algoritmo not in ALGORITMOS_CLASICOS:
        raise ValueError(f"Algoritmo no valido. Usa uno de: {', '.join(ALGORITMOS_CLASICOS)}")
    if accion not in ACCIONES_CLASICAS:
        raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_CLASICAS)}")
    if not texto:
        raise ValueError("Escribe el texto")
    if len(texto) > MAX_CARACTERES_CLASICO:
        raise ValueError(f"El texto supera los {MAX_CARACTERES_CLASICO} caracteres")
    clave = clave or ""

    if accion == "fuerza-bruta":
        if algoritmo not in ALGORITMOS_CON_FUERZA_BRUTA:
            raise ValueError("La fuerza bruta solo esta disponible para cesar y xor (de un byte)")
        return {"algoritmo": algoritmo, "candidatos": _fuerzaBruta(algoritmo, texto)}

    descifrar = accion == "descifrar"
    if algoritmo == "cesar":
        desplazamiento = _desplazamientoCesar(clave)
        resultado = cesar(texto, -desplazamiento if descifrar else desplazamiento)
    elif algoritmo == "rot13":
        resultado = cesar(texto, 13)
    elif algoritmo == "rot47":
        resultado = rot47(texto)
    elif algoritmo == "atbash":
        resultado = atbash(texto)
    elif algoritmo == "vigenere":
        resultado = vigenere(texto, clave, descifrar)
    else:
        claveXor = _claveXor(clave)
        if descifrar:
            datos = xorBytes(_bytesDeEntradaXor(texto), claveXor)
            return {"algoritmo": algoritmo, "resultado": datos.decode("utf-8", errors="replace"), "hex": datos.hex()}
        return {"algoritmo": algoritmo, "resultado": binascii.hexlify(xorBytes(texto.encode("utf-8"), claveXor)).decode("ascii")}
    return {"algoritmo": algoritmo, "resultado": resultado}
