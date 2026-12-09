"""Identificacion de hashes y hash de contrasenas con bcrypt y Argon2.

El identificador solo mira la forma del texto (longitud, alfabeto y prefijo): un hash de 32
caracteres hexadecimales puede ser MD5, NTLM o MD4 y no hay forma de saberlo sin romperlo, asi
que se devuelven todos los candidatos, del mas al menos probable, con su modo de hashcat y su
formato de John the Ripper para el siguiente paso.
"""

import re

import argon2
import argon2.exceptions
import bcrypt

ALGORITMOS_CONTRASENA = ("argon2id", "bcrypt")
ACCIONES_CONTRASENA = ("generar", "verificar")
MAX_HASHES_A_IDENTIFICAR = 200
# bcrypt ignora en silencio lo que pase de 72 bytes: dos contrasenas que solo se diferencian a
# partir de ahi darian el mismo hash
MAX_BYTES_BCRYPT = 72
MAX_CARACTERES_CONTRASENA = 1024
COSTE_BCRYPT = 12
# al verificar, el coste y la memoria salen del propio hash: sin tope, un bcrypt de coste 31 o
# un Argon2 con m de varios GB dejaria el servidor ocupado horas o sin memoria
MAX_COSTE_BCRYPT_VERIFICAR = 15
MAX_MEMORIA_ARGON2_KIB = 256 * 1024
MAX_ITERACIONES_ARGON2 = 10
MAX_PARALELISMO_ARGON2 = 16

# (expresion, nombre, modo de hashcat, formato de john). El orden importa: dentro de la misma
# forma, el primero es el candidato mas habitual
FIRMAS_HASH = (
    (r"\$argon2(id|i|d)\$v=\d+\$m=\d+,t=\d+,p=\d+\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+", "Argon2", None, "argon2"),
    (r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}", "bcrypt", 3200, "bcrypt"),
    (r"\$y\$[./A-Za-z0-9]+\$[./A-Za-z0-9]*\$[./A-Za-z0-9]{43}", "yescrypt (Linux /etc/shadow moderno)", None, "crypt"),
    (r"\$6\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}", "SHA-512 crypt (Linux /etc/shadow)", 1800, "sha512crypt"),
    (r"\$5\$(rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}", "SHA-256 crypt", 7400, "sha256crypt"),
    (r"\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}", "MD5 crypt", 500, "md5crypt"),
    (r"\$apr1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}", "Apache MD5 (apr1, .htpasswd)", 1600, "md5crypt"),
    (r"\$7\$[./A-Za-z0-9]{11,}\$[./A-Za-z0-9]{43}", "scrypt crypt", None, "scrypt"),
    (r"pbkdf2_sha256\$\d+\$[^$]+\$[A-Za-z0-9+/=]{44}", "Django PBKDF2-SHA256", 10000, "django"),
    (r"\$pbkdf2-sha256\$\d+\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43}", "PBKDF2-SHA256 (passlib)", 20200, "pbkdf2-hmac-sha256"),
    (r"\$P\$[./A-Za-z0-9]{31}", "phpass (WordPress, phpBB)", 400, "phpass"),
    (r"\$H\$[./A-Za-z0-9]{31}", "phpass (phpBB3)", 400, "phpass"),
    (r"\*[0-9A-F]{40}", "MySQL 4.1+ (mysql_native_password)", 300, "mysql-sha1"),
    (r"\{SSHA\}[A-Za-z0-9+/]{30,}={0,2}", "LDAP SSHA (SHA1 con sal)", 111, "salted-sha1"),
    (r"\{SHA\}[A-Za-z0-9+/]{27}=", "LDAP SHA1 (sin sal)", 101, "nsldap"),
    (r"[0-9a-fA-F]{32}:[0-9a-fA-F]{32}", "LM:NTLM (volcado de SAM / pwdump)", 1000, "nt"),
    (r"[0-9a-fA-F]{128}", "SHA-512", 1700, "raw-sha512"),
    (r"[0-9a-fA-F]{128}", "SHA3-512", 17600, "raw-sha3"),
    (r"[0-9a-fA-F]{128}", "Whirlpool", 6100, "whirlpool"),
    (r"[0-9a-fA-F]{96}", "SHA-384", 10800, "raw-sha384"),
    (r"[0-9a-fA-F]{64}", "SHA-256", 1400, "raw-sha256"),
    (r"[0-9a-fA-F]{64}", "SHA3-256", 17400, "raw-sha3"),
    (r"[0-9a-fA-F]{64}", "Keccak-256 (Ethereum)", 17800, "raw-keccak-256"),
    (r"[0-9a-fA-F]{56}", "SHA-224", 1300, "raw-sha224"),
    (r"[0-9a-fA-F]{40}", "SHA-1", 100, "raw-sha1"),
    (r"[0-9a-fA-F]{40}", "RIPEMD-160", 6000, "ripemd-160"),
    (r"[0-9a-fA-F]{32}", "MD5", 0, "raw-md5"),
    (r"[0-9a-fA-F]{32}", "NTLM (Windows)", 1000, "nt"),
    (r"[0-9a-fA-F]{32}", "MD4", 900, "raw-md4"),
    (r"[0-9a-fA-F]{16}", "MySQL 3.x (OLD_PASSWORD)", 200, "mysql"),
    (r"[0-9a-fA-F]{16}", "Mitad de un hash LM / CRC-64", 3000, "lm"),
    (r"[0-9a-fA-F]{8}", "CRC32", 11500, "crc32"),
)
_FIRMAS_COMPILADAS = tuple((re.compile(patron), nombre, modo, john) for patron, nombre, modo, john in FIRMAS_HASH)


def _candidatosHash(texto: str) -> list[dict]:
    return [
        {"algoritmo": nombre, "hashcat": modo, "john": john}
        for expresion, nombre, modo, john in _FIRMAS_COMPILADAS
        if expresion.fullmatch(texto)
    ]


def identificarHashes(texto: str) -> dict:
    """Propone los algoritmos posibles de uno o varios hashes, uno por linea.

    Args:
        texto: Hashes separados por saltos de linea. Admite ``usuario:hash`` (formato
            /etc/shadow o .htpasswd): se analiza la parte del hash.

    Returns:
        Para cada hash, la lista de candidatos con su modo de hashcat y formato de john.

    Raises:
        ValueError: Si no hay ningun hash o hay demasiados.
    """
    lineas = [linea.strip() for linea in (texto or "").splitlines() if linea.strip()]
    if not lineas:
        raise ValueError("Pega uno o varios hashes, uno por linea")
    if len(lineas) > MAX_HASHES_A_IDENTIFICAR:
        raise ValueError(f"Maximo {MAX_HASHES_A_IDENTIFICAR} hashes por consulta")
    resultados = []
    for linea in lineas:
        candidatos = _candidatosHash(linea)
        if not candidatos and ":" in linea:
            # "usuario:hash:..." de /etc/shadow o .htpasswd; LM:NTLM ya se reconoce entero arriba
            campos = linea.split(":")
            candidatos = _candidatosHash(campos[1]) if len(campos) > 1 else []
            linea = campos[1] if candidatos else linea
        resultados.append({"hash": linea[:200], "candidatos": candidatos, "identificado": bool(candidatos)})
    return {"total": len(resultados), "resultados": resultados}


def _comprobarContrasena(contrasena: str) -> None:
    if not contrasena:
        raise ValueError("Escribe la contrasena")
    if len(contrasena) > MAX_CARACTERES_CONTRASENA:
        raise ValueError(f"La contrasena supera los {MAX_CARACTERES_CONTRASENA} caracteres")


def _generarHashContrasena(contrasena: str, algoritmo: str) -> dict:
    if algoritmo == "argon2id":
        # parametros por defecto de argon2-cffi: el perfil RFC 9106 de memoria baja (64 MiB)
        return {"algoritmo": "argon2id", "hash": argon2.PasswordHasher().hash(contrasena)}
    if algoritmo == "bcrypt":
        if len(contrasena.encode("utf-8")) > MAX_BYTES_BCRYPT:
            raise ValueError(f"bcrypt solo usa los primeros {MAX_BYTES_BCRYPT} bytes: usa argon2id o una contrasena mas corta")
        hashBcrypt = bcrypt.hashpw(contrasena.encode("utf-8"), bcrypt.gensalt(rounds=COSTE_BCRYPT)).decode("ascii")
        return {"algoritmo": "bcrypt", "coste": COSTE_BCRYPT, "hash": hashBcrypt}
    raise ValueError(f"Algoritmo no valido. Usa uno de: {', '.join(ALGORITMOS_CONTRASENA)}")


def _comprobarCosteArgon2(hashGuardado: str) -> None:
    """Rechaza un hash Argon2 cuya verificacion necesitaria demasiada memoria o CPU.

    Raises:
        ValueError: Si el hash no se entiende o sus parametros superan los topes.
    """
    try:
        parametros = argon2.extract_parameters(hashGuardado)
    except argon2.exceptions.InvalidHashError as error:
        raise ValueError(f"Hash Argon2 no valido: {error}")
    if (parametros.memory_cost > MAX_MEMORIA_ARGON2_KIB or parametros.time_cost > MAX_ITERACIONES_ARGON2
            or parametros.parallelism > MAX_PARALELISMO_ARGON2):
        raise ValueError(
            f"Parametros Argon2 demasiado altos para verificarlos aqui (maximo m={MAX_MEMORIA_ARGON2_KIB}, "
            f"t={MAX_ITERACIONES_ARGON2}, p={MAX_PARALELISMO_ARGON2})"
        )


def _verificarHashContrasena(contrasena: str, hashGuardado: str) -> dict:
    hashGuardado = (hashGuardado or "").strip()
    if hashGuardado.startswith("$argon2"):
        _comprobarCosteArgon2(hashGuardado)
        try:
            argon2.PasswordHasher().verify(hashGuardado, contrasena)
            return {"algoritmo": "argon2", "coincide": True}
        except argon2.exceptions.VerifyMismatchError:
            return {"algoritmo": "argon2", "coincide": False}
        except (argon2.exceptions.InvalidHashError, argon2.exceptions.VerificationError) as error:
            raise ValueError(f"Hash Argon2 no valido: {error}")
    if re.fullmatch(r"\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}", hashGuardado):
        # $2y$ (PHP, Apache) y $2x$ son el mismo algoritmo que $2b$, que es el que acepta la libreria
        normalizado = "$2b$" + hashGuardado[4:]
        if int(hashGuardado[4:6]) > MAX_COSTE_BCRYPT_VERIFICAR:
            raise ValueError(f"Coste bcrypt demasiado alto para verificarlo aqui (maximo {MAX_COSTE_BCRYPT_VERIFICAR})")
        try:
            coincide = bcrypt.checkpw(contrasena.encode("utf-8")[:MAX_BYTES_BCRYPT], normalizado.encode("ascii"))
        except ValueError as error:
            raise ValueError(f"Hash bcrypt no valido: {error}")
        return {"algoritmo": "bcrypt", "coincide": coincide}
    raise ValueError("Solo se verifican hashes Argon2 ($argon2...) y bcrypt ($2a$, $2b$, $2y$)")


def gestionarHashContrasena(accion: str, contrasena: str, algoritmo: str = "argon2id", hashGuardado: str = "") -> dict:
    """Genera el hash de una contrasena o comprueba una contrasena contra un hash.

    Args:
        accion: ``generar`` o ``verificar``.
        contrasena: Contrasena en claro.
        algoritmo: ``argon2id`` (recomendado) o ``bcrypt`` al generar.
        hashGuardado: Hash con el que comparar al verificar (el algoritmo se deduce de el).

    Returns:
        El hash generado, o si la contrasena coincide.

    Raises:
        ValueError: Si la accion, la contrasena, el algoritmo o el hash no son validos.
    """
    _comprobarContrasena(contrasena)
    if accion == "generar":
        return _generarHashContrasena(contrasena, algoritmo)
    if accion == "verificar":
        return _verificarHashContrasena(contrasena, hashGuardado)
    raise ValueError(f"Accion no valida. Usa una de: {', '.join(ACCIONES_CONTRASENA)}")
