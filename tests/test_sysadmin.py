"""Tests de las utilidades de administracion de sistemas (categories/utilidades/sysadmin.py)."""

import datetime

import bcrypt
import pytest
import yaml

from categories.utilidades import sysadmin

# miercoles 9 de diciembre de 2026, 10:07
REFERENCIA = datetime.datetime(2026, 12, 9, 10, 7)


# --- Cron ------------------------------------------------------------------------------------

def test_analizarCron_pasosYRangos():
    resultado = sysadmin.analizarCron("*/15 9-17 * * mon-fri", 4, REFERENCIA)
    assert resultado["proximasEjecuciones"] == [
        "2026-12-09 10:15 (Wed)", "2026-12-09 10:30 (Wed)", "2026-12-09 10:45 (Wed)", "2026-12-09 11:00 (Wed)",
    ]
    assert resultado["campos"]["dia de la semana"] == [1, 2, 3, 4, 5]


def test_analizarCron_saltaElFinDeSemana():
    resultado = sysadmin.analizarCron("0 9 * * 1-5", 3, datetime.datetime(2026, 12, 11, 12, 0))
    assert resultado["proximasEjecuciones"][0] == "2026-12-14 09:00 (Mon)"


def test_analizarCron_macroYComando():
    resultado = sysadmin.analizarCron("@daily /usr/local/bin/backup.sh --full", 1, REFERENCIA)
    assert resultado["expresion"] == "0 0 * * *"
    assert resultado["comando"] == "/usr/local/bin/backup.sh --full"
    assert resultado["proximasEjecuciones"] == ["2026-12-10 00:00 (Thu)"]


def test_analizarCron_reboot():
    resultado = sysadmin.analizarCron("@reboot /bin/arranque", 5, REFERENCIA)
    assert resultado["proximasEjecuciones"] == []
    assert resultado["comando"] == "/bin/arranque"


def test_analizarCron_domingoComo7():
    assert sysadmin.analizarCron("0 3 * * 7", 1, REFERENCIA)["campos"]["dia de la semana"] == [0]
    assert sysadmin.analizarCron("0 3 * * 1-7", 1, REFERENCIA)["campos"]["dia de la semana"] == [0, 1, 2, 3, 4, 5, 6]


def test_analizarCron_diaMesYSemanaSeCombinanConO():
    # regla de cron: con ambos campos restringidos basta con que coincida uno (el viernes 11 o el dia 13)
    resultado = sysadmin.analizarCron("0 0 13 * fri", 2, REFERENCIA)
    assert resultado["proximasEjecuciones"] == ["2026-12-11 00:00 (Fri)", "2026-12-13 00:00 (Sun)"]


def test_analizarCron_fechaImposible():
    resultado = sysadmin.analizarCron("0 0 31 2 *", 5, REFERENCIA)
    assert resultado["proximasEjecuciones"] == []
    assert "aviso" in resultado


def test_analizarCron_bisiesto():
    resultado = sysadmin.analizarCron("0 0 29 feb *", 1, REFERENCIA)
    assert resultado["proximasEjecuciones"] == ["2028-02-29 00:00 (Tue)"]


@pytest.mark.parametrize("expresion", [
    "", "* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8",
    "*/0 * * * *", "5-1 * * * *", "* * * foo *", "a * * * *",
])
def test_analizarCron_expresionesInvalidas(expresion):
    with pytest.raises(ValueError):
        sysadmin.analizarCron(expresion, 1, REFERENCIA)


@pytest.mark.parametrize("cantidad", ["0", "51", "muchas"])
def test_analizarCron_cantidadInvalida(cantidad):
    with pytest.raises(ValueError):
        sysadmin.analizarCron("* * * * *", cantidad, REFERENCIA)


# --- chmod -----------------------------------------------------------------------------------

@pytest.mark.parametrize("entrada, octal, simbolico", [
    ("755", "755", "rwxr-xr-x"),
    ("0644", "644", "rw-r--r--"),
    ("4755", "4755", "rwsr-xr-x"),
    ("2770", "2770", "rwxrws---"),
    ("1777", "1777", "rwxrwxrwt"),
    ("rwxr-xr-x", "755", "rwxr-xr-x"),
    ("-rw-r-----", "640", "rw-r-----"),
    ("-rwSr--r--", "4644", "rwSr--r--"),
    ("drwxrwxrwT", "1776", "rwxrwxrwT"),
])
def test_convertirPermisos(entrada, octal, simbolico):
    resultado = sysadmin.convertirPermisos(entrada)
    assert (resultado["octal"], resultado["simbolico"]) == (octal, simbolico)


def test_convertirPermisos_comandosYAvisos():
    resultado = sysadmin.convertirPermisos("4777")
    assert resultado["comandoOctal"] == "chmod 4777 archivo"
    assert resultado["comandoSimbolico"] == "chmod u=rwx,g=rwx,o=rwx archivo"
    assert resultado["setuid"] is True
    assert len(resultado["avisos"]) == 2


@pytest.mark.parametrize("entrada", ["", "8", "75", "77777", "rwxrwx", "rwzr-xr-x", "abc"])
def test_convertirPermisos_invalidos(entrada):
    with pytest.raises(ValueError):
        sysadmin.convertirPermisos(entrada)


# --- docker run -> compose -------------------------------------------------------------------

def test_dockerRunACompose_completo():
    comando = (
        "sudo docker run -dit --rm --name web -p 8080:80 -p443:443 -v /srv:/data:ro "
        "-e TZ=Europe/Madrid -e TOKEN --restart=unless-stopped --cap-add NET_ADMIN "
        "--health-cmd 'curl -f http://localhost' --log-opt max-size=10m nginx:1.27 nginx -g 'daemon off;'"
    )
    resultado = sysadmin.dockerRunACompose(comando)
    servicio = yaml.safe_load(resultado["compose"])["services"]["web"]
    assert servicio["image"] == "nginx:1.27"
    assert servicio["ports"] == ["8080:80", "443:443"]
    assert servicio["volumes"] == ["/srv:/data:ro"]
    assert servicio["environment"] == {"TZ": "Europe/Madrid", "TOKEN": None}
    assert servicio["restart"] == "unless-stopped"
    assert servicio["cap_add"] == ["NET_ADMIN"]
    assert servicio["tty"] is True and servicio["stdin_open"] is True
    assert servicio["healthcheck"]["test"] == ["CMD-SHELL", "curl -f http://localhost"]
    assert servicio["logging"]["options"] == {"max-size": "10m"}
    assert servicio["command"] == ["nginx", "-g", "daemon off;"]
    assert set(resultado["opcionesIgnoradas"]) == {"-d", "--rm"}


def test_dockerRunACompose_saltosDeLineaYRedHost():
    resultado = sysadmin.dockerRunACompose("docker run \\\n  --network host \\\n  ghcr.io/org/app:latest")
    documento = yaml.safe_load(resultado["compose"])
    assert documento["services"]["app"]["network_mode"] == "host"
    assert "networks" not in documento


def test_dockerRunACompose_redPropiaSeDeclaraExterna():
    documento = yaml.safe_load(sysadmin.dockerRunACompose("docker run --network proxy nginx")["compose"])
    assert documento["services"]["nginx"]["networks"] == ["proxy"]
    assert documento["networks"] == {"proxy": {"external": True}}


def test_dockerRunACompose_opcionDesconocidaConValorNoSeComeLaImagen():
    resultado = sysadmin.dockerRunACompose("docker run --gpus all --nueva-opcion nginx", "mi-servicio")
    assert yaml.safe_load(resultado["compose"])["services"]["mi-servicio"]["image"] == "nginx"
    assert resultado["opcionesSinTraducir"] == ["--gpus all", "--nueva-opcion"]


@pytest.mark.parametrize("comando", ["", "docker run", "docker run -d", "docker run -p", "docker run 'sin cerrar"])
def test_dockerRunACompose_invalidos(comando):
    with pytest.raises(ValueError):
        sysadmin.dockerRunACompose(comando)


# --- .htpasswd -------------------------------------------------------------------------------

def test_generarHtpasswd_hashVerificable():
    resultado = sysadmin.generarHtpasswd("admin", "secreto", "4")
    usuario, hashBcrypt = resultado["linea"].split(":", 1)
    assert usuario == "admin"
    assert hashBcrypt.startswith("$2y$04$")
    # bcrypt de Python solo reconoce $2b$/$2a$: se comprueba con el prefijo equivalente
    assert bcrypt.checkpw(b"secreto", hashBcrypt.replace("$2y$", "$2b$", 1).encode())
    assert "$2a$04$" in resultado["caddy"]


def test_generarHtpasswd_saltDistintoEnCadaLlamada():
    assert sysadmin.generarHtpasswd("a", "x", 4)["linea"] != sysadmin.generarHtpasswd("a", "x", 4)["linea"]


@pytest.mark.parametrize("usuario, contrasena, coste", [
    ("", "x", 4), ("a:b", "x", 4), ("a\nb", "x", 4), ("a", "", 4), ("a", "x" * 73, 4),
    ("a", "x", 3), ("a", "x", 15), ("a", "x", "mucho"),
])
def test_generarHtpasswd_invalidos(usuario, contrasena, coste):
    with pytest.raises(ValueError):
        sysadmin.generarHtpasswd(usuario, contrasena, coste)


# --- auth.log --------------------------------------------------------------------------------

LOG_AUTH = """\
Dec  9 10:00:01 srv sshd[1]: Failed password for invalid user oracle from 203.0.113.9 port 2222 ssh2
Dec  9 10:00:02 srv sshd[1]: Failed password for root from 203.0.113.9 port 2222 ssh2
Dec  9 10:00:02 srv sshd[1]: Failed password for root from 198.51.100.4 port 2222 ssh2
Dec  9 10:00:03 srv sshd[1]: Accepted password for root from 203.0.113.9 port 2222 ssh2
Dec  9 10:00:04 srv sshd[1]: Invalid user test from 198.51.100.4 port 22
Dec  9 10:00:05 srv sudo:     paco : TTY=pts/0 ; PWD=/home/paco ; USER=root ; COMMAND=/usr/bin/apt update
Dec  9 10:00:06 srv CRON[9]: pam_unix(cron:session): session opened for user root
2026-12-09T10:00:07+01:00 srv sshd[2]: Accepted publickey for paco from 2001:db8::1 port 5 ssh2: ED25519 SHA256:x
"""


def test_analizarAuthLog_resumen():
    resultado = sysadmin.analizarAuthLog(LOG_AUTH)
    assert resultado["lineas"] == 8
    assert resultado["lineasReconocidas"] == 7
    assert resultado["totalFallos"] == 3
    assert resultado["ipsConMasFallos"][0] == {"ip": "203.0.113.9", "intentos": 2}
    assert resultado["usuariosMasProbados"][0] == {"usuario": "root", "intentos": 2}
    assert resultado["usuariosInexistentes"] == [{"usuario": "test", "intentos": 1}]
    assert resultado["sudo"] == [{"fecha": "Dec  9 10:00:05", "usuario": "paco", "comando": "/usr/bin/apt update"}]
    assert resultado["accesos"][1] == {"fecha": "2026-12-09T10:00:07+01:00", "usuario": "paco", "ip": "2001:db8::1", "metodo": "publickey"}


def test_analizarAuthLog_detectaFuerzaBrutaConExito():
    resultado = sysadmin.analizarAuthLog(LOG_AUTH)
    assert resultado["fallosConAccesoPosterior"] == [{"ip": "203.0.113.9", "fallos": 2, "usuarios": ["root"]}]


@pytest.mark.parametrize("texto", ["", "   ", "linea sin nada que ver\notra mas"])
def test_analizarAuthLog_sinLineasReconocibles(texto):
    with pytest.raises(ValueError):
        sysadmin.analizarAuthLog(texto)


def test_analizarAuthLog_logGrandeEsRapido():
    import time

    linea = "Dec  9 10:00:01 srv sshd[1]: Failed password for root from 203.0.113.9 port 2222 ssh2\n"
    inicio = time.perf_counter()
    resultado = sysadmin.analizarAuthLog(linea * 100_000)
    assert resultado["totalFallos"] == 100_000
    assert time.perf_counter() - inicio < 5


def test_dockerRunACompose_comandoDemasiadoLargo():
    with pytest.raises(ValueError, match="supera"):
        sysadmin.dockerRunACompose("docker run " + "a" * sysadmin.MAX_CARACTERES_DOCKER_RUN)
