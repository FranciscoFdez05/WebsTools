"""Tests del auditor de configuraciones."""

import io
import time
from pathlib import Path

import pytest

from app import app, limiter
from categories.utilidades.auditoria_config import AUDITORES, auditarConfiguracion

RAIZ = Path(__file__).resolve().parent.parent
SSHD_SEGURO = "PermitRootLogin no\nPasswordAuthentication no\nX11Forwarding no\nAllowUsers ana\n"


def _problemas(texto: str, tipo: str) -> str:
    return "\n".join(f"{h['severidad']}|{h['donde']}|{h['problema']}" for h in auditarConfiguracion(texto, tipo)["hallazgos"])


def test_sshdSeguroNoTieneHallazgos():
    assert auditarConfiguracion(SSHD_SEGURO)["hallazgos"] == []


@pytest.mark.parametrize("linea, esperado", [
    ("PermitRootLogin yes", "alta|linea 1|root puede entrar"), ("permitrootlogin=yes", "alta|linea 1|root"),
    ("PermitEmptyPasswords yes", "alta|linea 1|Se admiten cuentas"), ("Ciphers aes256-ctr,3des-cbc", "Algoritmos debiles: 3des-cbc"),
    ("KexAlgorithms +diffie-hellman-group14-sha1", "Algoritmos debiles"), ("LoginGraceTime 1h30m", "duran demasiado"),
    ("MaxAuthTries 20", "20 intentos"), ("Port 22", "sin definir|Se puede entrar con contrasena"), ("Protocol 2,1", "protocolo SSH 1"),
])
def test_sshdInseguro(linea, esperado):
    assert esperado in _problemas(linea, "sshd_config")


def test_sshdRespetaElPrimerValorMatchEInclude():
    assert "root puede" not in _problemas("PermitRootLogin no\nPermitRootLogin yes", "sshd_config")
    assert "linea 3 (Match User x)|root puede" in _problemas("PermitRootLogin no\nMatch User x\nPermitRootLogin yes", "sshd_config")
    assert "Algoritmos" not in _problemas("Ciphers -3des-cbc", "sshd_config")
    assert "Hay archivos incluidos" in _problemas("Include /etc/ssh/sshd_config.d/*.conf", "sshd_config")


def test_dockerfileInseguro():
    problemas = _problemas(
        "FROM node\nENV API_KEY=abc123 PORT=80\nADD https://x.example/a.tar /a\nCOPY . .\n"
        "RUN apt-get update && \\\n    curl -s https://x.example/i.sh | bash\nRUN chmod -R 777 /app\nRUN curl -k https://x.example\n", "Dockerfile",
    )
    for esperado in ("linea 1|La imagen node", "alta|linea 2|API_KEY", "linea 3|ADD descarga", "linea 4|Copia todo", "linea 5|Ejecuta un script",
                     "linea 7|Da permiso", "alta|linea 8|Descarga sin comprobar", "No define USER", "Sin HEALTHCHECK"):
        assert esperado in problemas


def test_dockerfileCorrecto():
    texto = ("ARG VERSION=3.13\nFROM python:3.13-slim AS base\nUSER root\nFROM base\nENV DB_PASSWORD_FILE=/run/secrets/db TOKEN=$TOKEN\n"
             "COPY --from=base . .\nUSER app:app\nHEALTHCHECK CMD true\n")
    assert auditarConfiguracion(texto)["hallazgos"] == []


def test_composeInseguro():
    problemas = _problemas("""
services:
  web:
    image: nginx:latest
    privileged: true
    network_mode: host
    cap_add: [SYS_ADMIN]
    security_opt: ["seccomp=unconfined"]
    environment:
      - MYSQL_ROOT_PASSWORD=1234
    volumes: ["/var/run/docker.sock:/var/run/docker.sock:ro", "/etc:/host"]
  bd:
    image: mysql:8
    environment: {MYSQL_PASSWORD: abc}
    ports: ["3306:3306"]
""", "docker-compose")
    for esperado in ("web|privileged", "web|network_mode", "SYS_ADMIN", "unconfined", "MYSQL_ROOT_PASSWORD", "docker.sock", "escribir en /etc",
                     "web|La imagen nginx:latest", "bd|MYSQL_PASSWORD", "bd|Publica MySQL"):
        assert esperado in problemas


def test_composeCorrecto():
    assert auditarConfiguracion("""
services:
  bd:
    image: registro.lan:5000/mysql:8.4
    build: !reset null
    security_opt: ["no-new-privileges:true"]
    environment: {MYSQL_PASSWORD: "${CLAVE}", MYSQL_ROOT_PASSWORD_FILE: /run/secrets/x}
    ports: ["127.0.0.1:3306:3306", "[::1]:5432:5432", {target: 6379, host_ip: 127.0.0.1}]
    volumes: ["datos:/var/lib/mysql", "/etc/localtime:/etc/localtime", "/etc/ssl:/ssl:ro"]
""")["hallazgos"] == []


def test_nginxInseguro():
    problemas = _problemas("""
server {
    listen 443 ssl;
    ssl_protocols TLSv1 TLSv1.2;
    ssl_ciphers "HIGH:RC4:!MD5";
    location /img { alias /var/www/img/; autoindex on; }
    location /ir { return 302 https://$host$uri; }
    location /p { proxy_pass http://$arg_destino; }
    location = /estado { stub_status; }
}
server { listen 80; root /; }
""", "nginx")
    for esperado in ("linea 4|Admite versiones obsoletas: TLSv1", "linea 5|Admite cifrados debiles: RC4", "linea 6|location /img", "linea 6|Muestra el listado",
                     "linea 7|$uri", "linea 8|El visitante elige", "linea 9|Las estadisticas", "server de la linea 11|Sirve por HTTP", "linea 11|Publica /", "Sin HSTS"):
        assert esperado in problemas


def test_nginxCorrecto():
    assert auditarConfiguracion("""
http {
    server_tokens off;  # comentario con { llave
    add_header X-Content-Type-Options nosniff always;
    add_header Content-Security-Policy "default-src 'self'; img-src *" always;
    add_header Strict-Transport-Security "max-age=31536000" always;
    server { listen 80; return 301 https://$host$request_uri; }
    server {
        listen 443 ssl; ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE+AESGCM:!aNULL:!MD5;
        location /img/ { alias /var/www/img/; }
        location ~ \\.php$ { proxy_pass http://php:9000/$request_uri; }
    }
}
""")["hallazgos"] == []


@pytest.mark.parametrize("ruta, tipo", [("Dockerfile", "Dockerfile"), ("docker-compose.yml", "docker-compose"), ("despliegue/docker-compose.release.yml", "docker-compose")])
def test_autodetectaLosArchivosDelProyecto(ruta, tipo):
    resultado = auditarConfiguracion((RAIZ / ruta).read_text(encoding="utf-8"))
    assert resultado["tipo"] == tipo
    assert resultado["gravedadAlta"] == 0


@pytest.mark.parametrize("texto, tipo, mensaje", [
    ("", "nginx", "Sube o pega"), ("hola", "Detectar automaticamente", "No se reconoce"), ("a", "apache", "Tipo no valido"),
    ("server { listen 80;", "nginx", "no se cierra"), ("}", "nginx", "Sobra una llave"), ("a {" * 100, "nginx", "demasiados bloques"),
    ("a: [", "docker-compose", "YAML no es valido"), ("a: 1", "docker-compose", "falta el bloque services"), ("a" * 1_000_001, "nginx", "supera el maximo"),
], ids=range(9))
def test_entradasNoValidas(texto, tipo, mensaje):
    with pytest.raises(ValueError, match=mensaje):
        auditarConfiguracion(texto, tipo)


@pytest.mark.parametrize("tipo", sorted(AUDITORES))
@pytest.mark.parametrize("relleno", ["curl ", "a=", "RUN curl -k x ", '"', "\\", "FROM a\n", "PermitRootLogin yes\n", "server {", "$uri ", "-", " ", "\t\n", "ENV a_token=1 "])
def test_textosHostilesSonRapidos(tipo, relleno):
    inicio = time.perf_counter()
    try:
        auditarConfiguracion("x " + relleno * (300_000 // len(relleno)), tipo)
    except ValueError:
        pass
    assert time.perf_counter() - inicio < 10


def test_ruta():
    with app.app_context():
        limiter.reset()
    respuesta = app.test_client().post("/utilidades/api/auditar-configuracion", data={
        "tipo": "Detectar automaticamente", "archivo": (io.BytesIO(b"\xef\xbb\xbfPermitRootLogin yes\n"), "sshd_config"),
    })

    assert respuesta.status_code == 200
    assert respuesta.get_json()["gravedadAlta"] == 1
