"""Rutas del panel HTTPS de Ajustes. Sin logica: todo lo que decide algo esta en `tls.py`.

    GET  /api/tls                 estado actual, para pintar el panel
    POST /api/tls/preparar        emitir el certificado sin encender nada todavia
    POST /api/tls                 activar o desactivar
    POST /api/tls/comprobacion    levantar el puerto donde se comprueba desde el aparato
    GET  /api/tls/prueba          comprobacion real del certificado, nombre por nombre
    POST /api/tls/puertos         elegir los puertos HTTP y HTTPS
    GET  /api/tls/puerto/prueba   si el puerto HTTPS escucha y lleva a la aplicacion
    GET  /api/tls/ca.crt          certificado raiz, para instalar en cada aparato

Todas quedan detras de la contrasena de Ajustes (ver VISTAS_PROTEGIDAS en app.py). La
descarga de la CA tambien: quien la instala decide confiar en una autoridad para todos los
sitios que visite, y servirla sin autenticar invita a que alguien enlace a ella desde fuera.
"""

from flask import Blueprint, jsonify, make_response, request

import tls

tlsBp = Blueprint("tls", __name__)

# los endpoints de este blueprint, para protegerlos con la contrasena de Ajustes
VISTAS_TLS = frozenset({
    "tls.apiEstado",
    "tls.apiPreparar",
    "tls.apiCambiar",
    "tls.apiComprobacion",
    "tls.apiPrueba",
    "tls.apiPuertos",
    "tls.apiPruebaPuerto",
    "tls.apiCa",
})


def _hostActual() -> str:
    """Nombre por el que ha llegado la peticion, sin puerto (Caddy conserva el Host)."""
    host = request.host or ""
    if host.startswith("["):
        return host[1:].split("]")[0]
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


def _cuerpo() -> dict:
    datos = request.get_json(silent=True)
    return datos if isinstance(datos, dict) else {}


@tlsBp.errorhandler(tls.ErrorTls)
def manejarErrorTls(error: tls.ErrorTls):
    # mismo formato que el resto de errores de la app: {"error", "codigo"}
    return jsonify({"error": error.mensaje, "codigo": error.codigo}), error.codigo


@tlsBp.route("/api/tls", methods=["GET"])
def apiEstado():
    return jsonify(tls.estadoPublico(_hostActual()))


@tlsBp.route("/api/tls/preparar", methods=["POST"])
def apiPreparar():
    tls.emitirCertificado(_cuerpo().get("nombres"))
    return jsonify(tls.estadoPublico(_hostActual()))


@tlsBp.route("/api/tls", methods=["POST"])
def apiCambiar():
    datos = _cuerpo()
    tls.cambiarHttps(bool(datos.get("activado")), datos.get("nombres"), _hostActual())
    return jsonify(tls.estadoPublico(_hostActual()))


@tlsBp.route("/api/tls/comprobacion", methods=["POST"])
def apiComprobacion():
    return jsonify({"listo": True, "puerto": tls.levantarComprobacion()})


@tlsBp.route("/api/tls/prueba", methods=["GET"])
def apiPrueba():
    # siempre 200: que un nombre no este cubierto es un resultado que el panel pinta entero
    return jsonify(tls.probar())


@tlsBp.route("/api/tls/puertos", methods=["POST"])
def apiPuertos():
    datos = _cuerpo()
    tls.elegirPuertos(datos.get("puertoHttp"), datos.get("puertoHttps"))
    return jsonify(tls.estadoPublico(_hostActual()))


@tlsBp.route("/api/tls/puerto/prueba", methods=["GET"])
def apiPruebaPuerto():
    return jsonify(tls.probarPuertoHttps())


@tlsBp.route("/api/tls/ca.crt", methods=["GET"])
def apiCa():
    """Certificado raiz en PEM, como descarga.

    `application/x-x509-ca-cert` es lo que hace que iOS ofrezca instalarlo como perfil en
    vez de ensenarlo como texto; en Android y escritorio manda la extension `.crt`.
    """
    respuesta = make_response(tls.raizDeLaCa())
    respuesta.headers["Content-Type"] = "application/x-x509-ca-cert"
    respuesta.headers["Content-Disposition"] = 'attachment; filename="WebsTools-CA.crt"'
    respuesta.headers["Cache-Control"] = "no-store"
    return respuesta
