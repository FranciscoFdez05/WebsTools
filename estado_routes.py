"""Rutas de las metricas de la cabecera. Sin logica: lo que mide esta en `estado_servidor.py`.

    GET  /api/estado/sistema     CPU, RAM, disco, uptime e IP publica del servidor
    GET  /api/estado/velocidad   ultimo resultado de la prueba de velocidad
    POST /api/estado/velocidad   lanzar una prueba nueva (una a la vez, con espera minima)

Las dos consultas GET las refresca la cabecera de cada pagina abierta, asi que app.py las deja
fuera del limitador: con el cupo general compartido, unas cuantas pestanas abiertas dejarian
sin herramientas a quien las usa. La prueba de velocidad si lleva limite propio.
"""

from flask import Blueprint, jsonify

import estado_servidor

estadoBp = Blueprint("estado", __name__)

# endpoints que se refrescan solos desde la cabecera y no deben gastar cupo
VISTAS_ESTADO_SIN_LIMITE = ("estado.apiSistema", "estado.apiUltimaVelocidad")


@estadoBp.errorhandler(estado_servidor.ErrorEstado)
def manejarErrorEstado(error: estado_servidor.ErrorEstado):
    # mismo formato que el resto de errores de la app: {"error", "codigo"}
    respuesta = jsonify({"error": error.mensaje, "codigo": error.codigo})
    respuesta.status_code = error.codigo
    if error.reintentarEn is not None:
        respuesta.headers["Retry-After"] = str(error.reintentarEn)
    return respuesta


@estadoBp.route("/api/estado/sistema", methods=["GET"])
def apiSistema():
    return jsonify({
        **estado_servidor.lectorSistema.metricas(),
        "ipPublica": estado_servidor.consultorIp.obtener(),
    })


@estadoBp.route("/api/estado/velocidad", methods=["GET"])
def apiUltimaVelocidad():
    return jsonify({"resultado": estado_servidor.pruebaVelocidad.ultimoResultado()})


@estadoBp.route("/api/estado/velocidad", methods=["POST"])
def apiMedirVelocidad():
    return jsonify({"resultado": estado_servidor.pruebaVelocidad.ejecutar()})
