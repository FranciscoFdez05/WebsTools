"""Rutas del panel Ajustes > Cuentas. Sin logica: todo lo que decide algo esta en `cuentas.py`.

    GET  /api/ajustes/cuentas                    cuentas y si se exige iniciar sesion
    POST /api/ajustes/cuentas                    crear una cuenta
    POST /api/ajustes/cuentas/exigir             exigir o no iniciar sesion para usar la web
    POST /api/ajustes/cuentas/<nombre>/limite    cambiar su limite de subida
    POST /api/ajustes/cuentas/<nombre>/password  ponerle una contrasena nueva
    POST /api/ajustes/cuentas/<nombre>/borrar    eliminarla

Todas quedan detras de la contrasena de Ajustes (ver VISTAS_PROTEGIDAS en app.py): una cuenta
no puede gestionar cuentas, ni siquiera la suya.
"""

from flask import Blueprint, jsonify, request

import cuentas
from config import Config

cuentasBp = Blueprint("cuentas", __name__)

# los endpoints de este blueprint, para protegerlos con la contrasena de Ajustes
VISTAS_CUENTAS = frozenset({
    "cuentas.apiListar",
    "cuentas.apiCrear",
    "cuentas.apiExigir",
    "cuentas.apiCambiarLimite",
    "cuentas.apiRestablecerPassword",
    "cuentas.apiBorrar",
})


def _cuerpo() -> dict:
    datos = request.get_json(silent=True)
    return datos if isinstance(datos, dict) else {}


def _estado(mensaje: str | None = None):
    # todas devuelven el estado completo: el panel se repinta con lo que hay de verdad guardado
    respuesta = {"exigirSesion": cuentas.exigeSesion(), "cuentas": cuentas.listarCuentas(), "maxUploadMb": Config.maxUploadMb}
    if mensaje:
        respuesta["mensaje"] = mensaje
    return jsonify(respuesta)


@cuentasBp.errorhandler(cuentas.ErrorCuenta)
def manejarErrorCuenta(error: cuentas.ErrorCuenta):
    # mismo formato que el resto de errores de la app: {"error", "codigo"}
    return jsonify({"error": str(error), "codigo": 400}), 400


@cuentasBp.route("/api/ajustes/cuentas", methods=["GET"])
def apiListar():
    return _estado()


@cuentasBp.route("/api/ajustes/cuentas", methods=["POST"])
def apiCrear():
    datos = _cuerpo()
    cuenta = cuentas.crearCuenta(str(datos.get("nombre", "")), datos.get("password", ""), datos.get("limiteSubidaMb"))
    return _estado(f"Cuenta {cuenta.nombre} creada.")


@cuentasBp.route("/api/ajustes/cuentas/exigir", methods=["POST"])
def apiExigir():
    exigir = _cuerpo().get("exigir") is True
    cuentas.fijarExigirSesion(exigir)
    if exigir:
        return _estado("Ahora hace falta iniciar sesion para usar la web.")
    return _estado("La web vuelve a estar abierta sin iniciar sesion.")


@cuentasBp.route("/api/ajustes/cuentas/<nombre>/limite", methods=["POST"])
def apiCambiarLimite(nombre: str):
    cuenta = cuentas.cambiarLimite(nombre, _cuerpo().get("limiteSubidaMb"))
    return _estado(f"Limite de {cuenta.nombre} guardado.")


@cuentasBp.route("/api/ajustes/cuentas/<nombre>/password", methods=["POST"])
def apiRestablecerPassword(nombre: str):
    cuentas.restablecerPassword(nombre, _cuerpo().get("password", ""))
    return _estado(f"Contrasena de {cuentas.normalizarNombre(nombre)} cambiada; sus sesiones abiertas se han cerrado.")


@cuentasBp.route("/api/ajustes/cuentas/<nombre>/borrar", methods=["POST"])
def apiBorrar(nombre: str):
    cuentas.borrarCuenta(nombre)
    return _estado(f"Cuenta {cuentas.normalizarNombre(nombre)} borrada.")
