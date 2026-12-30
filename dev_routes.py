"""Rutas de las pestanas Logs, Procesos, Sandbox y Entorno del panel Dev. Sin logica propia.

    GET  /api/dev/logs                     lineas nuevas del log (?desde=, ?nivel=, ?texto=)
    POST /api/dev/logs/limpiar             vacia el buffer de logs
    GET  /api/dev/procesos                 procesos lanzados por la app y streams de VLC
    POST /api/dev/procesos/<id>/matar      mata un proceso del registro
    POST /api/dev/streams/<id>/finalizar   corta un stream de VLC
    GET  /api/dev/sandbox                  ajustes vigentes, turnos y servidor de fork
    GET  /api/dev/entorno                  estado de .venv y Pythons con los que se puede rehacer
    GET  /api/dev/entorno/progreso         como va la reconstruccion
    POST /api/dev/entorno/recrear          rehace .venv ({"version": "3.13.9"})

Todas son del administrador: app.py las anade a VISTAS_PROTEGIDAS (VISTAS_DEV), igual que las
de errores. Los logs pueden llevar IPs de clientes y el codigo de un solo uso de Ajustes.
"""

import sys

from flask import Blueprint, jsonify, request

import entorno_python
import registro_logs
import registro_procesos

devBp = Blueprint("dev", __name__)

VISTAS_DEV = frozenset({
    "dev.apiLogs", "dev.apiLimpiarLogs", "dev.apiProcesos", "dev.apiMatarProceso",
    "dev.apiFinalizarStream", "dev.apiSandbox", "dev.apiEntorno", "dev.apiProgresoEntorno",
    "dev.apiRecrearEntorno",
})
# el panel refresca logs y procesos cada pocos segundos: no deben gastar el cupo general
VISTAS_DEV_SIN_LIMITE = ("dev.apiLogs", "dev.apiProcesos", "dev.apiSandbox", "dev.apiProgresoEntorno")

MODULO_STREAMS = "categories.utilidades.streams_vlc"
MODULO_SANDBOX = "categories.archivos.sandbox"


def _moduloCargado(nombre: str):
    # si su categoria fallo al arrancar el modulo no existe, y el panel lo dice en vez de romper
    return sys.modules.get(nombre)


def _entero(texto: str | None, porDefecto: int = 0) -> int:
    try:
        return max(int(texto or porDefecto), 0)
    except ValueError:
        return porDefecto


@devBp.route("/api/dev/logs")
def apiLogs():
    return jsonify(registro_logs.buffer.leer(
        desde=_entero(request.args.get("desde")),
        nivelMinimo=(request.args.get("nivel") or "DEBUG").upper(),
        texto=(request.args.get("texto") or "")[:200],
    ))


@devBp.route("/api/dev/logs/limpiar", methods=["POST"])
def apiLimpiarLogs():
    registro_logs.buffer.limpiar()
    return jsonify({"mensaje": "Logs vaciados."})


@devBp.route("/api/dev/procesos")
def apiProcesos():
    streams = _moduloCargado(MODULO_STREAMS)
    return jsonify({
        "procesos": registro_procesos.registro.listar(),
        "streams": streams.gestorStreamsVlc.listar() if streams else [],
    })


@devBp.route("/api/dev/procesos/<int:idProceso>/matar", methods=["POST"])
def apiMatarProceso(idProceso: int):
    try:
        proceso = registro_procesos.registro.matar(idProceso)
    except registro_procesos.ProcesoNoEncontrado as error:
        return jsonify({"error": str(error), "codigo": 404}), 404
    return jsonify({"mensaje": f"Proceso {proceso['herramienta']} (PID {proceso['pid']}) terminado.", "proceso": proceso})


@devBp.route("/api/dev/streams/<idStream>/finalizar", methods=["POST"])
def apiFinalizarStream(idStream: str):
    streams = _moduloCargado(MODULO_STREAMS)
    if streams is None or not streams.gestorStreamsVlc.finalizar(idStream):
        return jsonify({"error": "Ese stream ya no esta en curso.", "codigo": 404}), 404
    return jsonify({"mensaje": "Stream finalizado."})


@devBp.route("/api/dev/sandbox")
def apiSandbox():
    sandbox = _moduloCargado(MODULO_SANDBOX)
    if sandbox is None:
        return jsonify({"error": "Analisis de Archivos no esta cargado (ver la pestana Errores).", "codigo": 503}), 503
    return jsonify(sandbox.estadoPanel())


@devBp.route("/api/dev/entorno")
def apiEntorno():
    return jsonify(entorno_python.estadoPanel())


@devBp.route("/api/dev/entorno/progreso")
def apiProgresoEntorno():
    return jsonify(entorno_python.gestor.progreso())


@devBp.route("/api/dev/entorno/recrear", methods=["POST"])
def apiRecrearEntorno():
    datos = request.get_json(silent=True)
    version = datos.get("version") if isinstance(datos, dict) else None
    if not isinstance(version, str) or not version:
        return jsonify({"error": "Falta la version de Python.", "codigo": 400}), 400
    try:
        entorno_python.gestor.iniciar(version)
    except entorno_python.ErrorEntornoPython as error:
        return jsonify({"error": str(error), "codigo": 409}), 409
    return jsonify({"mensaje": "Rehaciendo .venv."}), 202
