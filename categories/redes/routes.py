from flask import Blueprint, jsonify, render_template

from entrada import leerDatos

from . import logic

redesBp = Blueprint("redes", __name__, url_prefix="/redes")

TOOLS = {
    "ip-decimal": {
        "nombre": "Conversor IP <-> Decimal",
        "descripcion": "Convierte una IPv4 a su representacion decimal y viceversa",
        "detalle": "Convierte una IPv4 en su numero entero equivalente y al reves.",
        "casosUso": [
            "Guardar IPs como numeros en una base de datos",
            "Entender URLs con IP en formato decimal",
            "Calcular rangos de forma numerica",
        ],
        "icono": '<g fill="currentColor" stroke="none"><circle cx="5" cy="4.5" r="1.3"/><circle cx="9.7" cy="4.5" r="1.3"/><circle cx="14.3" cy="4.5" r="1.3"/><circle cx="19" cy="4.5" r="1.3"/></g><path d="M12 8v8M9.5 10.5L12 8l2.5 2.5M9.5 13.5L12 16l2.5-2.5M4 20h16"/>',
        "campos": [
            {"nombre": "ip", "tipo": "text", "etiqueta": "IP (ej. 192.168.1.1)"},
            {"nombre": "decimal", "tipo": "text", "etiqueta": "Decimal (ej. 3232235777)"},
        ],
    },
    "cidr": {
        "nombre": "Conversor CIDR",
        "descripcion": "Calcula direccion de red, mascara y broadcast a partir de un CIDR",
        "detalle": "Obtiene de un CIDR la direccion de red, la mascara y la direccion de broadcast.",
        "casosUso": [
            "Configurar interfaces y rutas",
            "Revisar reglas de firewall",
            "Interpretar rangos de IP de documentacion",
        ],
        "icono": '<path d="M3 8h6M3 12h6M3 16h6"/><path d="M16 4l-4 16"/><path d="M17 9h4M17 15h4"/>',
        "campos": [{"nombre": "cidr", "tipo": "text", "etiqueta": "CIDR (ej. 192.168.1.0/24)"}],
    },
    "subredes": {
        "nombre": "Calculadora de Subredes",
        "descripcion": "Calcula rango de hosts utilizables de una subred",
        "detalle": "A partir de una red en notacion CIDR calcula el primer y el ultimo host utilizables y cuantos equipos caben en ella.",
        "casosUso": [
            "Planificar el direccionamiento de una red",
            "Asignar rangos de DHCP",
            "Repasar ejercicios de subnetting",
        ],
        "icono": '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 12h18M12 3v18M12 7.5h9"/>',
        "campos": [{"nombre": "cidr", "tipo": "text", "etiqueta": "CIDR (ej. 192.168.1.0/24)"}],
    },
    "validar-ip": {
        "nombre": "Validar IPv4/IPv6",
        "descripcion": "Comprueba si una direccion IP es valida y de que version",
        "detalle": "Comprueba si una direccion es una IP valida e indica si es IPv4 o IPv6 y si pertenece a un rango privado.",
        "casosUso": [
            "Validar entradas de formularios o configuraciones",
            "Depurar errores de parseo de IPs",
            "Limpiar listas de direcciones",
        ],
        "icono": '<circle cx="11" cy="11" r="8"/><path d="M3 11h16M11 3c2.5 2.5 2.5 13.5 0 16M11 3c-2.5 2.5-2.5 13.5 0 16"/><path d="M15.5 19.5l2 2 4-4"/>',
        "campos": [{"nombre": "ip", "tipo": "text", "etiqueta": "Direccion IP"}],
    },
    "wildcard": {
        "nombre": "Calculadora Wildcard",
        "descripcion": "Calcula la mascara wildcard inversa de un CIDR",
        "detalle": "Calcula la mascara wildcard (la inversa de la mascara de red) de un CIDR.",
        "casosUso": [
            "Escribir ACL en routers Cisco",
            "Configurar areas OSPF",
            "Repasar para certificaciones de redes",
        ],
        "icono": '<circle cx="12" cy="12" r="9"/><path d="M12 6.5v11M7.2 9.25l9.6 5.5M7.2 14.75l9.6-5.5"/>',
        "campos": [{"nombre": "cidr", "tipo": "text", "etiqueta": "CIDR (ej. 192.168.1.0/24)"}],
    },
    "mac-aleatoria": {
        "nombre": "Generador de MAC Aleatorias",
        "descripcion": "Genera una direccion MAC unicast administrada localmente",
        "detalle": "Genera una direccion MAC aleatoria unicast y administrada localmente, que no coincide con ningun fabricante real.",
        "casosUso": [
            "Proteger tu privacidad en redes WiFi publicas",
            "Crear interfaces virtuales o contenedores",
            "Pruebas de red y de filtrado por MAC",
        ],
        "icono": '<rect x="3" y="6" width="18" height="10" rx="1.5"/><path d="M7 16v3M11 16v3M15 16v3M19 16v3"/><g fill="currentColor" stroke="none"><circle cx="8" cy="9" r="1.1"/><circle cx="12" cy="11" r="1.1"/><circle cx="16" cy="13" r="1.1"/></g>',
        "campos": [],
    },
    "ipv4-ipv6": {
        "nombre": "Conversor IPv4 <-> IPv6",
        "descripcion": "Convierte una IPv4 a su representacion IPv6 mapeada (::ffff:a.b.c.d) y viceversa",
        "detalle": "Convierte una IPv4 a su forma IPv6 mapeada (::ffff:a.b.c.d) y extrae la IPv4 de una de esas direcciones.",
        "casosUso": [
            "Interpretar logs de servidores en modo dual-stack",
            "Configurar reglas de firewall que mezclan IPv4 e IPv6",
            "Depurar aplicaciones que ven IPs mapeadas",
        ],
        "icono": '<path d="M8 4v11M8 4L3 12h7"/><path d="M20 5c-2.5 0-4.5 2-4.5 5.5V12"/><circle cx="18" cy="13" r="2.5"/><path d="M5 20h14M16 18l3 2-3 2"/>',
        "campos": [
            {"nombre": "ipv4", "tipo": "text", "etiqueta": "IPv4 (ej. 192.168.1.1)"},
            {"nombre": "ipv6", "tipo": "text", "etiqueta": "IPv6 (ej. ::ffff:192.168.1.1)"},
        ],
    },
}


@redesBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="redes", categoriaNombre="Redes", tools=TOOLS)


@redesBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="redes", categoriaNombre="Redes", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="redes", toolSlug=toolSlug, tool=tool)


@redesBp.route("/api/ip-decimal", methods=["POST"])
def apiIpDecimal():
    datos = leerDatos()
    try:
        if datos.get("ip"):
            return jsonify(logic.ipADecimal(datos.get("ip")))
        if datos.get("decimal"):
            return jsonify(logic.decimalAIp(datos.get("decimal")))
        return jsonify({"error": "Indica una IP o un valor decimal"}), 400
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/cidr", methods=["POST"])
def apiCidr():
    datos = leerDatos()
    try:
        return jsonify(logic.calcularSubred(datos.get("cidr", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/subredes", methods=["POST"])
def apiSubredes():
    datos = leerDatos()
    try:
        return jsonify(logic.calcularSubred(datos.get("cidr", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/validar-ip", methods=["POST"])
def apiValidarIp():
    datos = leerDatos()
    return jsonify(logic.validarIp(datos.get("ip", "")))


@redesBp.route("/api/wildcard", methods=["POST"])
def apiWildcard():
    datos = leerDatos()
    try:
        return jsonify(logic.calcularWildcard(datos.get("cidr", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/mac-aleatoria", methods=["POST"])
def apiMacAleatoria():
    return jsonify(logic.generarMacAleatoria())


@redesBp.route("/api/ipv4-ipv6", methods=["POST"])
def apiIpv4Ipv6():
    datos = leerDatos()
    try:
        if datos.get("ipv4"):
            return jsonify(logic.ipv4AIpv6(datos.get("ipv4")))
        if datos.get("ipv6"):
            return jsonify(logic.ipv6AIpv4(datos.get("ipv6")))
        return jsonify({"error": "Indica una IPv4 o una IPv6"}), 400
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
