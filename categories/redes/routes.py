from flask import Blueprint, jsonify, render_template

import acceso_ajustes
from entrada import leerDatos

from . import diagnostico, logic, reconocimiento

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
    "wake-on-lan": {
        "nombre": "Wake-on-LAN",
        "descripcion": "Enciende un equipo de la red local enviandole un paquete magico",
        "detalle": "Envia por UDP el paquete magico de Wake-on-LAN (6 bytes FF y 16 veces la MAC) a la direccion de broadcast. El equipo debe tener WoL activado en la BIOS y en la tarjeta de red. Solo funciona con WebsTools instalado con systemd: en Docker el broadcast no sale de la red del contenedor.",
        "casosUso": [
            "Encender un servidor o un NAS de casa sin ir hasta el",
            "Arrancar un PC de la oficina antes de conectarte por escritorio remoto",
            "Comprobar si WoL esta bien configurado en un equipo",
        ],
        "icono": '<path d="M12 3v8"/><path d="M7.5 6.2a7 7 0 1 0 9 0"/><path d="M3 21h4M10 21h4M17 21h4"/>',
        "campos": [
            {"nombre": "mac", "tipo": "text", "etiqueta": "MAC del equipo (ej. AA:BB:CC:DD:EE:FF)", "requerido": True},
            {"nombre": "broadcast", "tipo": "text", "etiqueta": "Broadcast (ej. 192.168.1.255)"},
            {"nombre": "puerto", "tipo": "number", "etiqueta": "Puerto UDP (ej. 9)"},
        ],
    },
    "fabricante-mac": {
        "nombre": "Fabricante por MAC",
        "descripcion": "Identifica el fabricante de una o varias direcciones MAC (OUI del IEEE)",
        "detalle": "Busca el prefijo de cada MAC en la base OUI del IEEE (MA-L, MA-M y MA-S), embebida y sin conexion, e indica si es multicast o administrada localmente (aleatoria o virtual).",
        "casosUso": [
            "Identificar dispositivos desconocidos en la tabla ARP o en el DHCP",
            "Detectar MAC aleatorias de moviles o maquinas virtuales",
            "Revisar un inventario de red",
        ],
        "icono": '<rect x="3" y="7" width="12" height="9" rx="1.5"/><path d="M6 16v3M9 16v3M12 16v3"/><circle cx="17.5" cy="7.5" r="3.5"/><path d="M20 10l2.5 2.5"/>',
        "campos": [{"nombre": "macs", "tipo": "textarea", "etiqueta": "MAC, una por linea (ej. 00:1A:2B:3C:4D:5E)"}],
    },
    "vlsm": {
        "nombre": "Calculadora VLSM",
        "descripcion": "Reparte una red IPv4 en subredes de tamano variable segun los hosts de cada una",
        "detalle": "Asigna a cada subred el bloque mas pequeno en el que caben sus hosts, de mayor a menor para no fragmentar la red, y muestra mascara, rango de hosts, broadcast, desperdicio y espacio libre.",
        "casosUso": [
            "Planificar VLAN de departamentos con tamanos distintos",
            "Aprovechar al maximo un rango de direcciones escaso",
            "Resolver ejercicios de subnetting VLSM",
        ],
        "icono": '<rect x="3" y="4" width="18" height="16" rx="1.5"/><path d="M11 4v16M11 12h10M16 12v8M16 16h5"/>',
        "campos": [
            {"nombre": "red", "tipo": "text", "etiqueta": "Red base (ej. 192.168.1.0/24)", "requerido": True},
            {"nombre": "subredes", "tipo": "textarea", "etiqueta": "Subredes, una por linea: nombre: hosts (ej. Ventas: 50)", "requerido": True},
        ],
    },
    "agregar-cidr": {
        "nombre": "Agregar CIDRs",
        "descripcion": "Une una lista de IPs, CIDRs y rangos en el menor numero de bloques",
        "detalle": "Elimina duplicados y bloques contenidos en otros y junta los contiguos (supernetting). Admite IPv4 e IPv6, IPs sueltas, CIDRs y rangos inicio-fin.",
        "casosUso": [
            "Simplificar una lista de bloqueo del firewall",
            "Resumir rutas antes de anunciarlas",
            "Convertir rangos inicio-fin en CIDRs",
        ],
        "icono": '<path d="M4 5h5M4 10h5M4 15h5M4 20h5"/><path d="M9 5c4 0 4 7.5 6 7.5M9 20c4 0 4-7.5 6-7.5M9 10c2 0 3 2.5 6 2.5M9 15c2 0 3-2.5 6-2.5"/><path d="M15 12.5h5"/>',
        "campos": [{"nombre": "entradas", "tipo": "textarea", "etiqueta": "IPs, CIDRs o rangos, una por linea (ej. 10.0.0.0/25)"}],
    },
    "ip-en-rangos": {
        "nombre": "IP en Lista de Rangos",
        "descripcion": "Comprueba en que rangos de una lista esta incluida cada IP",
        "detalle": "Para cada IP indica si pertenece a alguno de los rangos (IPs, CIDRs o rangos inicio-fin) y a cuales, por ejemplo para cruzar IPs de un log con una lista de redes.",
        "casosUso": [
            "Ver si las IPs de un log pertenecen a una lista de bloqueo",
            "Comprobar si un cliente esta en las redes permitidas",
            "Cruzar IPs con los rangos de un proveedor cloud",
        ],
        "icono": '<path d="M3 6h10M3 12h10M3 18h10"/><circle cx="17.5" cy="12" r="3.5"/><path d="M16 12l1.2 1.2 2-2.2"/>',
        "campos": [
            {"nombre": "ips", "tipo": "textarea", "etiqueta": "IPs a comprobar, una por linea", "requerido": True},
            {"nombre": "rangos", "tipo": "textarea", "etiqueta": "Rangos, uno por linea (ej. 10.0.0.0/8)", "requerido": True},
        ],
    },
    "ping": {
        "nombre": "Ping",
        "descripcion": "Comprueba desde el servidor si un host responde y con que latencia",
        "detalle": "Envia pings ICMP desde el servidor de WebsTools y muestra si el destino responde, la perdida de paquetes y la latencia minima, media y maxima. Las IPs publicas se pueden sondear libremente; las de la red interna solo con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Comprobar si un servidor o un equipo de la LAN esta encendido",
            "Medir la latencia hacia un servicio desde el servidor",
            "Distinguir un fallo de red de un fallo de la aplicacion",
        ],
        "icono": '<circle cx="5" cy="12" r="2"/><circle cx="19" cy="12" r="2"/><path d="M7.5 12h9"/><path d="M9 8.5c1.8-1.2 4.2-1.2 6 0M9 15.5c1.8 1.2 4.2 1.2 6 0"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. example.com)", "requerido": True},
            {"nombre": "paquetes", "tipo": "number", "etiqueta": "Paquetes (1-10)", "defecto": "4"},
        ],
    },
    "traceroute": {
        "nombre": "Traceroute",
        "descripcion": "Muestra los saltos de red desde el servidor hasta un destino",
        "detalle": "Lista los routers por los que pasa el trafico desde el servidor hasta el destino, con la latencia de cada salto, para localizar donde se corta o se ralentiza la conexion. Las IPs internas solo con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Localizar en que punto se pierde la conexion con un servicio",
            "Ver por que proveedores pasa el trafico",
            "Detectar saltos con latencia anormal",
        ],
        "icono": '<circle cx="4" cy="19" r="1.8"/><circle cx="10" cy="12" r="1.8"/><circle cx="14" cy="16" r="1.8"/><circle cx="20" cy="5" r="1.8"/><path d="M5.3 17.6l3.4-4.2M11.5 13.2l1.2 1.6M15.2 14.6l3.8-8"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. example.com)", "requerido": True},
            {"nombre": "saltos", "tipo": "number", "etiqueta": "Saltos maximos (1-30)", "defecto": "20"},
        ],
    },
    "barrido-lan": {
        "nombre": "Barrido de la LAN",
        "descripcion": "Descubre los equipos activos de una red local (requiere sesion de Ajustes)",
        "detalle": "Hace ping a cada direccion de una red privada (como mucho una /24) y, opcionalmente, prueba puertos habituales para encontrar equipos que no contestan al ping. Muestra nombre, latencia y puertos abiertos, y la MAC y el fabricante si WebsTools esta instalado con systemd en la propia LAN. Solo funciona con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Inventariar los dispositivos conectados a tu red",
            "Encontrar la IP de una impresora, una camara o una Raspberry Pi",
            "Detectar equipos desconocidos en la LAN",
        ],
        "icono": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6-6"/><circle cx="16" cy="15" r="1" fill="currentColor"/><circle cx="8" cy="9" r="1" fill="currentColor"/>',
        "campos": [
            {"nombre": "red", "tipo": "text", "etiqueta": "Red (ej. 192.168.1.0/24)", "requerido": True},
            {"nombre": "modo", "tipo": "select", "etiqueta": "Modo", "opciones": list(diagnostico.MODOS_BARRIDO)},
        ],
    },
    "banner-servicios": {
        "nombre": "Banner de Servicios",
        "descripcion": "Lee el saludo de puertos TCP para identificar el servicio y su version",
        "detalle": "Conecta desde el servidor a uno o varios puertos TCP (hasta 20), lee lo que el servicio envia al conectar y, si no dice nada, le hace una peticion HTTP HEAD. Reconoce SSH, HTTP, SMTP, FTP, POP3, IMAP, MySQL/MariaDB, Redis y VNC y muestra el banner completo. Las IPs internas solo con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Comprobar que version de OpenSSH o de servidor de correo expone un equipo",
            "Identificar que hay detras de un puerto abierto desconocido",
            "Verificar que un servicio no anuncia su version al publico",
        ],
        "icono": '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M7 10l3 2-3 2M12 15h5"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. example.com)", "requerido": True},
            {"nombre": "puertos", "tipo": "text", "etiqueta": f"Puertos (ej. 21,22,25,80; maximo {reconocimiento.MAX_PUERTOS_BANNER})", "requerido": True},
        ],
    },
    "huella-ttl": {
        "nombre": "Huella de SO por TTL",
        "descripcion": "Estima el sistema operativo de un host por el TTL de sus respuestas al ping",
        "detalle": "Hace ping desde el servidor y, a partir del TTL de las respuestas, deduce el TTL inicial (64, 128 o 255), los saltos recorridos y la familia de sistema que suele usarlo: Linux/macOS, Windows o equipo de red. Es orientativo. Las IPs internas solo con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Saber de un vistazo si un equipo es Windows o Linux",
            "Distinguir un router de un servidor en un rango",
            "Estimar a cuantos saltos esta un host",
        ],
        "icono": '<path d="M12 3a9 9 0 0 1 9 9M12 7a5 5 0 0 1 5 5M3 12a9 9 0 0 0 9 9M7 12a5 5 0 0 0 5 5"/><circle cx="12" cy="12" r="1.6"/>',
        "campos": [{"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. example.com)", "requerido": True}],
    },
    "nmap": {
        "nombre": "Escaner nmap",
        "descripcion": "Escanea un host con nmap: puertos abiertos, servicio y version",
        "detalle": "Ejecuta nmap en el servidor con perfiles fijos de escaneo TCP connect (sin root): los 100 puertos mas habituales, con deteccion de version, los 1000 mas habituales o los puertos que indiques. Muestra servicio, producto, version y las pistas de sistema operativo que da nmap. Las IPs internas solo con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Auditar que servicios y versiones expone un servidor propio",
            "Detectar software desactualizado antes de que lo haga otro",
            "Comprobar el efecto de un cambio en el firewall",
        ],
        "icono": '<circle cx="10.5" cy="10.5" r="6.5"/><path d="M15.2 15.2L21 21"/><path d="M7.5 10.5h6M10.5 7.5v6"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. scanme.nmap.org)", "requerido": True},
            {"nombre": "perfil", "tipo": "select", "etiqueta": "Perfil", "opciones": list(reconocimiento.PERFILES_NMAP_DISPONIBLES), "defecto": "servicios"},
            {"nombre": "puertos", "tipo": "text", "etiqueta": f"Puertos, solo con puertos-indicados (ej. 22,80,8000-8100; maximo {reconocimiento.MAX_PUERTOS_NMAP})"},
        ],
    },
    "descubrir-servicios": {
        "nombre": "Descubrir Servicios de la LAN",
        "descripcion": "Lista los dispositivos que se anuncian por SSDP (UPnP) y mDNS (requiere sesion de Ajustes)",
        "detalle": "Envia una busqueda SSDP y una consulta mDNS a la red local y recoge durante unos segundos las respuestas: routers, impresoras, Chromecast, televisores, NAS, altavoces y demas dispositivos que se anuncian solos, con su nombre, los servicios que ofrecen y la URL de su descripcion UPnP. Solo funciona con la sesion de Ajustes iniciada y con WebsTools instalado en la propia LAN (en Docker el multicast no sale del contenedor).",
        "casosUso": [
            "Encontrar impresoras, NAS y dispositivos multimedia de la red",
            "Detectar routers con UPnP activo",
            "Ver que anuncian de si mismos los dispositivos IoT",
        ],
        "icono": '<circle cx="12" cy="12" r="2"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>',
        "campos": [
            {"nombre": "espera", "tipo": "number", "etiqueta": f"Segundos escuchando (1-{reconocimiento.MAX_ESPERA_DESCUBRIMIENTO})", "defecto": str(reconocimiento.ESPERA_DESCUBRIMIENTO_POR_DEFECTO)},
        ],
    },
    "nombre-netbios": {
        "nombre": "Nombres NetBIOS",
        "descripcion": "Nombre de equipo, grupo de trabajo y MAC de equipos Windows y Samba (requiere sesion de Ajustes)",
        "detalle": "Envia una consulta NBSTAT (UDP 137) a una IP privada o a todas las de una red privada (como mucho una /24) y muestra el nombre de cada equipo, su grupo de trabajo o dominio, si comparte archivos, el usuario si lo anuncia y la MAC con su fabricante. Solo funciona con la sesion de Ajustes iniciada.",
        "casosUso": [
            "Poner nombre a las IPs de la LAN",
            "Encontrar equipos Windows y NAS con Samba",
            "Saber el grupo de trabajo o dominio de un equipo",
        ],
        "icono": '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M8 20h8M12 16v4"/><path d="M7 8h6M7 11h10"/>',
        "campos": [
            {"nombre": "objetivo", "tipo": "text", "etiqueta": "IP o red privada (ej. 192.168.1.20 o 192.168.1.0/24)", "requerido": True},
            {"nombre": "espera", "tipo": "number", "etiqueta": f"Segundos esperando respuestas (1-{reconocimiento.MAX_ESPERA_NETBIOS})", "defecto": str(reconocimiento.ESPERA_NETBIOS_POR_DEFECTO)},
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


@redesBp.route("/api/wake-on-lan", methods=["POST"])
def apiWakeOnLan():
    datos = leerDatos()
    try:
        return jsonify(logic.enviarWakeOnLan(datos.get("mac", ""), datos.get("broadcast", ""), datos.get("puerto", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/fabricante-mac", methods=["POST"])
def apiFabricanteMac():
    datos = leerDatos()
    try:
        return jsonify(logic.buscarFabricantesMac(datos.get("macs", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
    except logic.SinBaseOui as error:
        return jsonify({"error": str(error)}), 503


@redesBp.route("/api/vlsm", methods=["POST"])
def apiVlsm():
    datos = leerDatos()
    try:
        return jsonify(logic.calcularVlsm(datos.get("red", ""), datos.get("subredes", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/agregar-cidr", methods=["POST"])
def apiAgregarCidr():
    datos = leerDatos()
    try:
        return jsonify(logic.agregarCidrs(datos.get("entradas", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/ip-en-rangos", methods=["POST"])
def apiIpEnRangos():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarIpsEnRangos(datos.get("ips", ""), datos.get("rangos", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


def _ejecutarDiagnostico(funcion, *argumentos):
    """Ejecuta ping, traceroute o barrido con la sesion de Ajustes de la peticion.

    La sesion decide si se puede sondear la red interna; sin ella responde 403.
    """
    try:
        return jsonify(funcion(*argumentos, conSesion=acceso_ajustes.peticionAutenticada()))
    except diagnostico.SinSesionAjustes as error:
        return jsonify({"error": str(error)}), 403
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@redesBp.route("/api/ping", methods=["POST"])
def apiPing():
    datos = leerDatos()
    return _ejecutarDiagnostico(diagnostico.hacerPing, datos.get("host", ""), datos.get("paquetes", 4))


@redesBp.route("/api/traceroute", methods=["POST"])
def apiTraceroute():
    datos = leerDatos()
    return _ejecutarDiagnostico(diagnostico.hacerTraceroute, datos.get("host", ""), datos.get("saltos", diagnostico.SALTOS_TRACEROUTE_POR_DEFECTO))


@redesBp.route("/api/barrido-lan", methods=["POST"])
def apiBarridoLan():
    datos = leerDatos()
    return _ejecutarDiagnostico(diagnostico.barrerRed, datos.get("red", ""), datos.get("modo", "icmp"))


@redesBp.route("/api/banner-servicios", methods=["POST"])
def apiBannerServicios():
    datos = leerDatos()
    return _ejecutarDiagnostico(reconocimiento.leerBanners, datos.get("host", ""), datos.get("puertos", ""))


@redesBp.route("/api/huella-ttl", methods=["POST"])
def apiHuellaTtl():
    datos = leerDatos()
    return _ejecutarDiagnostico(reconocimiento.huellaPorTtl, datos.get("host", ""))


@redesBp.route("/api/nmap", methods=["POST"])
def apiNmap():
    datos = leerDatos()
    return _ejecutarDiagnostico(reconocimiento.escanearConNmap, datos.get("host", ""), datos.get("perfil", "servicios"), datos.get("puertos", ""))


@redesBp.route("/api/descubrir-servicios", methods=["POST"])
def apiDescubrirServicios():
    datos = leerDatos()
    return _ejecutarDiagnostico(reconocimiento.descubrirServicios, datos.get("espera", reconocimiento.ESPERA_DESCUBRIMIENTO_POR_DEFECTO))


@redesBp.route("/api/nombre-netbios", methods=["POST"])
def apiNombreNetbios():
    datos = leerDatos()
    return _ejecutarDiagnostico(reconocimiento.consultarNetbios, datos.get("objetivo", ""), datos.get("espera", reconocimiento.ESPERA_NETBIOS_POR_DEFECTO))
