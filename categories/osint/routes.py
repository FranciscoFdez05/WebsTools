from flask import Blueprint, jsonify, render_template, request

from entrada import leerDatos
from salida import jsonOrdenado

from . import amenazas, dominios, logic, recon

osintBp = Blueprint("osint", __name__, url_prefix="/osint")

TOOLS = {
    "whois": {
        "nombre": "WHOIS",
        "descripcion": "Consulta los datos de registro publico de un dominio",
        "detalle": "Consulta el registro publico de un dominio: registrador, fechas de alta y caducidad, servidores de nombres y estado.",
        "casosUso": [
            "Saber cuando caduca un dominio",
            "Investigar quien esta detras de un dominio sospechoso",
            "Verificar los datos de tu propio dominio",
        ],
        "icono": '<rect x="2" y="5" width="20" height="14" rx="2"/><circle cx="8" cy="11" r="2"/><path d="M5 16c.5-1.5 1.6-2.2 3-2.2s2.5.7 3 2.2M14 10h5M14 13h4"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio (ej. example.com)"}],
    },
    "dns-lookup": {
        "nombre": "DNS Lookup",
        "descripcion": "Consulta registros DNS de un dominio",
        "detalle": "Consulta los registros DNS de un dominio (A, AAAA, MX, TXT, NS, CNAME y otros).",
        "casosUso": [
            "Comprobar a donde apunta un dominio",
            "Revisar los servidores de correo de un dominio",
            "Verificar registros TXT de validacion",
        ],
        "icono": '<rect x="3" y="3" width="18" height="5" rx="1"/><rect x="3" y="10" width="18" height="5" rx="1"/><path d="M6 5.5h.01M6 12.5h.01M5 19h7"/><circle cx="16" cy="18.5" r="2.5"/><path d="M17.8 20.3L20 22.5"/>',
        "campos": [
            {"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio"},
            {"nombre": "tipoRegistro", "tipo": "select", "etiqueta": "Tipo de registro", "opciones": list(logic.TIPOS_REGISTRO_SOPORTADOS)},
        ],
    },
    "reverse-dns": {
        "nombre": "Reverse DNS",
        "descripcion": "Obtiene el nombre de host asociado a una IP",
        "detalle": "Busca el nombre de host asociado a una IP (registro PTR).",
        "casosUso": [
            "Identificar a quien pertenece una IP de tus logs",
            "Verificar la configuracion de un servidor de correo",
            "Descubrir hosts dentro de un rango",
        ],
        "icono": '<path d="M19.5 9A8 8 0 0 0 5 6.5M4.5 15a8 8 0 0 0 14.5 2.5"/><path d="M5 3v3.5h3.5M19 21v-3.5h-3.5"/><path d="M8.5 12h7"/>',
        "campos": [{"nombre": "ip", "tipo": "text", "etiqueta": "Direccion IP"}],
    },
    "geolocalizacion": {
        "nombre": "Geolocalizacion IP",
        "descripcion": "Obtiene la ubicacion aproximada de una direccion IP",
        "detalle": "Consulta un servicio de geolocalizacion para obtener la ubicacion aproximada de una IP: pais, region, ciudad, coordenadas y proveedor.",
        "casosUso": [
            "Saber desde donde se conecta una IP de tus logs",
            "Detectar accesos desde paises inesperados",
            "Enriquecer informes de incidentes",
        ],
        "icono": '<path d="M12 21s-7-6.2-7-11.5a7 7 0 0 1 14 0C19 14.8 12 21 12 21z"/><circle cx="12" cy="9.5" r="2.5"/>',
        "campos": [{"nombre": "ip", "tipo": "text", "etiqueta": "Direccion IP"}],
    },
    "spf": {
        "nombre": "Comprobar SPF",
        "descripcion": "Comprueba si un dominio tiene un registro SPF publicado",
        "detalle": "Consulta el registro SPF de un dominio, que dice que servidores estan autorizados a enviar correo en su nombre.",
        "casosUso": [
            "Configurar el envio de correo de un dominio",
            "Diagnosticar correos rechazados",
            "Detectar dominios faciles de suplantar",
        ],
        "icono": '<rect x="2" y="5" width="16" height="12" rx="1.5"/><path d="M2.5 6l7.5 6 7.5-6"/><path d="M14.5 19l2 2 5-5"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio"}],
    },
    "dkim": {
        "nombre": "Comprobar DKIM",
        "descripcion": "Comprueba si un dominio tiene un registro DKIM publicado para un selector",
        "detalle": "Consulta si un dominio publica la clave DKIM de un selector, la que usan los servidores para verificar que sus correos estan firmados.",
        "casosUso": [
            "Configurar correctamente el correo de un dominio",
            "Diagnosticar correos que acaban en spam",
            "Auditar la proteccion contra suplantacion",
        ],
        "icono": '<rect x="2" y="5" width="16" height="12" rx="1.5"/><path d="M2.5 6l7.5 6 7.5-6"/><circle cx="17" cy="17" r="2.5"/><path d="M18.8 18.8L22 22M20.5 20.5l-1.2 1.2"/>',
        "campos": [
            {"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio"},
            {"nombre": "selector", "tipo": "text", "etiqueta": "Selector (por defecto 'default')"},
        ],
    },
    "dmarc": {
        "nombre": "Comprobar DMARC",
        "descripcion": "Comprueba si un dominio tiene un registro DMARC publicado",
        "detalle": "Consulta la politica DMARC de un dominio: que deben hacer los receptores con los correos que fallan SPF o DKIM y a quien enviar los informes.",
        "casosUso": [
            "Comprobar si un dominio se puede suplantar facilmente",
            "Revisar la configuracion antes de endurecer la politica",
            "Auditorias de seguridad del correo",
        ],
        "icono": '<rect x="2" y="5" width="16" height="12" rx="1.5"/><path d="M2.5 6l7.5 6 7.5-6"/><path d="M18 13l3.5 1.5V17c0 2.3-1.5 4-3.5 4.7-2-.7-3.5-2.4-3.5-4.7v-2.5z"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio"}],
    },
    "asn-lookup": {
        "nombre": "ASN Lookup",
        "descripcion": "Obtiene el sistema autonomo (ASN) al que pertenece una IP",
        "detalle": "Indica a que sistema autonomo (ASN) pertenece una IP, es decir, que operador o empresa gestiona ese bloque de direcciones.",
        "casosUso": [
            "Identificar el proveedor detras de una IP sospechosa",
            "Agrupar ataques por red de origen",
            "Mapear la infraestructura de una organizacion",
        ],
        "icono": '<circle cx="12" cy="5" r="2.2"/><circle cx="5" cy="18" r="2.2"/><circle cx="19" cy="18" r="2.2"/><path d="M11 7L6 16M13 7l5 9M7.2 18h9.6"/>',
        "campos": [{"nombre": "ip", "tipo": "text", "etiqueta": "Direccion IP"}],
    },
    "cloudflare-ip": {
        "nombre": "Comprobar IP Cloudflare",
        "descripcion": "Comprueba si una IP pertenece a los rangos publicados por Cloudflare",
        "detalle": "Comprueba si una IP pertenece a los rangos publicados por Cloudflare, es decir, si es un proxy suyo y no el servidor real.",
        "casosUso": [
            "Saber si una web se esconde detras de Cloudflare",
            "Interpretar logs donde aparecen IPs de Cloudflare",
            "Configurar listas blancas de origen",
        ],
        "icono": '<path d="M7 18a4 4 0 0 1-.6-8 6 6 0 0 1 11.4 1.5A3.3 3.3 0 0 1 17.5 18z"/><g fill="currentColor" stroke="none"><circle cx="9.5" cy="14.5" r=".9"/><circle cx="12.5" cy="14.5" r=".9"/><circle cx="15.5" cy="14.5" r=".9"/></g>',
        "campos": [{"nombre": "ip", "tipo": "text", "etiqueta": "Direccion IP"}],
    },
    "subdominios": {
        "nombre": "Buscar Subdominios",
        "descripcion": "Busca subdominios conocidos a partir de certificados publicos (Certificate Transparency via crt.sh)",
        "detalle": "Busca subdominios de un dominio en los registros publicos de Certificate Transparency (crt.sh), sin enviar trafico al objetivo.",
        "casosUso": [
            "Descubrir la superficie de ataque de una organizacion",
            "Encontrar servicios olvidados o expuestos",
            "Inventariar tus propios dominios",
        ],
        "icono": '<circle cx="6" cy="6" r="3"/><path d="M6 9v9h5M6 13h5"/><rect x="11" y="11" width="10" height="4" rx="1"/><rect x="11" y="16" width="10" height="4" rx="1"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio (ej. example.com)"}],
    },
    "dns-propagation": {
        "nombre": "DNS Propagation",
        "descripcion": "Consulta un registro DNS contra varios resolvers publicos para comprobar su propagacion",
        "detalle": "Pregunta el mismo registro DNS a varios resolvers publicos para ver si un cambio reciente ya se ha propagado.",
        "casosUso": [
            "Saber si un cambio de DNS ya es visible",
            "Diagnosticar respuestas distintas segun el resolver",
            "Planificar una migracion de servidor",
        ],
        "icono": '<circle cx="12" cy="12" r="1.5"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>',
        "campos": [
            {"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio"},
            {"nombre": "tipoRegistro", "tipo": "select", "etiqueta": "Tipo de registro", "opciones": list(logic.TIPOS_REGISTRO_SOPORTADOS)},
        ],
    },
    "buscar-usuario": {
        "nombre": "Buscar Usuario (Sherlock)",
        "descripcion": "Busca un nombre de usuario en cientos de redes sociales y sitios web, con la lista de sitios del proyecto Sherlock",
        "detalle": "Comprueba en cientos de redes sociales y webs si existe un perfil con un nombre de usuario, usando la lista de sitios del proyecto Sherlock.",
        "casosUso": [
            "Investigar la huella digital de una persona",
            "Comprobar si tu usuario esta libre en otros sitios",
            "Detectar suplantaciones de tu marca",
        ],
        "icono": '<circle cx="9" cy="8" r="4"/><path d="M2 20c0-3.5 3-6 7-6 1.2 0 2.3.2 3.2.6"/><circle cx="17" cy="16" r="3"/><path d="M19.2 18.2L22 21"/>',
        "campos": [
            {"nombre": "usuario", "tipo": "text", "etiqueta": "Nombre de usuario (ej. torvalds)"},
            {"nombre": "alcance", "tipo": "select", "etiqueta": "Sitios (populares: unos 80, rapido; todos: mas de 400, tarda medio minuto)", "opciones": list(recon.ALCANCES_SHERLOCK)},
        ],
    },
    "comprobar-email": {
        "nombre": "Comprobar Email (Holehe)",
        "descripcion": "Comprueba en que servicios esta registrado un email sin avisar a su dueno, con los modulos de holehe",
        "detalle": "Comprueba en que servicios hay una cuenta registrada con un email, usando los modulos de holehe y sin que el titular reciba ningun aviso.",
        "casosUso": [
            "Investigar la huella digital de una direccion",
            "Saber en que sitios usaste tu correo",
            "Verificar la identidad en una investigacion OSINT",
        ],
        "icono": '<circle cx="12" cy="12" r="3.5"/><path d="M15.5 8.5v4.5a2.5 2.5 0 0 0 5 0V12a8.5 8.5 0 1 0-3.5 6.9"/>',
        "campos": [{"nombre": "email", "tipo": "text", "etiqueta": "Email (ej. usuario@example.com)"}],
    },
    "cabeceras-http": {
        "nombre": "Analizar Cabeceras HTTP",
        "descripcion": "Cabeceras de respuesta de un sitio, redirecciones, cookies, tecnologias detectadas y cabeceras de seguridad que faltan",
        "detalle": "Hace una peticion a la web y muestra las cabeceras de respuesta, la cadena de redirecciones, las cookies, las tecnologias detectadas y las cabeceras de seguridad que faltan.",
        "casosUso": [
            "Auditar la configuracion de seguridad de una web",
            "Saber que servidor o framework usa un sitio",
            "Depurar redirecciones y cookies",
        ],
        "icono": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M7 13h10M7 16.5h6"/><g fill="currentColor" stroke="none"><circle cx="6" cy="6.5" r=".8"/><circle cx="8.5" cy="6.5" r=".8"/></g>',
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "URL (ej. https://example.com)"}],
    },
    "escaner-puertos": {
        "nombre": "Escaner de Puertos",
        "descripcion": "Comprueba que puertos TCP acepta conexiones un host: los mas habituales o los que indiques",
        "detalle": "Intenta conectar por TCP a los puertos mas habituales de un host, o a los que indiques, y muestra cuales estan abiertos.",
        "casosUso": [
            "Comprobar que servicios expone un servidor propio",
            "Verificar reglas de firewall",
            "Detectar servicios olvidados en tu red",
        ],
        "icono": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12l6.4-6.4"/><circle cx="15.5" cy="15" r="1" fill="currentColor" stroke="none"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host o IP (ej. 192.168.1.1)"},
            {"nombre": "puertos", "tipo": "text", "etiqueta": f"Puertos (vacio: {len(recon.PUERTOS_COMUNES)} habituales; o 22,80,8000-8100; maximo {recon.MAX_PUERTOS_ESCANEO})"},
        ],
    },
    "transferencia-zona": {
        "nombre": "Transferencia de Zona DNS (AXFR)",
        "descripcion": "Pide la zona completa a cada servidor de nombres del dominio: si alguno la entrega, expone todos sus registros",
        "detalle": "Pide la zona DNS completa (AXFR) a cada servidor de nombres del dominio. Si alguno la entrega, esta mal configurado y expone todos sus registros.",
        "casosUso": [
            "Auditar la configuracion de tus servidores DNS",
            "Comprobar una vulnerabilidad clasica en un pentest",
            "Descubrir todos los hosts de un dominio vulnerable",
        ],
        "icono": '<rect x="2" y="4" width="7" height="16" rx="1.5"/><rect x="15" y="4" width="7" height="16" rx="1.5"/><path d="M4.5 8h2M17.5 8h2M4.5 11h2M17.5 11h2"/><path d="M10 14h4.5M13 12.5l1.5 1.5-1.5 1.5"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio (ej. zonetransfer.me)"}],
    },
    "wayback": {
        "nombre": "Wayback Machine",
        "descripcion": "Capturas historicas de una URL en archive.org: primera, ultimas y anos con capturas",
        "detalle": "Consulta en archive.org las capturas historicas de una URL: la primera, las ultimas y los anos en los que hay copias.",
        "casosUso": [
            "Ver como era una web en el pasado",
            "Recuperar contenido que ya se ha borrado",
            "Investigar la historia de un dominio",
        ],
        "icono": '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 2"/>',
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "URL (ej. example.com)"}],
    },
    "extraer-datos-web": {
        "nombre": "Extraer Datos de una Pagina",
        "descripcion": "Emails, telefonos, perfiles en redes sociales, dominios enlazados, scripts externos y comentarios HTML de una pagina",
        "detalle": "Analiza una pagina y extrae emails, telefonos, perfiles en redes sociales, dominios enlazados, scripts externos y comentarios HTML.",
        "casosUso": [
            "Recopilar contactos de una organizacion",
            "Encontrar dependencias externas de una web",
            "Descubrir comentarios con informacion sensible",
        ],
        "icono": '<rect x="3" y="3" width="18" height="12" rx="2"/><path d="M3 7h18"/><path d="M12 10v8M9 15l3 3 3-3"/><path d="M6 21h12"/>',
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "URL (ej. https://example.com)"}],
    },
    "robots-sitemap": {
        "nombre": "robots.txt y Sitemap",
        "descripcion": "Rutas que un sitio pide no indexar y URLs que publica en su sitemap",
        "detalle": "Lee el robots.txt de un sitio, con las rutas que pide no indexar, y las URLs que publica en su sitemap.",
        "casosUso": [
            "Descubrir rutas que el sitio prefiere ocultar",
            "Revisar el SEO de una web",
            "Listar todas las paginas publicas de un sitio",
        ],
        "icono": '<rect x="5" y="8" width="14" height="11" rx="2"/><path d="M12 8V5.5"/><circle cx="12" cy="4" r="1.3"/><circle cx="9" cy="12.5" r="1.1"/><circle cx="15" cy="12.5" r="1.1"/><path d="M9.5 16h5M3 12v3M21 12v3"/>',
        "campos": [{"nombre": "url", "tipo": "text", "etiqueta": "Sitio (ej. example.com)"}],
    },
    "cabeceras-correo": {
        "nombre": "Analizar Cabeceras de Correo",
        "descripcion": "Reconstruye el camino de un correo, su IP de origen y el resultado de SPF, DKIM y DMARC",
        "detalle": "Lee las cabeceras de un correo (un .eml o las copiadas desde 'ver original') y muestra el camino de servidores con sus retrasos, la IP publica de origen, los resultados de SPF, DKIM y DMARC y quien firma el mensaje. Avisa de las incoherencias tipicas del phishing: Return-Path o Reply-To de otro dominio, firma DKIM ajena o fallos de autenticacion. No hace consultas de red.",
        "casosUso": [
            "Decidir si un correo sospechoso es phishing",
            "Averiguar desde que servidor o IP se envio un mensaje",
            "Depurar por que tus correos llegan a spam",
        ],
        "icono": '<rect x="3" y="5" width="18" height="14" rx="1.5"/><path d="M3 7l9 6 9-6"/><circle cx="18" cy="17" r="3" fill="none"/><path d="M20.2 19.2l1.8 1.8"/>',
        "campos": [
            {"nombre": "archivo", "tipo": "file", "etiqueta": "Archivo .eml", "requerido": False},
            {"nombre": "cabeceras", "tipo": "textarea", "etiqueta": "O pega aqui las cabeceras"},
        ],
    },
    "certificado-tls": {
        "nombre": "Certificado TLS de un Host",
        "descripcion": "Descarga el certificado de un servidor HTTPS y comprueba validez, caducidad y versiones TLS",
        "detalle": "Conecta al servidor, comprueba si un navegador confiaria en el (cadena y nombre) y muestra el certificado: emisor, caducidad y dias restantes, nombres alternativos, clave y huellas. Ademas prueba que versiones de TLS acepta y avisa de las obsoletas (1.0 y 1.1). Admite otros puertos, como 8443 o 993.",
        "casosUso": [
            "Comprobar cuando caduca el certificado de tu web",
            "Detectar servidores que aun aceptan TLS 1.0",
            "Ver que nombres cubre un certificado y quien lo emitio",
        ],
        "icono": '<rect x="4" y="10" width="11" height="10" rx="1.5"/><path d="M6.5 10V7.5a3 3 0 0 1 6 0V10"/><circle cx="18" cy="7" r="3"/><path d="M16.8 7l.9.9 1.6-1.7"/>',
        "campos": [
            {"nombre": "host", "tipo": "text", "etiqueta": "Host (ej. example.com o example.com:8443)", "requerido": True},
            {"nombre": "puerto", "tipo": "number", "etiqueta": "Puerto (ej. 443)"},
        ],
    },
    "contrasena-filtrada": {
        "nombre": "Contrasena Filtrada (Pwned Passwords)",
        "descripcion": "Comprueba si una contrasena aparece en filtraciones conocidas sin enviarla",
        "detalle": "Consulta la base de Have I Been Pwned con k-anonimato: solo se envian los 5 primeros caracteres del SHA-1 de la contrasena y la comparacion se hace en el servidor de WebsTools, con relleno para que ni la longitud de la respuesta delate nada. Indica cuantas veces aparece en filtraciones.",
        "casosUso": [
            "Comprobar si una contrasena que usas ya circula en filtraciones",
            "Validar contrasenas antes de permitirlas en un sistema",
            "Concienciar a usuarios sobre contrasenas reutilizadas",
        ],
        "icono": '<rect x="3" y="9" width="18" height="7" rx="1.5"/><path d="M7 12.5h.01M10 12.5h.01M13 12.5h.01"/><path d="M17 5l2 2M19 5l-2 2M15 19l1.5-1.5L18 19l1.5-1.5L21 19"/>',
        "campos": [{"nombre": "contrasena", "tipo": "password", "etiqueta": "Contrasena"}],
    },
    "listas-negras": {
        "nombre": "Listas Negras (DNSBL)",
        "descripcion": "Comprueba si una IP o un dominio esta en las principales listas negras de spam",
        "detalle": "Consulta una IPv4 en listas como Spamhaus ZEN, SpamCop, Barracuda o UCEPROTECT, y un dominio en Spamhaus DBL, SURBL y URIBL ademas de sus IPs. Muestra en cuales esta listado y el motivo que publica cada lista. Algunas listas rechazan consultas que llegan por resolvers publicos (8.8.8.8); se indica cuando pasa.",
        "casosUso": [
            "Averiguar por que tus correos rebotan o llegan a spam",
            "Revisar la reputacion de la IP de un servidor nuevo",
            "Valorar si una IP o un dominio de un incidente es conocido",
        ],
        "icono": '<path d="M4 5h16M4 10h16M4 15h7M4 20h7"/><circle cx="17.5" cy="17.5" r="3.5"/><path d="M15 20l5-5"/>',
        "campos": [{"nombre": "objetivo", "tipo": "text", "etiqueta": "IPv4 o dominio (ej. 203.0.113.5 o example.com)"}],
    },
    "typosquatting": {
        "nombre": "Detector de Typosquatting",
        "descripcion": "Genera dominios parecidos al tuyo y comprueba cuales estan registrados",
        "detalle": "Crea variantes de un dominio como las que usan los atacantes (letras omitidas, repetidas o cambiadas, teclas vecinas, homoglifos como 0 por o, guiones y otras extensiones) y comprueba cuales resuelven y cuales tienen MX, que es la senal de que pueden enviar o recibir correo de phishing.",
        "casosUso": [
            "Vigilar dominios que imitan al de tu empresa",
            "Preparar una lista de bloqueo de dominios de phishing",
            "Decidir que variantes conviene registrar para protegerte",
        ],
        "icono": '<path d="M3 7h8M3 12h5"/><path d="M13 7h8M16 12h5"/><path d="M5 17h14"/><path d="M10 15l-2 2 2 2M14 15l2 2-2 2"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio (ej. example.com)"}],
    },
    "politicas-dominio": {
        "nombre": "Politicas de Seguridad del Dominio",
        "descripcion": "Revisa CAA, DNSSEC, MTA-STS, TLS-RPT, BIMI y security.txt de un dominio",
        "detalle": "Comprueba las politicas de seguridad que publica un dominio: que autoridades pueden emitir sus certificados (CAA), si su DNS esta firmado (DNSSEC), si exige TLS al recibir correo (MTA-STS y TLS-RPT), su logotipo verificado (BIMI) y su contacto de seguridad (security.txt) con su caducidad. Da una puntuacion de cuantas tiene.",
        "casosUso": [
            "Auditar la configuracion de tu propio dominio",
            "Encontrar a quien avisar de una vulnerabilidad (security.txt)",
            "Comparar la madurez de seguridad de varios proveedores",
        ],
        "icono": '<path d="M12 3l8 3v6c0 4.5-3.5 7.8-8 9-4.5-1.2-8-4.5-8-9V6z"/><path d="M8.5 10h7M8.5 13h7M8.5 16h4"/>',
        "campos": [{"nombre": "dominio", "tipo": "text", "etiqueta": "Dominio (ej. example.com)"}],
    },
    "buscar-cve": {
        "nombre": "Buscador de CVE",
        "descripcion": "Gravedad, probabilidad de explotacion y productos afectados de una vulnerabilidad",
        "detalle": "Busca un CVE en la NVD y muestra su descripcion, puntuacion CVSS, versiones afectadas y referencias, la probabilidad de que se explote en los proximos 30 dias (EPSS) y si la CISA confirma que ya se esta explotando (KEV). Con el nombre de un producto lista sus vulnerabilidades mas recientes.",
        "casosUso": [
            "Decidir que parches aplicar primero",
            "Comprobar si te afecta una vulnerabilidad que sale en las noticias",
            "Ver los fallos conocidos de la version que anuncia un servicio",
        ],
        "icono": '<path d="M8 9a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0z"/><path d="M12 9v9M9 5.5L7.5 3.5M15 5.5l1.5-2M8 10L4 8M16 10l4-2M8 13H3.5M16 13h4.5M8.5 16L5 19M15.5 16l3.5 3"/>',
        "campos": [{"nombre": "consulta", "tipo": "text", "etiqueta": "CVE o producto (ej. CVE-2021-44228 u OpenSSH 8.2)"}],
    },
    "reputacion": {
        "nombre": "Reputacion de Hash, IP o Dominio",
        "descripcion": "Consulta VirusTotal y AbuseIPDB para saber si un hash, una IP o un dominio es malicioso",
        "detalle": "Pregunta a VirusTotal cuantos antivirus detectan un hash, una IP o un dominio y, para las IPs, a AbuseIPDB cuantas veces se ha denunciado. Solo se envia el dato que escribes, nunca un archivo. Necesita tu propia clave de API, gratuita en los dos servicios.",
        "casosUso": [
            "Saber si un archivo descargado es malware a partir de su SHA256",
            "Comprobar una IP que aparece en los logs de tu servidor",
            "Valorar un dominio que llega en un correo sospechoso",
        ],
        "icono": '<path d="M12 3l7 3v5c0 5-3.2 8.6-7 10-3.8-1.4-7-5-7-10V6z"/><path d="M8.5 15v-2M12 15V9M15.5 15v-4"/>',
        "campos": [
            {"nombre": "objetivo", "tipo": "text", "etiqueta": "Hash, IP o dominio", "requerido": True},
            {"nombre": "claveVirusTotal", "tipo": "password", "etiqueta": "Clave de VirusTotal (vacia usa la del servidor, si la hay)"},
            {"nombre": "claveAbuseIpdb", "tipo": "password", "etiqueta": "Clave de AbuseIPDB (solo para IPs; vacia usa la del servidor, si la hay)"},
        ],
    },
}


@osintBp.route("/")
def index():
    return render_template("categoria.html", categoriaSlug="osint", categoriaNombre="OSINT", tools=TOOLS)


@osintBp.route("/<toolSlug>")
def herramienta(toolSlug):
    tool = TOOLS.get(toolSlug)
    if tool is None:
        return render_template("categoria.html", categoriaSlug="osint", categoriaNombre="OSINT", tools=TOOLS), 404
    return render_template("herramienta.html", categoriaSlug="osint", toolSlug=toolSlug, tool=tool)


@osintBp.route("/api/whois", methods=["POST"])
def apiWhois():
    datos = leerDatos()
    try:
        return jsonify(logic.whoisLookup(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/dns-lookup", methods=["POST"])
def apiDnsLookup():
    datos = leerDatos()
    try:
        return jsonify(logic.dnsLookup(datos.get("dominio", ""), datos.get("tipoRegistro", "A")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/reverse-dns", methods=["POST"])
def apiReverseDns():
    datos = leerDatos()
    try:
        return jsonify(logic.reverseDnsLookup(datos.get("ip", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/geolocalizacion", methods=["POST"])
def apiGeolocalizacion():
    datos = leerDatos()
    try:
        return jsonify(logic.geolocalizarIp(datos.get("ip", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/spf", methods=["POST"])
def apiSpf():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarSpf(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/dkim", methods=["POST"])
def apiDkim():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarDkim(datos.get("dominio", ""), datos.get("selector", "default")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/dmarc", methods=["POST"])
def apiDmarc():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarDmarc(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/asn-lookup", methods=["POST"])
def apiAsnLookup():
    datos = leerDatos()
    try:
        return jsonify(logic.buscarAsn(datos.get("ip", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/cloudflare-ip", methods=["POST"])
def apiCloudflareIp():
    datos = leerDatos()
    try:
        return jsonify(logic.esIpCloudflare(datos.get("ip", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/subdominios", methods=["POST"])
def apiSubdominios():
    datos = leerDatos()
    try:
        return jsonify(logic.buscarSubdominios(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/dns-propagation", methods=["POST"])
def apiDnsPropagation():
    datos = leerDatos()
    try:
        return jsonify(logic.comprobarPropagacionDns(datos.get("dominio", ""), datos.get("tipoRegistro", "A")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/buscar-usuario", methods=["POST"])
def apiBuscarUsuario():
    datos = leerDatos()
    try:
        return jsonify(recon.buscarUsuario(datos.get("usuario", ""), datos.get("alcance", "populares")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/comprobar-email", methods=["POST"])
def apiComprobarEmail():
    datos = leerDatos()
    try:
        return jsonify(recon.comprobarEmail(datos.get("email", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/cabeceras-http", methods=["POST"])
def apiCabecerasHttp():
    datos = leerDatos()
    try:
        return jsonify(recon.analizarCabecerasHttp(datos.get("url", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/escaner-puertos", methods=["POST"])
def apiEscanerPuertos():
    datos = leerDatos()
    try:
        host = datos.get("host", "").strip()
        if host:
            # el escaner abre conexiones desde el servidor: sin esto sirve para sondear su red interna
            ipValidada = recon.verificarHostPermitido(host)
        else:
            ipValidada = None
        return jsonify(recon.escanearPuertos(host, datos.get("puertos", ""), ipValidada))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/transferencia-zona", methods=["POST"])
def apiTransferenciaZona():
    datos = leerDatos()
    try:
        return jsonify(recon.comprobarTransferenciaZona(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/wayback", methods=["POST"])
def apiWayback():
    datos = leerDatos()
    try:
        return jsonify(recon.consultarWayback(datos.get("url", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/extraer-datos-web", methods=["POST"])
def apiExtraerDatosWeb():
    datos = leerDatos()
    try:
        return jsonify(recon.extraerDatosPagina(datos.get("url", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/robots-sitemap", methods=["POST"])
def apiRobotsSitemap():
    datos = leerDatos()
    try:
        return jsonify(recon.analizarRobotsSitemap(datos.get("url", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/cabeceras-correo", methods=["POST"])
def apiCabecerasCorreo():
    archivo = request.files.get("archivo")
    if archivo is not None and archivo.filename:
        texto = archivo.read().decode("utf-8", errors="replace")
    else:
        texto = leerDatos().get("cabeceras", "")
    try:
        return jsonify(dominios.analizarCabecerasCorreo(texto))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/certificado-tls", methods=["POST"])
def apiCertificadoTls():
    datos = leerDatos()
    try:
        return jsonify(dominios.certificadoTlsHost(datos.get("host", ""), datos.get("puerto", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/contrasena-filtrada", methods=["POST"])
def apiContrasenaFiltrada():
    datos = leerDatos()
    try:
        return jsonify(dominios.comprobarContrasenaFiltrada(datos.get("contrasena", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/listas-negras", methods=["POST"])
def apiListasNegras():
    datos = leerDatos()
    try:
        return jsonify(dominios.comprobarListasNegras(datos.get("objetivo", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/typosquatting", methods=["POST"])
def apiTyposquatting():
    datos = leerDatos()
    try:
        return jsonify(dominios.buscarTyposquatting(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/buscar-cve", methods=["POST"])
def apiBuscarCve():
    datos = leerDatos()
    try:
        return jsonOrdenado(amenazas.buscarCve(datos.get("consulta", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/reputacion", methods=["POST"])
def apiReputacion():
    datos = leerDatos()
    try:
        return jsonOrdenado(amenazas.consultarReputacion(datos.get("objetivo", ""), datos.get("claveVirusTotal", ""), datos.get("claveAbuseIpdb", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400


@osintBp.route("/api/politicas-dominio", methods=["POST"])
def apiPoliticasDominio():
    datos = leerDatos()
    try:
        return jsonify(dominios.comprobarPoliticasDominio(datos.get("dominio", "")))
    except ValueError as error:
        return jsonify({"error": str(error)}), 400
