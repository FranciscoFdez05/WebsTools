// Panel HTTPS de Ajustes. Usa pedirJson() y pintarEstado() de ajustes.js, que se carga antes.
//
// El orden de los botones es el de la unica secuencia que no deja a nadie fuera: emitir el
// certificado (el puerto HTTP no cambia), instalar la CA, comprobar desde el propio aparato
// que se fia de ella y solo entonces activar. Ver tls.py para el porque de cada paso.

document.addEventListener("DOMContentLoaded", () => {
    const seccion = document.getElementById("seccionHttps");
    if (seccion) {
        prepararPanelHttps(seccion);
    }
});

function prepararPanelHttps(seccion) {
    const urls = seccion.dataset;
    const elementos = {
        estado: document.getElementById("estadoHttps"),
        gestion: document.getElementById("bloqueHttpsGestion"),
        puertoHttp: document.getElementById("puertoHttp"),
        puertoHttps: document.getElementById("puertoHttps"),
        estadoPuertos: document.getElementById("estadoPuertos"),
        guardarPuertos: document.getElementById("botonGuardarPuertos"),
        aplicarPuertos: document.getElementById("botonAplicarPuertos"),
        probarPuerto: document.getElementById("botonProbarPuerto"),
        nombres: document.getElementById("nombresHttps"),
        emitir: document.getElementById("botonEmitirCertificado"),
        descargarCa: document.getElementById("enlaceDescargarCa"),
        comprobarAparato: document.getElementById("botonComprobarAparato"),
        probarCertificado: document.getElementById("botonProbarCertificado"),
        activar: document.getElementById("botonActivarHttps"),
        desactivar: document.getElementById("botonDesactivarHttps"),
        estadoCertificado: document.getElementById("estadoCertificado"),
        listaPrueba: document.getElementById("listaPruebaHttps"),
    };
    let estadoActual = null;
    // lo que el usuario escribe no se pisa al refrescar el estado tras otra accion
    let nombresEditados = false;

    elementos.nombres.addEventListener("input", () => {
        nombresEditados = true;
    });

    function leerNombres() {
        return elementos.nombres.value.split(/[\s,;]+/).filter(Boolean);
    }

    function urlHttps(puerto) {
        return `https://${location.hostname}:${puerto}/`;
    }

    function mostrar(elemento, visible) {
        elemento.hidden = !visible;
    }

    function pintarPuertos(e) {
        elementos.puertoHttp.value = e.puertoHttpPedido;
        elementos.puertoHttps.value = e.puertoHttpsPedido;
        // con el HTTPS activo su puerto no se cambia: los aparatos ya apuntan a el
        elementos.puertoHttps.disabled = e.activado;
        mostrar(elementos.aplicarPuertos, e.puertosPendientes);

        if (e.puertosPendientes) {
            pintarEstado(
                elementos.estadoPuertos,
                `Pendiente de aplicar: ahora se publican HTTP ${e.puertoHttp} y HTTPS ${e.puertoHttps}; ` +
                    `tras recrear los contenedores seran HTTP ${e.puertoHttpPedido} y HTTPS ${e.puertoHttpsPedido}. ` +
                    'Pulsa "Aplicar ahora" (actualizacion completa) o ejecuta ./docker-up.sh en el servidor.',
                false,
            );
        } else {
            pintarEstado(elementos.estadoPuertos, `Publicados: HTTP ${e.puertoHttp} y HTTPS ${e.puertoHttps}.`, false);
        }
    }

    function pintarNombres(e) {
        if (!nombresEditados) {
            elementos.nombres.value = (e.nombres.length ? e.nombres : e.nombresSugeridos).join("\n");
        }
        elementos.nombres.readOnly = e.activado;
    }

    function hayCertificadoEmitido(e) {
        return Boolean(e && e.caDisponible && e.nombres.length > 0);
    }

    // Sin certificado el enlace no lleva href: no hay CA que bajar y pulsarlo emite primero.
    function pintarDescargaCa(hayCertificado) {
        if (hayCertificado) {
            elementos.descargarCa.href = urls.caUrl;
            elementos.descargarCa.title = "";
        } else {
            elementos.descargarCa.removeAttribute("href");
            elementos.descargarCa.title = "Emite el certificado y descarga la CA";
        }
    }

    function pintarBotones(e) {
        const hayCertificado = hayCertificadoEmitido(e);
        mostrar(elementos.emitir, !e.activado);
        mostrar(elementos.descargarCa, true);
        pintarDescargaCa(hayCertificado);
        mostrar(elementos.comprobarAparato, hayCertificado);
        mostrar(elementos.probarCertificado, hayCertificado);
        mostrar(elementos.activar, hayCertificado && !e.activado);
        mostrar(elementos.desactivar, e.activado);
        elementos.emitir.textContent = e.nombres.length ? "1. Volver a emitir" : "1. Emitir el certificado";
    }

    function textoEstado(e) {
        if (e.activado) {
            return `HTTPS activo en ${urlHttps(e.puertoHttps)} para ${e.nombres.join(", ")}. ` +
                `El puerto ${e.puertoHttp} sigue en http:// como acceso de rescate.`;
        }
        if (e.caDisponible && e.nombres.length) {
            return `Certificado emitido para ${e.nombres.join(", ")}, HTTPS todavia sin activar. ` +
                "Instala la CA, comprueba este aparato y activalo.";
        }
        return "HTTPS desactivado: todo viaja en claro por http://. Elige los nombres y emite el certificado.";
    }

    function pintar(e) {
        estadoActual = e;
        if (!e.gestionado) {
            mostrar(elementos.gestion, false);
            pintarEstado(
                elementos.estado,
                "El HTTPS solo se gestiona desde aqui en el despliegue con Docker, que trae el contenedor " +
                    "caddy. Con install.sh pon delante tu propio proxy inverso.",
                false,
            );
            return;
        }
        if (!e.proxyDisponible) {
            mostrar(elementos.gestion, false);
            pintarEstado(
                elementos.estado,
                "El proxy no responde: comprueba que el contenedor webtools-caddy esta en marcha " +
                    "(docker compose ps) y recarga la pagina.",
                true,
            );
            return;
        }

        mostrar(elementos.gestion, true);
        let mensaje = textoEstado(e);
        const ips = e.nombres.filter((nombre) => /^[\d.]+$|:/.test(nombre));
        if (ips.length > 1 && e.nombrePorDefecto) {
            // quien entra por IP no manda SNI y Caddy solo puede dar un certificado en ese caso
            mensaje += ` Ojo: entrando por IP solo valida ${e.nombrePorDefecto}; para las demas usa un nombre.`;
        }
        pintarEstado(elementos.estado, mensaje, false);
        pintarPuertos(e);
        pintarNombres(e);
        pintarBotones(e);
    }

    async function cargar() {
        try {
            const { cuerpo, error } = await pedirJson(urls.estadoUrl);
            if (!cuerpo || cuerpo.gestionado === undefined) {
                pintarEstado(elementos.estado, error || "No se pudo consultar el estado del HTTPS", true);
                return;
            }
            pintar(cuerpo);
        } catch (error) {
            pintarEstado(elementos.estado, `Error de red: ${error.message}`, true);
        }
    }

    // Envuelve una accion: deshabilita el boton mientras dura y pinta el error si lo hay.
    function accion(boton, destinoEstado, funcion) {
        boton.addEventListener("click", async () => {
            boton.disabled = true;
            try {
                await funcion();
            } catch (error) {
                pintarEstado(destinoEstado, `Error de red: ${error.message}`, true);
            } finally {
                boton.disabled = false;
            }
        });
    }

    function postJson(url, datos) {
        return pedirJson(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(datos || {}),
        });
    }

    function pintarPrueba(resultado) {
        elementos.listaPrueba.textContent = "";
        resultado.nombres.forEach((prueba) => {
            const item = document.createElement("li");
            item.className = prueba.ok ? "pruebaHttps--ok" : "pruebaHttps--error";
            // textContent: los mensajes llevan texto de errores TLS que no se debe interpretar
            item.textContent = prueba.ok
                ? `${prueba.nombre}: correcto, caduca el ${prueba.caduca} (${prueba.dias} dias)`
                : `${prueba.nombre}: ${prueba.error}`;
            elementos.listaPrueba.append(item);
        });
        mostrar(elementos.listaPrueba, resultado.nombres.length > 0);
    }

    // Devuelve true si el certificado queda emitido, para que la descarga sepa si seguir.
    async function emitirCertificado() {
        pintarEstado(elementos.estadoCertificado, "Emitiendo el certificado...", false);
        const { cuerpo, error } = await postJson(urls.prepararUrl, { nombres: leerNombres() });
        if (error) {
            pintarEstado(elementos.estadoCertificado, error, true);
            return false;
        }
        nombresEditados = false;
        pintar(cuerpo);
        pintarEstado(
            elementos.estadoCertificado,
            "Certificado emitido. Descarga la CA, instalala en cada aparato y comprueba que se fia de ella.",
            false,
        );
        return hayCertificadoEmitido(cuerpo);
    }

    accion(elementos.emitir, elementos.estadoCertificado, emitirCertificado);

    let emitiendoDesdeDescarga = false;
    elementos.descargarCa.addEventListener("click", async (evento) => {
        if (hayCertificadoEmitido(estadoActual)) {
            return; // descarga normal por el href
        }
        evento.preventDefault();
        if (emitiendoDesdeDescarga) {
            return;
        }
        // un <a> no admite disabled: se bloquea a mano para no emitir dos veces
        emitiendoDesdeDescarga = true;
        elementos.descargarCa.setAttribute("aria-disabled", "true");
        elementos.emitir.disabled = true;
        try {
            if (await emitirCertificado()) {
                pintarEstado(
                    elementos.estadoCertificado,
                    "Certificado emitido. Descargando la CA: instalala en cada aparato y comprueba que se fia de ella.",
                    false,
                );
                location.href = urls.caUrl;
            }
        } catch (error) {
            pintarEstado(elementos.estadoCertificado, `Error de red: ${error.message}`, true);
        } finally {
            emitiendoDesdeDescarga = false;
            elementos.descargarCa.removeAttribute("aria-disabled");
            elementos.emitir.disabled = false;
        }
    });

    accion(elementos.comprobarAparato, elementos.estadoCertificado, async () => {
        pintarEstado(elementos.estadoCertificado, "Comprobando este aparato...", false);
        const { cuerpo, error } = await postJson(urls.comprobacionUrl);
        if (error) {
            pintarEstado(elementos.estadoCertificado, error, true);
            return;
        }
        const url = urlHttps(cuerpo.puerto);
        try {
            // la pagina de prueba manda Access-Control-Allow-Origin, asi que un fallo aqui es que
            // el navegador no se fia del certificado (o el puerto no llega), no CORS
            await fetch(url, { mode: "cors", cache: "no-store" });
            pintarEstado(
                elementos.estadoCertificado,
                `Este aparato se fia del certificado en ${url}. Ya puedes activar el HTTPS.`,
                false,
            );
        } catch {
            pintarEstado(
                elementos.estadoCertificado,
                `Este aparato todavia no se fia del certificado, o el puerto ${cuerpo.puerto} no llega ` +
                    "(firewall). Abre la pagina de prueba en una pestana nueva para ver el aviso del navegador.",
                true,
            );
            window.open(url, "_blank", "noopener");
        }
    });

    accion(elementos.probarCertificado, elementos.estadoCertificado, async () => {
        pintarEstado(elementos.estadoCertificado, "Probando el certificado nombre a nombre...", false);
        const { cuerpo, error } = await pedirJson(urls.pruebaUrl);
        if (!cuerpo || cuerpo.error || error) {
            mostrar(elementos.listaPrueba, false);
            pintarEstado(elementos.estadoCertificado, (cuerpo && cuerpo.error) || error, true);
            return;
        }
        pintarPrueba(cuerpo);
        const fallos = cuerpo.nombres.filter((prueba) => !prueba.ok).length;
        pintarEstado(
            elementos.estadoCertificado,
            fallos
                ? `${fallos} nombre(s) no validan contra la CA de WebsTools.`
                : `Certificado correcto para todos los nombres (${cuerpo.modo === "activo" ? "HTTPS activo" : "antes de activar"}).`,
            fallos > 0,
        );
    });

    accion(elementos.activar, elementos.estadoCertificado, async () => {
        pintarEstado(elementos.estadoCertificado, "Activando el HTTPS...", false);
        const { cuerpo, error } = await postJson(urls.cambiarUrl, { activado: true, nombres: leerNombres() });
        if (error) {
            pintarEstado(elementos.estadoCertificado, error, true);
            return;
        }
        nombresEditados = false;
        pintar(cuerpo);
        pintarEstado(elementos.estadoCertificado, `HTTPS activo. Entra por ${urlHttps(cuerpo.puertoHttps)}`, false);
    });

    accion(elementos.desactivar, elementos.estadoCertificado, async () => {
        if (!window.confirm("Desactivar el HTTPS? El puerto HTTPS dejara de servir la aplicacion.")) {
            return;
        }
        const { cuerpo, error } = await postJson(urls.cambiarUrl, { activado: false });
        if (error) {
            pintarEstado(elementos.estadoCertificado, error, true);
            return;
        }
        if (location.protocol === "https:") {
            // esta misma pagina llega por el puerto que se acaba de cerrar
            location.href = `http://${location.hostname}:${cuerpo.puertoHttp}${location.pathname}`;
            return;
        }
        pintar(cuerpo);
        pintarEstado(elementos.estadoCertificado, "HTTPS desactivado. El certificado y la CA se conservan.", false);
    });

    accion(elementos.guardarPuertos, elementos.estadoPuertos, async () => {
        const { cuerpo, error } = await postJson(urls.puertosUrl, {
            puertoHttp: Number(elementos.puertoHttp.value),
            puertoHttps: Number(elementos.puertoHttps.value),
        });
        if (error) {
            pintarEstado(elementos.estadoPuertos, error, true);
            return;
        }
        pintar(cuerpo);
    });

    accion(elementos.aplicarPuertos, elementos.estadoPuertos, async () => {
        const botonCompleta = document.getElementById("botonActualizacionCompleta");
        if (!botonCompleta || !estadoActual) {
            return;
        }
        const aviso =
            "Se recrearan los contenedores (actualizacion completa: tambien trae la version nueva si la hay). " +
            `Al terminar, entra por http://${location.hostname}:${estadoActual.puertoHttpPedido}. Continuar?`;
        if (!window.confirm(aviso)) {
            return;
        }
        // el boton de la seccion Version ya pide la senial al vigilante y sigue el progreso
        botonCompleta.click();
        // el boton vive en el panel Sistema, oculto mientras se esta en Conexion
        if (typeof mostrarPanelAjustes === "function") {
            history.replaceState(null, "", "#sistema");
            mostrarPanelAjustes("sistema");
        }
        botonCompleta.scrollIntoView({ behavior: "smooth", block: "center" });
        pintarEstado(
            elementos.estadoPuertos,
            "Actualizacion completa pedida: sigue el progreso en Sistema > Version.",
            false,
        );
    });

    accion(elementos.probarPuerto, elementos.estadoPuertos, async () => {
        const { cuerpo, error } = await pedirJson(urls.pruebaPuertoUrl);
        if (!cuerpo) {
            pintarEstado(elementos.estadoPuertos, error, true);
            return;
        }
        if (cuerpo.llegaALaApp) {
            pintarEstado(elementos.estadoPuertos, `El puerto ${cuerpo.puerto} sirve WebsTools por HTTPS.`, false);
        } else if (cuerpo.escucha) {
            const detalle = cuerpo.esperado ? cuerpo.error || "no responde como la aplicacion" : "sirve solo la pagina de prueba (HTTPS sin activar)";
            pintarEstado(elementos.estadoPuertos, `El puerto ${cuerpo.puerto} escucha, pero ${detalle}.`, cuerpo.esperado);
        } else {
            pintarEstado(
                elementos.estadoPuertos,
                `El puerto ${cuerpo.puerto} no escucha${cuerpo.esperado ? "" : " (normal: no hay certificado emitido o se ha reiniciado)"}: ${cuerpo.error}`,
                cuerpo.esperado,
            );
        }
    });

    cargar();
}
