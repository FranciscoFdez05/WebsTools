// Errores de JavaScript del navegador del administrador, enviados al panel Dev.
//
// Se carga en el <head> como script clasico (ni module ni defer): asi escucha antes de que
// corra ningun otro script de la pagina y no se pierde un fallo temprano. Solo lo incluye
// base.html con panelDev, y la ruta que recibe los errores esta protegida como Ajustes.
// Cada error distinto se envia una vez por pagina, con un tope, para que uno dentro de un
// bucle o de un setInterval no dispare cientos de peticiones.
(() => {
    const script = document.currentScript;
    const url = script && script.dataset.apiUrl;
    if (!url) {
        return;
    }

    const MAX_ENVIOS_POR_PAGINA = 20;
    const enviados = new Set();

    function enviar(mensaje, ubicacion, traza) {
        const contexto = ubicacion ? `${location.pathname} - ${ubicacion}` : location.pathname;
        const clave = `${contexto}|${mensaje}`;
        if (enviados.has(clave) || enviados.size >= MAX_ENVIOS_POR_PAGINA) {
            return;
        }
        enviados.add(clave);

        // keepalive: el error puede ocurrir justo al salir de la pagina y la peticion no
        // debe cancelarse con ella
        fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ contexto, mensaje, traza }),
            keepalive: true,
        })
            .then((respuesta) => (respuesta.ok ? respuesta.json() : null))
            .then((cuerpo) => {
                if (cuerpo && typeof cuerpo.total === "number") {
                    actualizarContador(cuerpo.total);
                }
            })
            .catch(() => {
                // servidor caido o reiniciandose: reportarlo generaria otro error que reportar
            });
    }

    // el boton Dev ya pintado en la cabecera refleja el error sin recargar la pagina
    function actualizarContador(total) {
        const contador = document.getElementById("contadorDev");
        const boton = document.getElementById("botonDev");
        if (!contador || !boton) {
            return;
        }
        contador.textContent = String(total);
        contador.hidden = total === 0;
        boton.classList.toggle("botonDev--conErrores", total > 0);
    }

    function textoDe(valor) {
        if (valor instanceof Error) {
            return { mensaje: `${valor.name}: ${valor.message}`, traza: valor.stack || "" };
        }
        try {
            return { mensaje: typeof valor === "string" ? valor : JSON.stringify(valor), traza: "" };
        } catch (error) {
            return { mensaje: String(valor), traza: "" };
        }
    }

    window.addEventListener("error", (evento) => {
        // sin ErrorEvent es la carga fallida de una imagen o un script, no un error de JS
        if (!(evento instanceof ErrorEvent)) {
            return;
        }
        const ubicacion = evento.filename ? `${evento.filename}:${evento.lineno}:${evento.colno}` : "";
        const { mensaje, traza } = evento.error ? textoDe(evento.error) : { mensaje: evento.message, traza: "" };
        enviar(mensaje || "Error de JavaScript sin mensaje", ubicacion, traza);
    });

    window.addEventListener("unhandledrejection", (evento) => {
        const { mensaje, traza } = textoDe(evento.reason);
        enviar(`Promesa rechazada sin capturar: ${mensaje || "sin motivo"}`, "", traza);
    });
})();
