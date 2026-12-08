// "URL Directa de Video (VLC)": copia la URL de WebsTools que emite el video con audio y
// muestra los streams en curso para finalizar los que ya no se usan. Reutiliza
// crearElemento, crearValor, copiarTexto y confirmarEnBoton, que define herramienta.js.

const TEXTO_BOTON_COPIAR_VLC = "Copiar URL para VLC";
const URL_LISTA_STREAMS_VLC = "/utilidades/streams-vlc";
const MS_REFRESCO_STREAMS_VLC = 5000;

window.renderizadoresResultado = {
    ...(window.renderizadoresResultado || {}),
    "url-directa-video": pintarUrlDirectaVideo,
};

function pintarUrlDirectaVideo(resultado) {
    // el servidor da una ruta relativa: con el origen de esta pagina VLC llega al mismo WebsTools
    const urlVlc = new URL(resultado.urlVlc, window.location.origin).href;
    const contenedor = crearElemento("div");
    const boton = crearElemento("button", "botonAccion botonCopiarVlc", TEXTO_BOTON_COPIAR_VLC);
    boton.type = "button";
    boton.addEventListener("click", async () => {
        const copiado = await copiarTexto(urlVlc);
        confirmarEnBoton(boton, copiado ? "Copiada" : "No se pudo copiar", TEXTO_BOTON_COPIAR_VLC);
    });
    contenedor.append(boton, crearValor({ ...resultado, urlVlc }));
    return contenedor;
}

// --- panel de streams activos -------------------------------------------------

function crearFilaStreamVlc(stream, alFinalizar) {
    const fila = document.createElement("tr");
    const inicio = new Date(stream.inicio).toLocaleTimeString();
    // el servidor ya no publica la IP de los demas equipos, solo si el stream es de este
    const equipo = stream.propio ? "Este equipo" : "Otro equipo";
    [stream.titulo, stream.calidad, equipo, inicio, String(stream.megasEnviados)].forEach((texto) => {
        fila.appendChild(crearElemento("td", "", texto));
    });
    const boton = crearElemento("button", "botonSecundario botonSecundario--pequeno", "Finalizar");
    boton.type = "button";
    if (!stream.propio) {
        boton.title = "Solo lo puede finalizar el equipo que lo abrio o el administrador";
    }
    boton.addEventListener("click", () => alFinalizar(stream.id, boton));
    const celda = crearElemento("td");
    celda.appendChild(boton);
    fila.appendChild(celda);
    return fila;
}

function iniciarPanelStreamsVlc() {
    const resumen = document.getElementById("resumenStreamsVlc");
    const contenedor = document.getElementById("contenedorStreamsVlc");
    const cuerpo = document.getElementById("cuerpoStreamsVlc");
    if (!resumen || !contenedor || !cuerpo) {
        return;
    }

    async function finalizar(idStream, boton) {
        boton.disabled = true;
        try {
            const respuesta = await fetch(`/utilidades/api/streams-vlc/${encodeURIComponent(idStream)}/finalizar`, { method: "POST" });
            if (respuesta.status === 403) {
                const datos = await respuesta.json().catch(() => ({}));
                window.alert(datos.error || "No puedes finalizar ese stream");
            }
        } catch (error) {
            // el refresco de abajo vuelve a pintar la lista real, con el stream si sigue vivo
            console.warn("No se pudo finalizar el stream", error);
        } finally {
            refrescar();
        }
    }

    async function refrescar() {
        try {
            const respuesta = await fetch(URL_LISTA_STREAMS_VLC);
            if (!respuesta.ok) {
                throw new Error(`estado ${respuesta.status}`);
            }
            const { maxStreams, streams } = await respuesta.json();
            resumen.textContent = streams.length
                ? `${streams.length} de ${maxStreams} streams en curso.`
                : `Ningun stream en curso (maximo ${maxStreams} a la vez).`;
            cuerpo.replaceChildren(...streams.map((stream) => crearFilaStreamVlc(stream, finalizar)));
            contenedor.hidden = streams.length === 0;
        } catch (error) {
            resumen.textContent = `No se pudo consultar los streams: ${error.message}`;
        }
    }

    // con la pestana oculta no se consulta: el panel no lo esta viendo nadie
    setInterval(() => {
        if (!document.hidden) {
            refrescar();
        }
    }, MS_REFRESCO_STREAMS_VLC);
    document.addEventListener("visibilitychange", () => {
        if (!document.hidden) {
            refrescar();
        }
    });
    refrescar();
}

document.addEventListener("DOMContentLoaded", iniciarPanelStreamsVlc);
