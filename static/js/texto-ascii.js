// "Texto a ASCII Art": pinta el dibujo sin partir sus lineas, con boton para copiarlo tal cual, y
// lo regenera al cambiar de fuente o de alineacion. Reutiliza crearElemento, copiarTexto y
// confirmarEnBoton, que define herramienta.js.

const TEXTO_BOTON_COPIAR_ASCII = "Copiar dibujo";
// recorrer la lista con las flechas dispara un cambio por fuente: se espera a que el usuario pare
// para no gastar el limite de peticiones por minuto
const MS_ESPERA_CAMBIO_ASCII = 400;

window.renderizadoresResultado = {
    ...(window.renderizadoresResultado || {}),
    "texto-ascii": pintarTextoAscii,
};

function pintarTextoAscii(resultado) {
    const contenedor = crearElemento("div");
    const boton = crearElemento("button", "botonAccion botonCopiarAscii", TEXTO_BOTON_COPIAR_ASCII);
    boton.type = "button";
    boton.addEventListener("click", async () => {
        const copiado = await copiarTexto(resultado.resultado);
        confirmarEnBoton(boton, copiado ? "Copiado" : "No se pudo copiar", TEXTO_BOTON_COPIAR_ASCII);
    });
    contenedor.appendChild(boton);

    if (resultado.omitidos.length) {
        contenedor.appendChild(crearElemento("p", "ayudaCampo", `Esta fuente no tiene: ${resultado.omitidos.join(" ")}`));
    }

    const dibujo = crearElemento("pre", "bloqueTexto bloqueAscii", resultado.resultado);
    dibujo.title = "Clic para copiar";
    contenedor.appendChild(dibujo);
    return contenedor;
}

document.addEventListener("DOMContentLoaded", () => {
    const formulario = document.getElementById("formHerramienta");
    const panel = document.getElementById("panelResultado");
    const campoTexto = document.getElementById("campo-texto");
    let espera = null;

    function regenerar() {
        // enviar el formulario con una peticion en curso la cancela: se espera a que termine
        if (panel.getAttribute("aria-busy") === "true") {
            espera = setTimeout(regenerar, MS_ESPERA_CAMBIO_ASCII);
            return;
        }
        if (campoTexto.value.trim()) {
            formulario.requestSubmit();
        }
    }

    formulario.querySelectorAll("select").forEach((selector) => {
        selector.addEventListener("change", () => {
            clearTimeout(espera);
            espera = setTimeout(regenerar, MS_ESPERA_CAMBIO_ASCII);
        });
    });
    formulario.addEventListener("submit", () => clearTimeout(espera));
});
