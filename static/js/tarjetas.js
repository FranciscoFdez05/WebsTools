// Expansion de las tarjetas de herramienta al pasar el raton o enfocarlas con el teclado.
//
// La tarjeta crece a 2x2 celdas de la rejilla (o 1x2 con una sola columna) anclada en la celda
// que ocupa en ese momento, asi el cursor sigue dentro y no se encadenan expansiones; el resto
// las recoloca grid-auto-flow dense. El movimiento se anima con FLIP: se mide cada tarjeta antes
// y despues del cambio y se anima la diferencia con transform, que no fuerza mas maquetado.
const RETARDO_EXPANSION_MS = 140;
const RETARDO_COLAPSO_MS = 120;
const DURACION_ANIMACION_MS = 280;
const CURVA_ANIMACION = "cubic-bezier(0.2, 0.8, 0.2, 1)";
const SELECTOR_TARJETA = ".botonHerramienta";

document.addEventListener("DOMContentLoaded", () => {
    // en pantallas tactiles no hay hover: la tarjeta muestra la descripcion corta (ver CSS)
    if (!window.matchMedia("(hover: hover)").matches) {
        return;
    }
    document.querySelectorAll(".cuadriculaHerramientas").forEach(prepararCuadricula);
});

function prepararCuadricula(cuadricula) {
    const movimientoReducido = window.matchMedia("(prefers-reduced-motion: reduce)");
    let expandida = null;
    let temporizador = null;

    function cancelarPendiente() {
        clearTimeout(temporizador);
        temporizador = null;
    }

    function tarjetasVisibles() {
        return Array.from(cuadricula.querySelectorAll(SELECTOR_TARJETA)).filter((tarjeta) => !tarjeta.hidden);
    }

    function expandir(tarjeta) {
        if (tarjeta === expandida || tarjeta.hidden) {
            return;
        }
        // la celda se calcula con la maqueta actual, antes de colapsar la anterior: es la que
        // esta bajo el cursor aunque la tarjeta este desplazada por otra expansion
        const celda = celdaDe(cuadricula, tarjeta);
        animarCambio(cuadricula, tarjetasVisibles(), movimientoReducido.matches, () => {
            if (expandida) {
                restaurar(expandida);
            }
            const anchoTarjeta = Math.min(2, celda.columnas);
            tarjeta.style.gridColumn = `${Math.min(celda.columna, celda.columnas - anchoTarjeta + 1)} / span ${anchoTarjeta}`;
            tarjeta.style.gridRow = `${celda.fila} / span 2`;
            tarjeta.classList.add("expandida");
            expandida = tarjeta;
        });
    }

    function colapsar(animar = true) {
        cancelarPendiente();
        if (!expandida) {
            return;
        }
        const cambio = () => {
            restaurar(expandida);
            expandida = null;
        };
        if (animar) {
            animarCambio(cuadricula, tarjetasVisibles(), movimientoReducido.matches, cambio);
        } else {
            cambio();
        }
    }

    cuadricula.addEventListener("pointerover", (evento) => {
        const tarjeta = evento.target.closest(SELECTOR_TARJETA);
        cancelarPendiente();
        // sobre el hueco entre tarjetas o volviendo a la expandida no se cambia nada; el
        // retardo evita expandir todo lo que el cursor cruza de camino a otra tarjeta
        if (tarjeta && tarjeta !== expandida) {
            temporizador = setTimeout(() => expandir(tarjeta), RETARDO_EXPANSION_MS);
        }
    });

    cuadricula.addEventListener("pointerleave", () => {
        cancelarPendiente();
        temporizador = setTimeout(() => colapsar(), RETARDO_COLAPSO_MS);
    });

    cuadricula.addEventListener("focusin", (evento) => {
        const tarjeta = evento.target.closest(SELECTOR_TARJETA);
        if (tarjeta) {
            cancelarPendiente();
            expandir(tarjeta);
        }
    });

    cuadricula.addEventListener("focusout", (evento) => {
        if (!cuadricula.contains(evento.relatedTarget)) {
            colapsar();
        }
    });

    // al filtrar con el buscador o cambiar el numero de columnas la celda anclada deja de
    // tener sentido: se vuelve al orden normal sin animar
    new MutationObserver(() => colapsar(false)).observe(cuadricula, {
        subtree: true,
        attributes: true,
        attributeFilter: ["hidden"],
    });
    window.addEventListener("resize", () => colapsar(false));
}

function restaurar(tarjeta) {
    tarjeta.classList.remove("expandida");
    tarjeta.style.gridColumn = "";
    tarjeta.style.gridRow = "";
}

// Fila y columna (desde 1) que ocupa la tarjeta, deducidas de su posicion en la rejilla.
// offsetLeft/offsetTop ignoran los transform, asi que valen aunque haya una animacion en curso.
function celdaDe(cuadricula, tarjeta) {
    const estilo = getComputedStyle(cuadricula);
    const columnas = estilo.gridTemplateColumns.split(" ").filter(Boolean).length;
    const huecoColumna = parseFloat(estilo.columnGap) || 0;
    const huecoFila = parseFloat(estilo.rowGap) || 0;
    const anchoColumna = (cuadricula.clientWidth - huecoColumna * (columnas - 1)) / columnas;
    const altoFila = parseFloat(estilo.gridAutoRows) || tarjeta.offsetHeight;

    return {
        columnas,
        columna: Math.min(columnas, Math.round(tarjeta.offsetLeft / (anchoColumna + huecoColumna)) + 1),
        fila: Math.round(tarjeta.offsetTop / (altoFila + huecoFila)) + 1,
    };
}

// Aplica un cambio de maqueta animando el salto de cada tarjeta desde donde se veia.
function animarCambio(cuadricula, tarjetas, sinAnimacion, cambio) {
    // las posiciones de partida se miden con las animaciones en curso aplicadas, para que una
    // nueva expansion arranque desde donde se ve cada tarjeta y no desde su destino anterior
    const antes = new Map(tarjetas.map((tarjeta) => [tarjeta, tarjeta.getBoundingClientRect()]));
    cuadricula.getAnimations({ subtree: true })
        .filter((animacion) => animacion.id === "flipTarjeta")
        .forEach((animacion) => animacion.cancel());

    cambio();
    if (sinAnimacion) {
        return;
    }

    tarjetas.forEach((tarjeta) => {
        const inicio = antes.get(tarjeta);
        const fin = tarjeta.getBoundingClientRect();
        const dx = inicio.left - fin.left;
        const dy = inicio.top - fin.top;
        const crece = fin.width > inicio.width + 1 || fin.height > inicio.height + 1;
        if (Math.abs(dx) < 1 && Math.abs(dy) < 1 && !crece) {
            return;
        }

        const desde = { transform: `translate(${dx}px, ${dy}px)` };
        const hasta = { transform: "none" };
        // la tarjeta que crece se descubre recortando el exceso en vez de escalarla, que
        // deformaria el texto durante la animacion
        if (crece) {
            const recorteDerecha = Math.max(0, fin.width - inicio.width);
            const recorteAbajo = Math.max(0, fin.height - inicio.height);
            // el radio se lee ya resuelto: var() no siempre se admite en keyframes de WAAPI
            const radio = getComputedStyle(tarjeta).borderTopLeftRadius;
            desde.clipPath = `inset(0 ${recorteDerecha}px ${recorteAbajo}px 0 round ${radio})`;
            hasta.clipPath = `inset(0 0 0 0 round ${radio})`;
        }
        const animacion = tarjeta.animate([desde, hasta], {
            duration: DURACION_ANIMACION_MS,
            easing: CURVA_ANIMACION,
        });
        animacion.id = "flipTarjeta";
    });
}
