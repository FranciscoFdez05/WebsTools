// Autocompletar y datos guardados del formulario de una herramienta.
//
// Tres cosas por herramienta, todas en el navegador (localStorage) como los recientes: el
// servidor no guarda nada y cada dispositivo de la LAN tiene las suyas.
//   - ultimos: los valores de la ultima ejecucion, que el boton Autocompletar vuelve a poner.
//   - historial: los ultimos valores distintos de cada campo de una linea, que el navegador
//     ofrece como sugerencias al escribir (datalist).
//   - preajustes: juegos de valores con nombre que se guardan y se cargan a mano.
// Los campos marcados data-sensible (contrasenas, claves privadas, secretos, tokens) y los de
// archivo nunca se guardan: localStorage es texto plano al alcance de cualquier script.
const PREFIJO_CLAVE_FORMULARIO = "webstools.formulario.";
const MAXIMO_HISTORIAL_POR_CAMPO = 8;
const MAXIMO_PREAJUSTES = 30;
// un textarea puede traer un documento entero: por encima de esto no se recuerda
const MAXIMO_CARACTERES_GUARDADOS = 20000;

document.addEventListener("DOMContentLoaded", () => {
    const formulario = document.getElementById("formHerramienta");
    const barra = document.getElementById("barraPreajustes");
    if (!formulario || !barra) {
        return;
    }

    const clave = PREFIJO_CLAVE_FORMULARIO + formulario.dataset.toolSlug;
    const botonAutocompletar = document.getElementById("botonAutocompletar");
    const selector = document.getElementById("selectorPreajuste");
    const botonGuardar = document.getElementById("botonGuardarPreajuste");
    const botonBorrar = document.getElementById("botonBorrarPreajuste");
    const controles = controlesRecordables(formulario);

    // sin ningun campo que se pueda guardar (solo archivos o secretos) no hay nada que ofrecer
    if (controles.length === 0) {
        return;
    }

    let almacen = leerAlmacenFormulario(clave);

    function persistir() {
        if (!escribirAlmacenFormulario(clave, almacen)) {
            confirmarEnBoton(botonGuardar, "Sin espacio", "Guardar");
        }
    }

    function refrescarAutocompletar() {
        botonAutocompletar.hidden = Object.keys(almacen.ultimos).length === 0;
    }

    function refrescarSelector(elegido) {
        selector.replaceChildren(selector.options[0]);
        Object.keys(almacen.preajustes)
            .sort((a, b) => a.localeCompare(b, "es"))
            .forEach((nombre) => {
                // textContent via Option: el nombre lo escribe el usuario y sale de localStorage
                selector.appendChild(new Option(nombre, nombre));
            });
        selector.value = elegido && almacen.preajustes[elegido] ? elegido : "";
        botonBorrar.disabled = selector.value === "";
    }

    function refrescarSugerencias() {
        controles.forEach((control) => {
            if (control.tagName !== "INPUT") {
                return;
            }
            const lista = obtenerListaSugerencias(control);
            const valores = almacen.historial[control.name] || [];
            lista.replaceChildren(...valores.map((valor) => new Option(valor)));
        });
    }

    formulario.addEventListener("herramienta:ejecutar", () => {
        const valores = leerValoresFormulario(controles);
        if (Object.keys(valores).length === 0) {
            return;
        }
        almacen.ultimos = valores;
        Object.entries(valores).forEach(([campo, valor]) => {
            if (formulario.elements[campo].tagName !== "INPUT") {
                return;
            }
            // el mas reciente primero y sin repetidos, como los recientes de la portada
            const previos = (almacen.historial[campo] || []).filter((anterior) => anterior !== valor);
            almacen.historial[campo] = [valor, ...previos].slice(0, MAXIMO_HISTORIAL_POR_CAMPO);
        });
        persistir();
        refrescarAutocompletar();
        refrescarSugerencias();
    });

    botonAutocompletar.addEventListener("click", () => {
        aplicarValoresFormulario(controles, almacen.ultimos);
    });

    selector.addEventListener("change", () => {
        botonBorrar.disabled = selector.value === "";
        const preajuste = almacen.preajustes[selector.value];
        if (preajuste) {
            aplicarValoresFormulario(controles, preajuste);
        }
    });

    botonGuardar.addEventListener("click", () => {
        const valores = leerValoresFormulario(controles);
        if (Object.keys(valores).length === 0) {
            confirmarEnBoton(botonGuardar, "Nada que guardar", "Guardar");
            return;
        }
        const propuesta = selector.value || nombreSugeridoPreajuste(valores);
        const nombre = (window.prompt("Nombre para estos datos:", propuesta) || "").trim().slice(0, 60);
        if (!nombre) {
            return;
        }
        const existe = Object.prototype.hasOwnProperty.call(almacen.preajustes, nombre);
        if (existe && nombre !== selector.value && !window.confirm(`Ya hay datos guardados como "${nombre}". Reemplazarlos?`)) {
            return;
        }
        if (!existe && Object.keys(almacen.preajustes).length >= MAXIMO_PREAJUSTES) {
            window.alert(`Como maximo se guardan ${MAXIMO_PREAJUSTES} juegos de datos por herramienta. Borra alguno antes.`);
            return;
        }
        almacen.preajustes[nombre] = valores;
        persistir();
        refrescarSelector(nombre);
        confirmarEnBoton(botonGuardar, "Guardado", "Guardar");
    });

    botonBorrar.addEventListener("click", () => {
        const nombre = selector.value;
        if (!nombre || !window.confirm(`Borrar los datos guardados "${nombre}"?`)) {
            return;
        }
        delete almacen.preajustes[nombre];
        persistir();
        refrescarSelector("");
    });

    // Limpiar hace formulario.reset(), que devuelve el selector a "Elegir..." sin emitir change
    formulario.addEventListener("reset", () => {
        setTimeout(() => {
            botonBorrar.disabled = selector.value === "";
        });
    });

    // otra pestana con la misma herramienta abierta puede haber guardado algo
    window.addEventListener("storage", (evento) => {
        if (evento.key !== clave) {
            return;
        }
        almacen = leerAlmacenFormulario(clave);
        refrescarAutocompletar();
        refrescarSelector(selector.value);
        refrescarSugerencias();
    });

    refrescarAutocompletar();
    refrescarSelector("");
    refrescarSugerencias();
    barra.hidden = false;
});

function controlesRecordables(formulario) {
    return Array.from(formulario.querySelectorAll(".campoFormulario input, .campoFormulario textarea, .campoFormulario select"))
        .filter((control) => control.name
            && control.type !== "file"
            && control.type !== "password"
            && !control.closest("[data-sensible]"));
}

// solo los valores no vacios: un campo vacio ya significa "valor por defecto del servidor"
function leerValoresFormulario(controles) {
    const valores = {};
    controles.forEach((control) => {
        if (control.value !== "" && control.value.length <= MAXIMO_CARACTERES_GUARDADOS) {
            valores[control.name] = control.value;
        }
    });
    return valores;
}

// los campos que no estan en el juego guardado vuelven a su valor inicial, para que cargar unos
// datos no deje mezclados restos de lo que hubiera escrito antes
function aplicarValoresFormulario(controles, valores) {
    controles.forEach((control) => {
        const tieneValor = Object.prototype.hasOwnProperty.call(valores, control.name);
        const nuevo = tieneValor ? String(valores[control.name]) : valorInicialControl(control);
        if (control.tagName === "SELECT" && !Array.from(control.options).some((opcion) => opcion.value === nuevo)) {
            // la herramienta pudo quitar esa opcion despues de guardarla
            return;
        }
        if (control.value === nuevo) {
            return;
        }
        control.value = nuevo;
        // input refresca contadores y errores en herramienta.js; change, los scripts propios
        control.dispatchEvent(new Event("input", { bubbles: true }));
        control.dispatchEvent(new Event("change", { bubbles: true }));
    });
}

function valorInicialControl(control) {
    if (control.tagName === "SELECT") {
        const marcada = Array.from(control.options).find((opcion) => opcion.defaultSelected);
        return marcada ? marcada.value : (control.options[0] ? control.options[0].value : "");
    }
    return control.defaultValue;
}

function obtenerListaSugerencias(control) {
    const id = `sugerencias-${control.id}`;
    let lista = document.getElementById(id);
    if (!lista) {
        lista = document.createElement("datalist");
        lista.id = id;
        control.after(lista);
        control.setAttribute("list", id);
    }
    return lista;
}

function nombreSugeridoPreajuste(valores) {
    const primero = String(Object.values(valores)[0]).split("\n")[0].trim();
    return primero.length > 40 ? `${primero.slice(0, 40)}...` : primero;
}

function leerAlmacenFormulario(clave) {
    const vacio = { ultimos: {}, historial: {}, preajustes: {} };
    try {
        const guardado = JSON.parse(localStorage.getItem(clave) || "null");
        if (!guardado || typeof guardado !== "object") {
            return vacio;
        }
        // localStorage es editable a mano: cada parte se comprueba por separado
        return {
            ultimos: esDiccionarioDeTextos(guardado.ultimos) ? guardado.ultimos : {},
            historial: filtrarEntradasGuardadas(guardado.historial,
                (lista) => Array.isArray(lista) && lista.every((texto) => typeof texto === "string")),
            preajustes: filtrarEntradasGuardadas(guardado.preajustes, esDiccionarioDeTextos),
        };
    } catch (error) {
        return vacio;
    }
}

function escribirAlmacenFormulario(clave, almacen) {
    try {
        localStorage.setItem(clave, JSON.stringify(almacen));
        return true;
    } catch (error) {
        // cuota llena o almacenamiento bloqueado: la herramienta funciona igual sin recordar
        return false;
    }
}

function esObjetoGuardado(valor) {
    return valor !== null && typeof valor === "object" && !Array.isArray(valor);
}

function filtrarEntradasGuardadas(objeto, esValida) {
    if (!esObjetoGuardado(objeto)) {
        return {};
    }
    return Object.fromEntries(Object.entries(objeto).filter(([, valor]) => esValida(valor)));
}

function esDiccionarioDeTextos(valor) {
    return esObjetoGuardado(valor) && Object.values(valor).every((texto) => typeof texto === "string");
}
