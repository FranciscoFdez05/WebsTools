// "Cifrar / Descifrar Archivo": ensena solo los campos que usa la operacion elegida.
//
// Los ocultos se deshabilitan para que no se envien (la contrasena no hace falta en Ver codigo) y
// dejan de ser obligatorios. Sin este script el formulario funciona igual, con todos a la vista.

document.addEventListener("DOMContentLoaded", () => {
    const formulario = document.getElementById("formHerramienta");
    const { operacion, formato } = formulario.elements;
    const obligatorios = new Set(Array.from(formulario.querySelectorAll("[data-requerido]"), (control) => control.name));

    function camposVisibles() {
        const visibles = new Set(["operacion", "formato"]);
        if (operacion.value === "Ver codigo") {
            visibles.add("lenguaje");
        } else {
            visibles.add("archivo").add("contrasena");
        }
        if (operacion.value === "Cifrar") {
            visibles.add("confirmacion");
        }
        if (formato.value.startsWith("OpenSSL")) {
            visibles.add("iteraciones");
        }
        return visibles;
    }

    function actualizarCampos() {
        const visibles = camposVisibles();
        formulario.querySelectorAll("[data-campo]").forEach((contenedor) => {
            const nombre = contenedor.dataset.campo;
            const control = formulario.elements[nombre];
            const visible = visibles.has(nombre);
            contenedor.hidden = !visible;
            control.disabled = !visible;
            if (obligatorios.has(nombre)) {
                // herramienta.js valida todo lo que lleve el atributo
                control.toggleAttribute("data-requerido", visible);
            }
        });
    }

    operacion.addEventListener("change", actualizarCampos);
    formato.addEventListener("change", actualizarCampos);
    // reset avisa antes de devolver los valores iniciales
    formulario.addEventListener("reset", () => setTimeout(actualizarCampos));
    actualizarCampos();
});
