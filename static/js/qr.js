// Codificador QR minimo (ISO/IEC 18004) para Compartir por QR.
//
// Existe porque la URL del QR lleva la clave de descifrado y no puede pasar por el servidor,
// que es quien tiene la biblioteca qrcode de Python. Solo cubre lo que hace falta aqui: modo
// byte (UTF-8), nivel de correccion M (aguanta ~15 % del codigo danado o tapado) y versiones
// 1 a 20, que llegan a 666 bytes; una URL de compartido con su clave ronda los 120.
//
// Uso: const { tamano, modulos } = generarQr("https://..."); modulos[fila][columna] es true
// para un modulo oscuro. crearSvgQr(texto) devuelve el SVG listo para insertar.

(function () {
    "use strict";

    // nivel M por version: [codewords de correccion por bloque, bloques del grupo 1,
    // datos por bloque del grupo 1, bloques del grupo 2, datos por bloque del grupo 2]
    const BLOQUES_M = [
        null,
        [10, 1, 16, 0, 0], [16, 1, 28, 0, 0], [26, 1, 44, 0, 0], [18, 2, 32, 0, 0],
        [24, 2, 43, 0, 0], [16, 4, 27, 0, 0], [18, 4, 31, 0, 0], [22, 2, 38, 2, 39],
        [22, 3, 36, 2, 37], [26, 4, 43, 1, 44], [30, 1, 50, 4, 51], [22, 6, 36, 2, 37],
        [22, 8, 37, 1, 38], [24, 4, 40, 5, 41], [24, 5, 41, 5, 42], [28, 7, 45, 3, 46],
        [28, 10, 46, 1, 47], [26, 9, 43, 4, 44], [26, 3, 44, 11, 45], [26, 3, 41, 13, 42],
    ];
    const VERSION_MAXIMA = BLOQUES_M.length - 1;
    // bits del nivel M en la informacion de formato (L=01, M=00, Q=11, H=10)
    const BITS_NIVEL_M = 0;
    const MODO_BYTE = 0x4;
    // cabecera ECI 26 (UTF-8): sin ella cada lector adivina el juego de caracteres de los bytes
    // y algunos eligen Shift-JIS. Solo se anade si hay algo fuera de ASCII
    const MODO_ECI = 0x7;
    const ECI_UTF8 = 26;
    const BITS_ECI = 4 + 8;

    // --- aritmetica en GF(256) con el polinomio 0x11D --------------------------------

    const EXP = new Uint8Array(512);
    const LOG = new Uint8Array(256);
    (function prepararCampo() {
        let valor = 1;
        for (let i = 0; i < 255; i++) {
            EXP[i] = valor;
            LOG[valor] = i;
            valor <<= 1;
            if (valor & 0x100) {
                valor ^= 0x11d;
            }
        }
        // duplicada para no reducir modulo 255 al multiplicar
        for (let i = 255; i < 512; i++) {
            EXP[i] = EXP[i - 255];
        }
    })();

    function multiplicar(a, b) {
        return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
    }

    function polinomioGenerador(grado) {
        let generador = [1];
        for (let i = 0; i < grado; i++) {
            const siguiente = new Array(generador.length + 1).fill(0);
            for (let j = 0; j < generador.length; j++) {
                siguiente[j] ^= generador[j];
                siguiente[j + 1] ^= multiplicar(generador[j], EXP[i]);
            }
            generador = siguiente;
        }
        return generador;
    }

    function correccionReedSolomon(datos, grado) {
        const generador = polinomioGenerador(grado);
        const resto = new Array(grado).fill(0);
        for (const byte of datos) {
            const factor = byte ^ resto.shift();
            resto.push(0);
            for (let i = 0; i < grado; i++) {
                resto[i] ^= multiplicar(generador[i + 1], factor);
            }
        }
        return resto;
    }

    // --- datos ------------------------------------------------------------------------

    function capacidadDatos(version) {
        const [, bloques1, datos1, bloques2, datos2] = BLOQUES_M[version];
        return bloques1 * datos1 + bloques2 * datos2;
    }

    function bitsDeLongitud(version) {
        return version <= 9 ? 8 : 16;
    }

    function elegirVersion(longitud, conEci) {
        for (let version = 1; version <= VERSION_MAXIMA; version++) {
            const bitsNecesarios = (conEci ? BITS_ECI : 0) + 4 + bitsDeLongitud(version) + longitud * 8;
            if (bitsNecesarios <= capacidadDatos(version) * 8) {
                return version;
            }
        }
        throw new Error(`El texto ocupa ${longitud} bytes y el QR admite como mucho ${capacidadDatos(VERSION_MAXIMA) - 3}`);
    }

    function codificarDatos(bytes, version, conEci) {
        const bits = [];
        const anadir = (valor, cuantos) => {
            for (let i = cuantos - 1; i >= 0; i--) {
                bits.push((valor >>> i) & 1);
            }
        };
        if (conEci) {
            anadir(MODO_ECI, 4);
            anadir(ECI_UTF8, 8);
        }
        anadir(MODO_BYTE, 4);
        anadir(bytes.length, bitsDeLongitud(version));
        bytes.forEach((byte) => anadir(byte, 8));

        const capacidadBits = capacidadDatos(version) * 8;
        anadir(0, Math.min(4, capacidadBits - bits.length));
        anadir(0, (8 - (bits.length % 8)) % 8);

        const codewords = [];
        for (let i = 0; i < bits.length; i += 8) {
            codewords.push(parseInt(bits.slice(i, i + 8).join(""), 2));
        }
        for (let relleno = 0xec; codewords.length < capacidadDatos(version); relleno ^= 0xec ^ 0x11) {
            codewords.push(relleno);
        }
        return codewords;
    }

    function intercalarConCorreccion(codewords, version) {
        const [grado, bloques1, datos1, bloques2, datos2] = BLOQUES_M[version];
        const bloques = [];
        let posicion = 0;
        for (let i = 0; i < bloques1 + bloques2; i++) {
            const largo = i < bloques1 ? datos1 : datos2;
            const datos = codewords.slice(posicion, posicion + largo);
            posicion += largo;
            bloques.push({ datos, correccion: correccionReedSolomon(datos, grado) });
        }
        const resultado = [];
        const maximoDatos = Math.max(datos1, datos2);
        for (let i = 0; i < maximoDatos; i++) {
            bloques.forEach((bloque) => {
                if (i < bloque.datos.length) {
                    resultado.push(bloque.datos[i]);
                }
            });
        }
        for (let i = 0; i < grado; i++) {
            bloques.forEach((bloque) => resultado.push(bloque.correccion[i]));
        }
        return resultado;
    }

    // --- matriz -----------------------------------------------------------------------

    function posicionesAlineacion(version) {
        if (version === 1) {
            return [];
        }
        // formula de la norma: patrones repartidos a paso par entre la columna 6 y el borde
        const cuantos = Math.floor(version / 7) + 2;
        const tamano = version * 4 + 17;
        const paso = version === 32 ? 26 : Math.ceil((tamano - 13) / (cuantos * 2 - 2)) * 2;
        const posiciones = [6];
        for (let posicion = tamano - 7; posiciones.length < cuantos; posicion -= paso) {
            posiciones.splice(1, 0, posicion);
        }
        return posiciones;
    }

    class Matriz {
        constructor(version) {
            this.version = version;
            this.tamano = version * 4 + 17;
            this.modulos = Array.from({ length: this.tamano }, () => new Array(this.tamano).fill(false));
            this.funcion = Array.from({ length: this.tamano }, () => new Array(this.tamano).fill(false));
        }

        fijar(x, y, oscuro) {
            this.modulos[y][x] = oscuro;
            this.funcion[y][x] = true;
        }

        dibujarPatronesFijos() {
            for (let i = 0; i < this.tamano; i++) {
                this.fijar(6, i, i % 2 === 0);
                this.fijar(i, 6, i % 2 === 0);
            }
            this.dibujarLocalizador(3, 3);
            this.dibujarLocalizador(this.tamano - 4, 3);
            this.dibujarLocalizador(3, this.tamano - 4);

            const posiciones = posicionesAlineacion(this.version);
            const ultimo = posiciones.length - 1;
            posiciones.forEach((x, i) => {
                posiciones.forEach((y, j) => {
                    const tapaLocalizador = (i === 0 && j === 0) || (i === 0 && j === ultimo) || (i === ultimo && j === 0);
                    if (!tapaLocalizador) {
                        this.dibujarAlineacion(x, y);
                    }
                });
            });
            // reserva las zonas de formato y version; se rellenan de verdad al final
            this.dibujarFormato(0);
            this.dibujarVersion();
        }

        dibujarLocalizador(cx, cy) {
            for (let dy = -4; dy <= 4; dy++) {
                for (let dx = -4; dx <= 4; dx++) {
                    const x = cx + dx;
                    const y = cy + dy;
                    if (x >= 0 && x < this.tamano && y >= 0 && y < this.tamano) {
                        const distancia = Math.max(Math.abs(dx), Math.abs(dy));
                        this.fijar(x, y, distancia !== 2 && distancia !== 4);
                    }
                }
            }
        }

        dibujarAlineacion(cx, cy) {
            for (let dy = -2; dy <= 2; dy++) {
                for (let dx = -2; dx <= 2; dx++) {
                    this.fijar(cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
                }
            }
        }

        dibujarFormato(mascara) {
            const datos = (BITS_NIVEL_M << 3) | mascara;
            let resto = datos;
            for (let i = 0; i < 10; i++) {
                resto = (resto << 1) ^ ((resto >>> 9) * 0x537);
            }
            const bits = ((datos << 10) | resto) ^ 0x5412;
            const bit = (i) => ((bits >>> i) & 1) === 1;

            for (let i = 0; i <= 5; i++) {
                this.fijar(8, i, bit(i));
            }
            this.fijar(8, 7, bit(6));
            this.fijar(8, 8, bit(7));
            this.fijar(7, 8, bit(8));
            for (let i = 9; i < 15; i++) {
                this.fijar(14 - i, 8, bit(i));
            }
            for (let i = 0; i < 8; i++) {
                this.fijar(this.tamano - 1 - i, 8, bit(i));
            }
            for (let i = 8; i < 15; i++) {
                this.fijar(8, this.tamano - 15 + i, bit(i));
            }
            // modulo oscuro fijo que exige la norma
            this.fijar(8, this.tamano - 8, true);
        }

        dibujarVersion() {
            if (this.version < 7) {
                return;
            }
            let resto = this.version;
            for (let i = 0; i < 12; i++) {
                resto = (resto << 1) ^ ((resto >>> 11) * 0x1f25);
            }
            const bits = (this.version << 12) | resto;
            for (let i = 0; i < 18; i++) {
                const oscuro = ((bits >>> i) & 1) === 1;
                const a = this.tamano - 11 + (i % 3);
                const b = Math.floor(i / 3);
                this.fijar(a, b, oscuro);
                this.fijar(b, a, oscuro);
            }
        }

        colocarDatos(codewords) {
            const totalBits = codewords.length * 8;
            let i = 0;
            for (let derecha = this.tamano - 1; derecha >= 1; derecha -= 2) {
                if (derecha === 6) {
                    // la columna 6 es el patron de temporizacion: se salta entera
                    derecha = 5;
                }
                const subiendo = ((derecha + 1) & 2) === 0;
                for (let vertical = 0; vertical < this.tamano; vertical++) {
                    const y = subiendo ? this.tamano - 1 - vertical : vertical;
                    for (let j = 0; j < 2; j++) {
                        const x = derecha - j;
                        if (!this.funcion[y][x] && i < totalBits) {
                            this.modulos[y][x] = ((codewords[i >>> 3] >>> (7 - (i & 7))) & 1) === 1;
                            i++;
                        }
                    }
                }
            }
        }

        aplicarMascara(mascara) {
            const condiciones = [
                (x, y) => (x + y) % 2 === 0,
                (x, y) => y % 2 === 0,
                (x) => x % 3 === 0,
                (x, y) => (x + y) % 3 === 0,
                (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
                (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
                (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
                (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
            ];
            const condicion = condiciones[mascara];
            for (let y = 0; y < this.tamano; y++) {
                for (let x = 0; x < this.tamano; x++) {
                    if (!this.funcion[y][x] && condicion(x, y)) {
                        this.modulos[y][x] = !this.modulos[y][x];
                    }
                }
            }
        }

        // penalizacion de la norma: la mascara con menos puntos es la mas facil de leer
        penalizacion() {
            const n = this.tamano;
            const m = this.modulos;
            let puntos = 0;
            const lineas = [];
            for (let i = 0; i < n; i++) {
                lineas.push(m[i]);
                lineas.push(m.map((fila) => fila[i]));
            }
            const patron = [true, false, true, true, true, false, true];
            lineas.forEach((linea) => {
                let racha = 1;
                for (let i = 1; i <= n; i++) {
                    if (i < n && linea[i] === linea[i - 1]) {
                        racha++;
                    } else {
                        if (racha >= 5) {
                            puntos += 3 + (racha - 5);
                        }
                        racha = 1;
                    }
                }
                for (let i = 0; i + 7 <= n; i++) {
                    if (patron.every((valor, k) => linea[i + k] === valor)) {
                        const claroAntes = i >= 4 && [1, 2, 3, 4].every((k) => !linea[i - k]);
                        const claroDespues = i + 11 <= n && [7, 8, 9, 10].every((k) => !linea[i + k]);
                        if (claroAntes || claroDespues) {
                            puntos += 40;
                        }
                    }
                }
            });
            let oscuros = 0;
            for (let y = 0; y < n; y++) {
                for (let x = 0; x < n; x++) {
                    if (m[y][x]) {
                        oscuros++;
                    }
                    if (x < n - 1 && y < n - 1 && m[y][x] === m[y][x + 1] && m[y][x] === m[y + 1][x] && m[y][x] === m[y + 1][x + 1]) {
                        puntos += 3;
                    }
                }
            }
            const total = n * n;
            puntos += (Math.ceil(Math.abs(oscuros * 20 - total * 10) / total) - 1) * 10;
            return puntos;
        }
    }

    function generarQr(texto) {
        const bytes = Array.from(new TextEncoder().encode(texto));
        const conEci = bytes.some((byte) => byte > 0x7f);
        const version = elegirVersion(bytes.length, conEci);
        const codewords = intercalarConCorreccion(codificarDatos(bytes, version, conEci), version);

        let mejor = null;
        for (let mascara = 0; mascara < 8; mascara++) {
            const matriz = new Matriz(version);
            matriz.dibujarPatronesFijos();
            matriz.colocarDatos(codewords);
            matriz.aplicarMascara(mascara);
            matriz.dibujarFormato(mascara);
            const puntos = matriz.penalizacion();
            if (mejor === null || puntos < mejor.puntos) {
                mejor = { puntos, matriz };
            }
        }
        return { version, tamano: mejor.matriz.tamano, modulos: mejor.matriz.modulos };
    }

    // SVG con un unico path: se dibuja con atributos y no con estilos en linea, que la CSP bloquea
    function crearSvgQr(texto, margen = 4) {
        const { tamano, modulos } = generarQr(texto);
        const lado = tamano + margen * 2;
        const espacio = "http://www.w3.org/2000/svg";
        const svg = document.createElementNS(espacio, "svg");
        svg.setAttribute("viewBox", `0 0 ${lado} ${lado}`);
        svg.setAttribute("shape-rendering", "crispEdges");
        svg.setAttribute("role", "img");

        const fondo = document.createElementNS(espacio, "rect");
        fondo.setAttribute("width", String(lado));
        fondo.setAttribute("height", String(lado));
        fondo.setAttribute("fill", "#fff");

        let trazado = "";
        modulos.forEach((fila, y) => {
            fila.forEach((oscuro, x) => {
                if (oscuro) {
                    trazado += `M${x + margen} ${y + margen}h1v1h-1z`;
                }
            });
        });
        const modulosSvg = document.createElementNS(espacio, "path");
        modulosSvg.setAttribute("d", trazado);
        modulosSvg.setAttribute("fill", "#000");

        svg.append(fondo, modulosSvg);
        return svg;
    }

    const api = { generarQr, crearSvgQr };
    if (typeof module !== "undefined" && module.exports) {
        // permite probarlo con Node sin navegador
        module.exports = api;
    } else {
        window.generarQr = generarQr;
        window.crearSvgQr = crearSvgQr;
    }
})();
