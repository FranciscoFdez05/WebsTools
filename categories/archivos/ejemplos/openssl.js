// Uso: CONTRASENA=... node descifrar.js archivo.enc salida
const crypto = require("node:crypto");
const fs = require("node:fs");

const BYTES_CLAVE = @BYTES_CLAVE@;
const ITERACIONES = @ITERACIONES@;

const datos = fs.readFileSync(process.argv[2]);
if (datos.toString("latin1", 0, 8) !== "Salted__") {
    throw new Error("No es un archivo de openssl enc");
}

const material = crypto.pbkdf2Sync(process.env.CONTRASENA, datos.subarray(8, 16), ITERACIONES, BYTES_CLAVE + 16, "sha256");
const descifrador = crypto.createDecipheriv(
    `aes-${BYTES_CLAVE * 8}-cbc`, material.subarray(0, BYTES_CLAVE), material.subarray(BYTES_CLAVE),
);
fs.writeFileSync(process.argv[3], Buffer.concat([descifrador.update(datos.subarray(16)), descifrador.final()]));
