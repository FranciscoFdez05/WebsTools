// Uso: npm install age-encryption
// CONTRASENA=... node descifrar.mjs archivo.age salida
import { readFile, writeFile } from "node:fs/promises";
import { Decrypter } from "age-encryption";

const descifrador = new Decrypter();
descifrador.addPassphrase(process.env.CONTRASENA);
await writeFile(process.argv[3], await descifrador.decrypt(await readFile(process.argv[2])));
