<?php
// Uso: CONTRASENA=... php descifrar.php archivo.enc salida
const BYTES_CLAVE = @BYTES_CLAVE@;
const ITERACIONES = @ITERACIONES@;

$datos = file_get_contents($argv[1]);
if (substr($datos, 0, 8) !== 'Salted__') {
    exit("No es un archivo de openssl enc\n");
}

$material = hash_pbkdf2('sha256', getenv('CONTRASENA'), substr($datos, 8, 8), ITERACIONES, BYTES_CLAVE + 16, true);
$claro = openssl_decrypt(
    substr($datos, 16),
    'aes-' . (BYTES_CLAVE * 8) . '-cbc',
    substr($material, 0, BYTES_CLAVE),
    OPENSSL_RAW_DATA,
    substr($material, BYTES_CLAVE)
);
if ($claro === false) {
    exit("Contrasena incorrecta o archivo danado\n");
}
file_put_contents($argv[2], $claro);
