<?php
// Uso (extension zip): CONTRASENA=... php descifrar.php archivo.zip carpeta
$comprimido = new ZipArchive();
if ($comprimido->open($argv[1]) !== true) {
    exit("No se pudo abrir el ZIP\n");
}
$comprimido->setPassword(getenv('CONTRASENA'));
if (!$comprimido->extractTo($argv[2])) {
    exit("Contrasena incorrecta o archivo danado\n");
}
$comprimido->close();
