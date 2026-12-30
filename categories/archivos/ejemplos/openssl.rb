# Uso: CONTRASENA=... ruby descifrar.rb archivo.enc salida
require "openssl"

BYTES_CLAVE = @BYTES_CLAVE@
ITERACIONES = @ITERACIONES@

datos = File.binread(ARGV[0])
abort "No es un archivo de openssl enc" unless datos.start_with?("Salted__")

material = OpenSSL::KDF.pbkdf2_hmac(
  ENV.fetch("CONTRASENA"), salt: datos.byteslice(8, 8), iterations: ITERACIONES, length: BYTES_CLAVE + 16, hash: "SHA256"
)
descifrador = OpenSSL::Cipher.new("aes-#{BYTES_CLAVE * 8}-cbc").decrypt
descifrador.key = material.byteslice(0, BYTES_CLAVE)
descifrador.iv = material.byteslice(BYTES_CLAVE, 16)
File.binwrite(ARGV[1], descifrador.update(datos.byteslice(16..)) + descifrador.final)
