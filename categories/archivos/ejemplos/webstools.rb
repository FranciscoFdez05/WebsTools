# Uso: CONTRASENA=... ruby descifrar.rb archivo.cifrado salida
require "openssl"

datos = File.binread(ARGV[0])
# firma (4) | version (1) | sal (16) | nonce (12) | cuerpo | etiqueta GCM (16)
abort "No es un archivo .cifrado de WebsTools" unless datos.start_with?("WTSC\x01".b) && datos.bytesize > 51

descifrador = OpenSSL::Cipher.new("aes-256-gcm").decrypt
descifrador.key = OpenSSL::KDF.scrypt(ENV.fetch("CONTRASENA"), salt: datos.byteslice(5, 16), N: 2**17, r: 8, p: 1, length: 32)
descifrador.iv = datos.byteslice(21, 12)
descifrador.auth_tag = datos.byteslice(-16, 16)
descifrador.auth_data = datos.byteslice(0, 33)
cuerpo = descifrador.update(datos.byteslice(33...-16)) + descifrador.final

# el cuerpo empieza por el nombre original: longitud (2) y texto UTF-8
longitud = cuerpo.unpack1("n")
puts "Nombre original: #{cuerpo.byteslice(2, longitud).force_encoding("UTF-8").dump}"
File.binwrite(ARGV[1], cuerpo.byteslice((2 + longitud)..))
