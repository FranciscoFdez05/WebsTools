// Uso (.NET 10 o superior): CONTRASENA=... dotnet run descifrar.cs archivo.enc salida
using System.Security.Cryptography;
using System.Text;

const int BytesClave = @BYTES_CLAVE@;
const int Iteraciones = @ITERACIONES@;

byte[] datos = File.ReadAllBytes(args[0]);
if (Encoding.Latin1.GetString(datos, 0, 8) != "Salted__")
{
    throw new InvalidDataException("No es un archivo de openssl enc");
}

byte[] contrasena = Encoding.UTF8.GetBytes(Environment.GetEnvironmentVariable("CONTRASENA")!);
byte[] material = Rfc2898DeriveBytes.Pbkdf2(contrasena, datos[8..16], Iteraciones, HashAlgorithmName.SHA256, BytesClave + 16);

using Aes aes = Aes.Create();
aes.Key = material[..BytesClave];
File.WriteAllBytes(args[1], aes.DecryptCbc(datos[16..], material[BytesClave..]));
