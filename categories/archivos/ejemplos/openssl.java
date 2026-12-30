// Uso: CONTRASENA=... java Descifrar.java archivo.enc salida
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class Descifrar {
    static final int BYTES_CLAVE = @BYTES_CLAVE@;
    static final int ITERACIONES = @ITERACIONES@;

    public static void main(String[] args) throws Exception {
        byte[] datos = Files.readAllBytes(Path.of(args[0]));
        if (!new String(datos, 0, 8, StandardCharsets.ISO_8859_1).equals("Salted__")) {
            throw new IllegalArgumentException("No es un archivo de openssl enc");
        }

        byte[] sal = Arrays.copyOfRange(datos, 8, 16);
        PBEKeySpec parametros = new PBEKeySpec(System.getenv("CONTRASENA").toCharArray(), sal, ITERACIONES, (BYTES_CLAVE + 16) * 8);
        byte[] material = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(parametros).getEncoded();

        Cipher descifrador = Cipher.getInstance("AES/CBC/PKCS5Padding");
        descifrador.init(Cipher.DECRYPT_MODE, new SecretKeySpec(material, 0, BYTES_CLAVE, "AES"), new IvParameterSpec(material, BYTES_CLAVE, 16));
        Files.write(Path.of(args[1]), descifrador.doFinal(datos, 16, datos.length - 16));
    }
}
