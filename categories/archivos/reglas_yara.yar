/*
    Reglas YARA incluidas en WebsTools.

    Son genericas a proposito: senalan tecnicas (empaquetado, inyeccion, descarga y ejecucion,
    webshells, claves expuestas) y no familias concretas de malware. Para eso, pega en la
    herramienta reglas de una coleccion mantenida.

    Los patrones van como expresiones o en hexadecimal para que ningun antivirus confunda este
    archivo con lo que describe.
*/

import "pe"

rule Prueba_Antivirus_EICAR : prueba
{
    meta:
        descripcion = "Archivo de prueba EICAR para antivirus: no es peligroso"
        gravedad = "informativa"
    strings:
        $eicar = { 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 }
    condition:
        $eicar in (0..1024)
}

rule Empaquetado_UPX : empaquetador
{
    meta:
        descripcion = "Ejecutable comprimido con UPX: habitual en malware, tambien en programas legitimos"
        gravedad = "media"
    strings:
        $seccion = /UPX[0-2]\x00/
        $marca = "UPX!"
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $marca and (uint32(0) == 0x464C457F or #seccion >= 2)
}

rule Inyeccion_De_Procesos_Windows : inyeccion
{
    meta:
        descripcion = "Importa las funciones que permiten escribir y ejecutar codigo en otro proceso"
        gravedad = "alta"
    condition:
        pe.is_pe and pe.imports("kernel32.dll", "WriteProcessMemory") and
        (pe.imports("kernel32.dll", "VirtualAllocEx") or pe.imports("kernel32.dll", "VirtualProtectEx")) and
        (pe.imports("kernel32.dll", "CreateRemoteThread") or pe.imports("kernel32.dll", "QueueUserAPC") or pe.imports("kernel32.dll", "SetThreadContext"))
}

rule Ejecutable_Incrustado : incrustado
{
    meta:
        descripcion = "Un ejecutable de Windows dentro de un archivo que no lo es"
        gravedad = "alta"
    strings:
        $dos = "This program cannot be run in DOS mode"
    condition:
        uint16(0) != 0x5A4D and $dos and
        for any i in (1..#dos) : (@dos[i] >= 78 and uint16(@dos[i] - 78) == 0x5A4D)
}

rule PowerShell_Descarga_Y_Ejecuta : descarga powershell
{
    meta:
        descripcion = "PowerShell que descarga codigo y lo ejecuta en memoria"
        gravedad = "alta"
    strings:
        $descarga = /\.Download(String|Data|File)\s{0,5}\(/ nocase ascii wide
        $web = /\b(Invoke-(WebRequest|RestMethod)|Net\.WebClient)\b/ nocase ascii wide
        $ejecuta = /\b(IEX|Invoke-Expression)\b/ nocase ascii wide
    condition:
        $ejecuta and ($descarga or $web)
}

rule PowerShell_Oculto : powershell evasion
{
    meta:
        descripcion = "PowerShell lanzado con la orden codificada o con la ventana oculta y sin politica de ejecucion"
        gravedad = "alta"
    strings:
        $codificado = /powershell(\.exe)?[^\r\n]{0,200}\s-(e|en|enc|enco|encodedcommand)\s+[A-Za-z0-9+\/=]{40}/ nocase ascii wide
        $oculto = /powershell(\.exe)?[^\r\n]{0,200}\s-w(indowstyle)?\s+hidden/ nocase ascii wide
        $politica = /\s-(ep|exec|executionpolicy)\s+bypass/ nocase ascii wide
    condition:
        $codificado or ($oculto and $politica)
}

rule Webshell_PHP : webshell
{
    meta:
        descripcion = "PHP que ejecuta lo que recibe en la peticion o codigo ofuscado en base64"
        gravedad = "alta"
    strings:
        $php = /<\?(php|=)/ nocase
        $entrada = /\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open)\s{0,5}\(\s{0,5}@?\$_(GET|POST|REQUEST|COOKIE)\b/ nocase
        $ofuscado = /\beval\s{0,5}\(\s{0,5}(gzinflate|gzuncompress|str_rot13|base64_decode)\s{0,5}\(/ nocase
    condition:
        $php and ($entrada or $ofuscado)
}

rule Shell_Inversa : shell_inversa
{
    meta:
        descripcion = "Orden que abre una consola hacia otro equipo"
        gravedad = "alta"
    strings:
        $bash = /\b(ba|z)?sh\s+-i\s{0,5}[>&0-9]{1,5}\s{0,5}\/dev\/(tcp|udp)\/[\w.\-]{3,100}\/\d{1,5}/
        $netcat = /\b(nc|ncat|netcat)\s[^\r\n]{0,80}-e\s{0,5}\/bin\/(ba|z)?sh\b/
        $python = /socket\.socket\([^\r\n]{0,300}os\.dup2\([^\r\n]{0,300}\/bin\/(ba)?sh/
    condition:
        any of them
}

rule Borrado_De_Copias_De_Seguridad : ransomware
{
    meta:
        descripcion = "Borra las copias de seguridad de Windows, paso tipico del ransomware"
        gravedad = "alta"
    strings:
        $vssadmin = /vssadmin(\.exe)?\s{1,5}delete\s{1,5}shadows/ nocase ascii wide
        $wmic = /wmic(\.exe)?\s{1,5}shadowcopy\s{1,5}delete/ nocase ascii wide
        $wbadmin = /wbadmin(\.exe)?\s{1,5}delete\s{1,5}(catalog|systemstatebackup)/ nocase ascii wide
        $bcdedit = /bcdedit(\.exe)?\s[^\r\n]{0,80}recoveryenabled\s{1,5}no\b/ nocase ascii wide
    condition:
        any of them
}

rule Minero_De_Criptomonedas : minero
{
    meta:
        descripcion = "Se conecta a un grupo de mineria de criptomonedas"
        gravedad = "media"
    strings:
        $protocolo = /stratum\+(tcp|ssl|tls):\/\/[\w.\-]{4,100}/ ascii wide
        $configuracion = "\"donate-level\"" ascii wide
        $algoritmo = /\brandomx\b/ nocase ascii wide
    condition:
        $protocolo or ($configuracion and $algoritmo)
}

rule Persistencia_En_El_Registro : persistencia
{
    meta:
        descripcion = "Ejecutable o script que menciona las claves de arranque automatico de Windows"
        gravedad = "media"
    strings:
        $clave = /Software\\Microsoft\\Windows\\CurrentVersion\\Run(Once)?\b/ nocase ascii wide
        $escribeApi = "RegSetValueEx" ascii wide
        $escribeOrden = /\breg(\.exe)?\s{1,5}add\b/ nocase ascii wide
        $escribeScript = /\b(RegWrite|New-ItemProperty|Set-ItemProperty)\b/ nocase ascii wide
    condition:
        $clave and any of ($escribe*)
}

rule Clave_Privada_Expuesta : secreto
{
    meta:
        descripcion = "Contiene una clave privada en formato PEM u OpenSSH"
        gravedad = "alta"
    strings:
        $clave = /-----BEGIN ((RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY-----\s{1,4}[A-Za-z0-9+\/=:\-]{16}/
    condition:
        $clave
}

rule Credencial_De_Nube_O_Repositorio : secreto
{
    meta:
        descripcion = "Contiene una clave de AWS o un token de GitHub, GitLab o Slack"
        gravedad = "alta"
    strings:
        $aws = /\b(AKIA|ASIA)[A-Z0-9]{16}\b/
        $github = /\bgh[pousr]_[A-Za-z0-9]{36}\b/
        $gitlab = /\bglpat-[A-Za-z0-9_\-]{20}\b/
        $slack = /\bxox[abprs]-[A-Za-z0-9\-]{20,100}/
    condition:
        any of them
}
