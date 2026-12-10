// Reglas YARA de Centinela
// Cada regla tiene textos que buscar (strings) y una condición.

rule EICAR_Test_File
{
    meta:
        descripcion = "Archivo de prueba estándar de antivirus"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}

rule Webshell_PHP
{
    meta:
        descripcion = "Webshell PHP que ejecuta lo que manda el atacante"
    strings:
        $php = "<?php" nocase
        $eval = "eval(" nocase
        $assert = "assert(" nocase
        $b64 = "base64_decode(" nocase
        $post = "$_POST[" nocase
        $get = "$_GET[" nocase
        $request = "$_REQUEST[" nocase
    condition:
        $php and ($eval or $assert) and ($post or $get or $request or $b64)
}

rule Reverse_Shell
{
    meta:
        descripcion = "Script que abre una conexión hacia el atacante"
    strings:
        $bash = "/dev/tcp/"
        $nc = /(nc|ncat|netcat) +-e/
        $ps = "Net.Sockets.TCPClient" nocase
    condition:
        any of them
}

rule Minero_Criptomonedas
{
    meta:
        descripcion = "Referencias a programas de minería"
    strings:
        $stratum = "stratum+tcp://" nocase
        $xmrig = "xmrig" nocase
        $minerd = "minerd" nocase
    condition:
        any of them
}
