rule Script_JScript_Dropper_Obfuscated
{
    meta:
        description = "Windows Script Host JScript dropper: obfuscation (long string arrays, charCode decoding, eval of a decoded string) combined with WScript.Shell or file download objects"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1059.007, T1027"
        reference = "https://attack.mitre.org/techniques/T1059/007/"
        falsepositives = "Minified web JavaScript does not use WScript or ActiveX objects, so hits outside web roots are rare"
        severity = "medium"

    strings:
        $wsh1 = "WScript.Shell" ascii wide nocase
        $wsh2 = "WScript.CreateObject" ascii wide nocase
        $wsh3 = "ActiveXObject" ascii wide nocase
        $wsh4 = "Scripting.FileSystemObject" ascii wide nocase
        $obf1 = "String.fromCharCode" ascii wide
        $obf2 = /eval\s*\(\s*[a-zA-Z_$][\w$]{0,30}\s*\(/ ascii wide
        $obf3 = /\[(\s*['"][^'"]{1,8}['"]\s*,){30,}/ ascii wide
        $obf4 = ".split(\"\").reverse().join(\"\")" ascii wide
        $obf5 = "charCodeAt" ascii wide

    condition:
        filesize < 2MB and 1 of ($wsh*) and 2 of ($obf*)
}
