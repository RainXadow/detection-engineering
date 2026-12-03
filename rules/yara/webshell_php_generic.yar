rule Webshell_PHP_Eval_Of_Request_Input
{
    meta:
        description = "PHP web shell that passes request input (GET, POST, COOKIE, REQUEST) to eval, assert, system or similar, directly or after base64/rot13 decoding"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1505.003"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        falsepositives = "Badly written legitimate scripts; review any hit on a production web root"
        severity = "high"

    strings:
        $php = "<?php" nocase
        $exec_input = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(|str_rot13\s*\(|gzinflate\s*\(|stripslashes\s*\()*\s*\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/ nocase
        $create_function = /create_function\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $preg_e = /preg_replace\s*\(\s*['"].{1,40}\/e['"]\s*,\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase

    condition:
        $php and filesize < 200KB and any of ($exec_input, $create_function, $preg_e)
}
