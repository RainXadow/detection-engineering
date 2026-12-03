rule Miner_XMRig_Binary_Or_Config
{
    meta:
        description = "XMRig cryptominer binary or JSON config, through its stratum URLs, option names and donate-level setting"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1496.001"
        reference = "https://attack.mitre.org/techniques/T1496/001/"
        falsepositives = "Deliberate mining on hosts where it is allowed"
        severity = "medium"

    strings:
        $s1 = "stratum+tcp://" ascii wide nocase
        $s2 = "stratum+ssl://" ascii wide nocase
        $s3 = "xmrig" ascii wide nocase
        $s4 = "donate-level" ascii wide nocase
        $s5 = "randomx" ascii wide nocase
        $s6 = "\"coin\"" ascii nocase
        $s7 = "cryptonight" ascii wide nocase
        $s8 = "--cpu-max-threads-hint" ascii wide nocase

    condition:
        filesize < 15MB and ((1 of ($s1, $s2) and 2 of ($s3, $s4, $s5, $s6, $s7, $s8)) or 3 of ($s3, $s4, $s5, $s7, $s8))
}
