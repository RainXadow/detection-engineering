rule HackTool_Mimikatz_Strings
{
    meta:
        description = "Mimikatz binaries and scripts: module command syntax and unique strings, which survive renaming and simple recompilation"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1003.001, T1003.006, T1558.001"
        reference = "https://attack.mitre.org/software/S0002/"
        falsepositives = "Security tooling and documentation that quote Mimikatz commands"
        severity = "high"

    strings:
        $cmd1 = "sekurlsa::logonpasswords" ascii wide nocase
        $cmd2 = "lsadump::dcsync" ascii wide nocase
        $cmd3 = "lsadump::sam" ascii wide nocase
        $cmd4 = "kerberos::golden" ascii wide nocase
        $cmd5 = "privilege::debug" ascii wide nocase
        $cmd6 = "sekurlsa::pth" ascii wide nocase
        $str1 = "gentilkiwi" ascii wide nocase
        $str2 = "Benjamin DELPY" ascii wide nocase
        $str3 = "mimikatz" ascii wide nocase
        $str4 = "mimilib" ascii wide nocase

    condition:
        3 of ($cmd*) or (1 of ($cmd*) and 2 of ($str*))
}
