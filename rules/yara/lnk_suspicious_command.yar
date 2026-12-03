rule LNK_Shortcut_Runs_Script_Or_LOLBin
{
    meta:
        description = "Windows shortcut (.lnk) whose target runs PowerShell, cmd, mshta or another LOLBin with arguments. Phishing campaigns ship LNK files in ZIP or ISO files"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1204.002, T1547.009"
        reference = "https://attack.mitre.org/techniques/T1204/002/"
        falsepositives = "Admin shortcuts that launch PowerShell scripts"
        severity = "medium"

    strings:
        $lolbin1 = "powershell" ascii wide nocase
        $lolbin2 = "cmd.exe" ascii wide nocase
        $lolbin3 = "mshta" ascii wide nocase
        $lolbin4 = "wscript" ascii wide nocase
        $lolbin5 = "cscript" ascii wide nocase
        $lolbin6 = "rundll32" ascii wide nocase
        $lolbin7 = "regsvr32" ascii wide nocase
        $lolbin8 = "conhost.exe --headless" ascii wide nocase
        $arg1 = "-enc" ascii wide nocase
        $arg2 = "-w hidden" ascii wide nocase
        $arg3 = "-windowstyle hidden" ascii wide nocase
        $arg4 = "http" ascii wide nocase
        $arg5 = "/c " ascii wide nocase
        $arg6 = "javascript:" ascii wide nocase

    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and filesize < 2MB and
        1 of ($lolbin*) and 1 of ($arg*)
}
