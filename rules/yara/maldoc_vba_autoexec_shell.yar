rule Maldoc_VBA_AutoExec_With_Shell
{
    meta:
        description = "VBA macro source or Office file that runs code automatically on open and starts a process or script (Shell, WScript.Shell, WMI)"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1204.002, T1059.005, T1566.001"
        reference = "https://attack.mitre.org/techniques/T1059/005/"
        falsepositives = "Legitimate macros that open another program on start-up. Rare outside finance tooling"
        severity = "high"

    strings:
        $auto1 = "AutoOpen" ascii wide nocase
        $auto2 = "Document_Open" ascii wide nocase
        $auto3 = "Workbook_Open" ascii wide nocase
        $auto4 = "Auto_Open" ascii wide nocase
        $auto5 = "Document_Close" ascii wide nocase
        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = /\bShell\s*\(/ ascii wide nocase
        $exec3 = "Win32_Process" ascii wide nocase
        $exec4 = "Shell.Application" ascii wide nocase
        $exec5 = "CreateObject(\"MSXML2.XMLHTTP" ascii wide nocase
        $lolbin1 = "powershell" ascii wide nocase
        $lolbin2 = "mshta" ascii wide nocase
        $lolbin3 = "certutil" ascii wide nocase
        $lolbin4 = "rundll32" ascii wide nocase
        $lolbin5 = "regsvr32" ascii wide nocase

    condition:
        filesize < 10MB and 1 of ($auto*) and 1 of ($exec*) and 1 of ($lolbin*)
}
