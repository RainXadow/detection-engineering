rule Dropper_HTA_Runs_Script_Or_Download
{
    meta:
        description = "HTML Application (.hta) that creates WScript.Shell or Shell.Application and runs PowerShell, cmd or a download. HTA files run with full user rights through mshta.exe"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1218.005, T1204.002"
        reference = "https://attack.mitre.org/techniques/T1218/005/"
        falsepositives = "Old internal HTA tools"
        severity = "high"

    strings:
        $hta1 = "<hta:application" ascii wide nocase
        $hta2 = "<script" ascii wide nocase
        $obj1 = "WScript.Shell" ascii wide nocase
        $obj2 = "Shell.Application" ascii wide nocase
        $obj3 = "ActiveXObject" ascii wide nocase
        $run1 = "powershell" ascii wide nocase
        $run2 = "cmd /c" ascii wide nocase
        $run3 = "cmd.exe /c" ascii wide nocase
        $run4 = "XMLHTTP" ascii wide nocase
        $run5 = "ADODB.Stream" ascii wide nocase
        $run6 = ".Run(" ascii wide nocase
        $run7 = "ShellExecute" ascii wide nocase

    condition:
        filesize < 2MB and $hta2 and ($hta1 or $obj3) and 1 of ($obj*) and 1 of ($run*)
}
