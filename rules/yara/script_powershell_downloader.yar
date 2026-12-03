rule Script_PowerShell_Download_Cradle
{
    meta:
        description = "PowerShell download cradle: a web download (WebClient, Invoke-WebRequest, BITS, XMLHTTP) passed to Invoke-Expression or run straight from memory"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1059.001, T1105"
        reference = "https://attack.mitre.org/techniques/T1059/001/"
        falsepositives = "Installers that pipe a vendor script into iex (for example some package manager bootstrap scripts)"
        severity = "medium"

    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Invoke-WebRequest" ascii wide nocase
        $dl4 = "Net.WebClient" ascii wide nocase
        $dl5 = "Start-BitsTransfer" ascii wide nocase
        $dl6 = "Msxml2.XMLHTTP" ascii wide nocase
        $dl7 = /\biwr\s+(-uri\s+)?['"]?https?:/ ascii wide nocase
        $ex1 = "Invoke-Expression" ascii wide nocase
        $ex2 = /\|\s*iex\b/ ascii wide nocase
        $ex3 = /\biex\s*\(/ ascii wide nocase
        $ex4 = "[Reflection.Assembly]::Load" ascii wide nocase

    condition:
        filesize < 500KB and 1 of ($dl*) and 1 of ($ex*)
}
