rule Webshell_ASPX_Command_Execution
{
    meta:
        description = "ASP.NET web shell that starts cmd.exe or powershell.exe from request input, or compiles code sent in the request"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1505.003"
        reference = "https://attack.mitre.org/techniques/T1505/003/"
        falsepositives = "Admin pages that run diagnostics; these should not exist on internet-facing servers"
        severity = "high"

    strings:
        $page1 = "<%@ Page" nocase
        $page2 = "<%@ WebHandler" nocase
        $page3 = "runat=\"server\"" nocase
        $proc = "System.Diagnostics.Process" nocase
        $start = "ProcessStartInfo" nocase
        $shell1 = "cmd.exe" nocase
        $shell2 = "powershell" nocase
        $input1 = "Request.Form" nocase
        $input2 = "Request.QueryString" nocase
        $input3 = "Request.Item" nocase
        $input4 = "Request[" nocase
        $compile1 = "CompileAssemblyFromSource" nocase
        $compile2 = "Assembly.Load" nocase

    condition:
        filesize < 300KB and 1 of ($page*) and 1 of ($input*) and
        ((($proc or $start) and 1 of ($shell*)) or 1 of ($compile*))
}
