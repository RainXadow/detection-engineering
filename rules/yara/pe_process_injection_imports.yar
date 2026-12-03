import "pe"

rule PE_Remote_Process_Injection_Imports
{
    meta:
        description = "Small PE that imports the classic remote injection API set: open a process, allocate and write memory in it, then start a remote thread or queue an APC"
        author = "Jesus Luna Garcia"
        date = "2026-12-03"
        attack = "T1055"
        reference = "https://attack.mitre.org/techniques/T1055/"
        falsepositives = "Debuggers, game anti-cheat and some security products. Use with other signals"
        severity = "medium"

    condition:
        pe.is_pe and filesize < 3MB and
        pe.imports("kernel32.dll", "OpenProcess") and
        pe.imports("kernel32.dll", "VirtualAllocEx") and
        pe.imports("kernel32.dll", "WriteProcessMemory") and
        (pe.imports("kernel32.dll", "CreateRemoteThread") or pe.imports("kernel32.dll", "QueueUserAPC") or pe.imports("ntdll.dll", "NtCreateThreadEx"))
}
