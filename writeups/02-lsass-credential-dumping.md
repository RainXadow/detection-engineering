# LSASS credential dumping: four ways to see the same attack

**ATT&CK:** [T1003.001 LSASS Memory](https://attack.mitre.org/techniques/T1003/001/) · **Rules:**
[comsvcs MiniDump](../rules/sigma/credential-access/win_proc_lsass_dump_comsvcs.yml),
[ProcDump](../rules/sigma/credential-access/win_proc_procdump_lsass.yml),
[Sysmon process access](../rules/sigma/credential-access/win_process_access_lsass_suspicious.yml),
[Mimikatz commands](../rules/sigma/credential-access/win_proc_mimikatz_commands.yml),
[CQL](../rules/cql/falcon_lsass_dump_comsvcs.yaml), [YARA](../rules/yara/hacktool_mimikatz_strings.yar)

## The technique

`lsass.exe` holds credential material for logged-on users: NTLM hashes, Kerberos tickets and, on badly configured
systems, cleartext passwords. With local admin rights an attacker reads that memory, either live (Mimikatz
`sekurlsa::logonpasswords`) or by writing a dump file and parsing it offline with Mimikatz or pypykatz. One dump on a
server where an admin logged on can give the attacker domain-wide access.

## Why one rule is not enough

Each method leaves different evidence, so coverage is layered:

| Method | Evidence | Rule |
|---|---|---|
| `rundll32 comsvcs.dll, MiniDump <pid> out.dmp full` | Process creation with a very specific command line | comsvcs MiniDump (critical) |
| `procdump -ma lsass.exe` | Process creation; ProcDump is signed by Microsoft | ProcDump LSASS |
| Custom tools, Mimikatz, nanodump, direct syscalls | No telling command line, but the tool must open a handle to LSASS | Sysmon event 10 with dumping access masks |
| Mimikatz run with commands on the command line | `sekurlsa::`, `lsadump::` | Mimikatz commands (critical) |
| Mimikatz binary or script on disk | File content | YARA |

The process access rule is the most generic. It looks for Sysmon **event 10** where `TargetImage` is `lsass.exe` and
`GrantedAccess` is one of the masks dumping tools ask for (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`,
`0x1f3fff`), opened by a process outside System32, SysWOW64 and Program Files. Security products and backup agents
also open LSASS, so allow-list them by path and signer.

Synthetic example:

```text
EventID=10  SourceImage=C:\Users\anna\Downloads\m.exe  TargetImage=C:\Windows\System32\lsass.exe
GrantedAccess=0x1010  CallTrace=C:\Windows\SYSTEM32\ntdll.dll+9d4c4|...
```

## Data source notes

- Sysmon event 10 must be configured to log access to `lsass.exe`. The SwiftOnSecurity and Olaf Hartong configs do
  this. Without it, the third row of the table is blind.
- In Defender for Endpoint the comsvcs and ProcDump rules convert to `DeviceProcessEvents` queries (see
  `converted/kql-defender-xdr/`). Defender raises its own alerts for LSASS access, which these rules complement.
- In CrowdStrike Falcon the same command line logic is in the CQL rule over `ProcessRollup2`.

## Testing it

- CI runs each Sigma rule against synthetic process creation and process access events. Benign examples are included,
  such as `regsvr32 comsvcs.dll`, ProcDump against `w3wp.exe` and Defender opening LSASS.
- In a lab VM with Sysmon, the [Atomic Red Team tests for T1003.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md)
  cover comsvcs, ProcDump and several dumping tools. Turn off LSA protection and the EDR's blocking mode only on the
  test VM.

## Triage

1. Was a dump file written (`.dmp` or a renamed file)? Where is it now, and was it copied off the host?
2. Which accounts had sessions on that host? Treat their credentials as compromised.
3. How did the attacker get local admin on the host? The dump is usually the second or third step, not the first.

## Hardening

Enable **LSA protection (RunAsPPL)** and **Credential Guard**. Make sure WDigest is off
(`UseLogonCredential = 0`). Use the ASR rule *Block credential stealing from the Windows local security authority
subsystem*. Keep privileged accounts off workstations, following a tiered admin model.
