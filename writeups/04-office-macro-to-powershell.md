# From a phishing document to PowerShell: following the process tree

**ATT&CK:** [T1566.001 Spearphishing Attachment](https://attack.mitre.org/techniques/T1566/001/),
[T1204.002 Malicious File](https://attack.mitre.org/techniques/T1204/002/),
[T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/) · **Rules:**
[Office spawns shell](../rules/sigma/execution/win_proc_office_spawns_shell_or_script_host.yml),
[encoded PowerShell](../rules/sigma/execution/win_proc_powershell_encoded_command.yml),
[download cradle](../rules/sigma/execution/win_proc_powershell_download_and_execute.yml),
[KQL join with network](../rules/kql/defender_encoded_powershell_then_network.yaml),
[CQL](../rules/cql/falcon_office_spawns_shell.yaml), [YARA VBA](../rules/yara/maldoc_vba_autoexec_shell.yar)

## The chain

A common intrusion chain: a user opens an attached document and enables content. A VBA macro (`AutoOpen`,
`Document_Open`) starts PowerShell, which downloads and runs the next stage in memory. Microsoft now blocks macros in
files from the internet by default, so attackers moved to ISO, LNK and HTA delivery. The chain after the first click
looks much the same, and older environments or trusted locations still allow macros.

```text
OUTLOOK.EXE
 └─ WINWORD.EXE  invoice_0423.docm
     └─ powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBi...
         └─ (network) 203.0.113.10:443
```

*(synthetic example)*

## One detection per link

| Link | What to look for | Rule |
|---|---|---|
| Document on disk | VBA auto-exec + `WScript.Shell`/`Shell()` + LOLBin name | YARA `Maldoc_VBA_AutoExec_With_Shell` |
| Office starts a child | `ParentImage` is Word, Excel, PowerPoint or Outlook; child is a shell, script host or LOLBin | Sigma + CQL, high |
| PowerShell arguments | `-enc` and its abbreviations; `DownloadString`, `IWR` + `IEX` | Sigma, medium / high |
| PowerShell talks to the internet | Encoded PowerShell with a public connection within 5 minutes | KQL join (Defender XDR), high |

The parent-child rule has the best signal-to-noise ratio: Office has very few legitimate reasons to start
PowerShell. The encoded command rule alone is noisier, because SCCM and other management tools use `-EncodedCommand`
(the rule filters the SCCM agent as its parent). The KQL rule joins `DeviceProcessEvents` with
`DeviceNetworkEvents` on `DeviceId` and process ID to raise confidence.

### Matching every abbreviation

PowerShell accepts any unambiguous prefix of a parameter: `-e`, `-en`, `-enc`, `-encodedcommand`, and `/` instead of
`-`. The Sigma rule uses the `windash` modifier, which expands `-` into `-`, `/` and Unicode dash variants. The CQL and
KQL versions use a regex.

## Decoding the payload during triage

The `-EncodedCommand` value is Base64 of UTF-16LE text:

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('SQBFAFgA...'))
```

```bash
echo 'SQBFAFgA...' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

CyberChef: *From Base64* then *Decode text (UTF-16LE)*. Decoded payloads are often a second layer (compressed or
XOR-encoded); keep decoding until you reach a URL or shellcode loader.

## Testing it

- CI checks each Sigma rule against synthetic process events. Benign examples are included: Word starting Excel,
  PowerShell running a local script and the SCCM agent's encoded commands.
- YARA tests use in-memory macro text that matches or does not match (a macro with only a `MsgBox`).
- In a lab, the [Atomic Red Team tests for T1204.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1204.002/T1204.002.md)
  generate Office documents whose macros start a process.

## Response

Isolate the host and get the original email: sender, other recipients and whether anyone else opened it. Block the
download URL and its domain. Search the fleet for the same parent-child pair and the same hash. Then look at what the
second stage did, as the encoded command is only the loader.

## Hardening

Block macros from the internet (the default since 2022, but check GPO overrides and trusted locations). Enable the ASR
rules *Block all Office applications from creating child processes* and *Block Office applications from creating
executable content*. Use PowerShell Constrained Language Mode with WDAC/AppLocker, and Script Block Logging (event
4104) so the decoded script is logged.
