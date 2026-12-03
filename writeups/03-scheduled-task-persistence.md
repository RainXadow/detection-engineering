# Scheduled task persistence: process, Security log and task content

**ATT&CK:** [T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) · **Rules:**
[schtasks command line](../rules/sigma/persistence/win_proc_schtasks_create_suspicious.yml),
[Security event 4698](../rules/sigma/persistence/win_security_scheduled_task_suspicious_content.yml)

## The technique

Scheduled tasks are one of the most common persistence methods on Windows. They run at logon, at startup or on a
timer, can run as SYSTEM, and blend in with hundreds of legitimate tasks. Attackers create them with `schtasks.exe`,
with the PowerShell `Register-ScheduledTask` cmdlets, over the network through the Task Scheduler RPC interface, or by
dropping XML files.

## Two complementary detections

**1. Process creation (`schtasks.exe /create`).** It shows who created the task, from which parent process and with
which command line. The rule fires when the task action runs a script interpreter or LOLBin (PowerShell, cmd, mshta,
rundll32, regsvr32...), points to a URL, or runs a file from a user-writable folder (`\AppData\`, `\Temp\`,
`\Users\Public\`, `\ProgramData\`).

```text
# synthetic example
schtasks /create /sc minute /mo 30 /tn "OneDrive Sync" /tr "powershell -w hidden -enc SQBFAFgA"
```

Its blind spot: tasks created without `schtasks.exe`, through the API, PowerShell cmdlets or remotely.

**2. Security event 4698 (*A scheduled task was created*).** It is written whichever way the task was created, and
`TaskContent` holds the full task XML. The rule looks inside the `<Exec>` action for the same suspicious interpreters
and paths. It needs "Audit Other Object Access Events" enabled.

```xml
<!-- synthetic TaskContent fragment -->
<Exec><Command>powershell.exe</Command><Arguments>-nop -enc SQBFAFgA</Arguments></Exec>
```

Using both gives context (who and from where) and coverage (any creation method).

## Tuning

Software updaters (Google, Adobe, Microsoft Edge) create tasks constantly. They point to `Program Files` and their
own binaries, so they do not match these rules. Things that do need allow-listing:

- IT deployment tools that register PowerShell scripts as tasks: filter by task name and creating parent.
- Management agents under `ProgramData`: filter by the exact command path.

Allow-list narrowly. Never exclude all of PowerShell or all of `ProgramData`.

## Testing it

- CI tests include benign cases: `schtasks /query`, a backup agent in `Program Files`, and a 4699 (task deleted)
  event that must not fire.
- To emulate: the [Atomic Red Team tests for T1053.005](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.md)
  create tasks with `schtasks.exe` and with PowerShell cmdlets. Running both shows the gap that the 4698 rule closes.

## Triage

1. Read the full task: action, trigger, run-as account. `schtasks /query /tn <name> /xml` or the XML in 4698.
2. What does the action run? Get the script or binary and check its hash and content.
3. Who created it, and what else did that process or account do in the same minutes?
4. Look for the same task name on other hosts. Attackers often push one task everywhere.

## Response

Disable and export the task (keep it as evidence), then delete it and the payload. Look for the other persistence
methods attackers usually add alongside it: Run keys, services and WMI subscriptions. This repository has rules for
each in `rules/sigma/persistence/`.
