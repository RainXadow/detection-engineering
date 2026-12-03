# Kerberoasting: detecting offline attacks on service account passwords

**ATT&CK:** [T1558.003 Kerberoasting](https://attack.mitre.org/techniques/T1558/003/) · **Rules:**
[Sigma (single event + correlation)](../rules/sigma/credential-access/win_security_kerberoasting_rc4_tickets.yml),
[KQL for Sentinel](../rules/kql/windows_kerberoasting_securityevent.yaml)

## The technique

Any authenticated domain user can ask a domain controller for a Kerberos service ticket (TGS) for any account that has a
Service Principal Name (SPN). Part of that ticket is encrypted with a key derived from the service account's password.
The attacker saves the ticket and cracks it offline with hashcat or John the Ripper, without sending any further
traffic to the domain.

Service accounts are a good target because they often have old, human-chosen passwords that never expire. They also
tend to have more rights than needed, sometimes Domain Admin.

Typical tools: Rubeus (`kerberoast`), Impacket (`GetUserSPNs.py`), PowerView (`Invoke-Kerberoast`). They ask for
**RC4-HMAC (encryption type 0x17)** tickets on purpose, because RC4 hashes crack orders of magnitude faster than AES.

## What it looks like in the logs

The domain controller writes **event 4769** (*A Kerberos service ticket was requested*) when "Audit Kerberos Service
Ticket Operations" is enabled. The fields that matter:

| Field | Normal | Kerberoasting |
|---|---|---|
| `TicketEncryptionType` | `0x12` (AES256) in a modern domain | `0x17` (RC4) |
| `ServiceName` | Mostly computer accounts (`HOST01$`) | User service accounts (`svc_sql`, `svc_backup`) |
| Spread | One user, a few services they actually use | One user, many services in seconds |
| `Status` | `0x0` | `0x0` (the request succeeds; nothing fails) |

Synthetic example of one request:

```text
EventID=4769  TargetUserName=anna@CORP.LOCAL  ServiceName=svc_sql
TicketEncryptionType=0x17  Status=0x0  IpAddress=::ffff:10.0.4.20
```

## Detection logic

Two layers, because a single RC4 ticket is not always malicious:

1. **Single event, medium:** an RC4 service ticket for a non-computer account, excluding `krbtgt`. In a domain that
   has moved to AES this should almost never happen, so it doubles as an inventory of legacy services.
2. **Correlation, high:** the same account requests RC4 tickets for **five or more different services in ten
   minutes**. That spread is what tools produce and legacy applications do not.

The Sigma correlation is a `value_count` on `ServiceName`, grouped by `TargetUserName`. The Kusto and OpenSearch
backends cannot convert correlations yet, so the Sentinel version is written in native KQL with `dcount()`.

## Testing it

- The Sigma rules are tested in CI against synthetic events: five RC4 requests from one user must fire. Computer
  accounts, `krbtgt` and AES tickets must not.
- To emulate in a lab domain, the [Atomic Red Team tests for T1558.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1558.003/T1558.003.md)
  run Rubeus and PowerView. Create two or three test accounts with SPNs and weak passwords first, and enable Kerberos
  service ticket auditing on the DC.

## Triage

1. Who requested the tickets, and from which host (`IpAddress`)? Is it an admin workstation or a random laptop?
2. Which services? Look up the SPN accounts and their group memberships. A Domain Admin service account is urgent.
3. Is there process telemetry on the source host at the same time (Rubeus, PowerShell with `Invoke-Kerberoast`,
   Python with Impacket)?
4. Did any of the targeted service accounts log on from unusual places afterwards? That suggests the password was
   cracked.

## Response and hardening

- Reset the passwords of every targeted service account to long random values (25+ characters). Move them to
  **group Managed Service Accounts (gMSA)** where possible, which rotate 120-character passwords automatically.
- Set `msDS-SupportedEncryptionTypes` to AES only on service accounts, and plan to disable RC4 domain-wide.
- Remove unneeded SPNs and excess privileges from service accounts.
- Consider a honeypot account with an SPN that nothing uses: any ticket request for it is malicious.
