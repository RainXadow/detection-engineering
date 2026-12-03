# Business email compromise: inbox rules after a mailbox takeover

**ATT&CK:** [T1114.003 Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/),
[T1564.008 Email Hiding Rules](https://attack.mitre.org/techniques/T1564/008/) · **Rules:**
[KQL inbox rule](../rules/kql/m365_suspicious_inbox_rule.yaml),
[KQL MFA fatigue](../rules/kql/entra_mfa_fatigue.yaml),
[KQL impossible travel](../rules/kql/entra_impossible_travel.yaml),
[KQL OAuth consent](../rules/kql/entra_oauth_consent_risky_permissions.yaml)

## The attack

Business email compromise (BEC) often needs no malware. The attacker phishes a password, often through an
adversary-in-the-middle page that also steals the session cookie and so bypasses MFA. Then they sign in to Exchange
Online, read the mailbox and wait for an invoice or payment conversation. To keep access hidden they create **inbox
rules** that:

- forward or redirect copies of incoming mail to an external address;
- move replies from the real supplier or the bank to *RSS Feeds*, *Archive* or *Conversation History*, folders the
  victim never opens;
- delete messages that contain words like *invoice*, *payment*, *hacked* or *phishing*, so warnings from colleagues
  disappear.

The rule names are usually short and meaningless: `.`, `..`, `a`, or a single space.

## What the logs show

Rules created with OWA or PowerShell appear in the unified audit log, in Sentinel's `OfficeActivity` table, as
`New-InboxRule` or `Set-InboxRule`. The rule settings are in `Parameters`, a JSON array of name and value pairs:

```json
[ {"Name": "Name", "Value": "."},
  {"Name": "SubjectOrBodyContainsWords", "Value": "invoice;payment;wire"},
  {"Name": "MoveToFolder", "Value": "RSS Feeds"},
  {"Name": "MarkAsRead", "Value": "True"} ]
```

*(synthetic example)*

The KQL rule turns that array into columns with `mv-apply` and `make_bag(bag_pack(...))`. It then alerts on
forwarding, redirection, deletion, moving to rarely opened folders, or keyword filters on finance and security words.

## Building the story around the alert

The inbox rule is usually the third step of the attack. The other rules in this repository cover the steps before it:

1. **Initial access:** password spray (`entra_password_spray`), MFA fatigue (`entra_mfa_fatigue`), or a sign-in from an
   unusual country (`entra_impossible_travel`).
2. **Persistence that survives a password reset:** consent to a malicious OAuth app with mail permissions
   (`entra_oauth_consent_risky_permissions`).
3. **Collection and hiding:** the inbox rule.

During triage, check the user's `SigninLogs` in the hours before the rule was created. Look for an IP address, ASN or
country that does not fit, and a user agent such as `axios` or `python-requests`.

## Testing it

The queries are checked in CI for structure only (fields, ATT&CK IDs, balanced brackets). There is no offline KQL
engine to run them against. To test them for real, use a Microsoft 365 developer or trial tenant with Sentinel and the
Office 365 connector. Create a rule with
`New-InboxRule -Name "." -SubjectOrBodyContainsWords "invoice" -MoveToFolder "RSS Feeds"` on a test mailbox, then run
the query once the audit record arrives (this can take from minutes to an hour). The
[Atomic Red Team tests for T1114.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1114.003/T1114.003.md)
include a forwarding rule test.

## Response

1. Revoke sessions (`Revoke-MgUserSignInSession`) and reset the password. A password reset alone does not end
   existing sessions or remove OAuth grants.
2. Remove the malicious inbox rules (`Get-InboxRule`, `Remove-InboxRule`), any mailbox forwarding (`ForwardingSmtpAddress`)
   and suspicious app consents.
3. Find out what the attacker read and sent: `MailItemsAccessed` and `Send` audit events. Tell any partners who may
   have received fraudulent payment instructions.
4. Prevent repeats: phishing-resistant MFA (FIDO2, passkeys) for at-risk roles, Conditional Access with token
   protection, blocking automatic external forwarding in the outbound spam policy, and limiting user consent to
   verified publishers.
