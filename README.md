# Detection Engineering

[![validate](https://github.com/RainXadow/detection-engineering/actions/workflows/validate.yml/badge.svg)](https://github.com/RainXadow/detection-engineering/actions/workflows/validate.yml)

Detection rules for Windows, Linux, Microsoft 365, Entra ID, Azure and Kubernetes (AKS), mapped to MITRE ATT&CK. Written in **Sigma**,
**KQL** (Microsoft Sentinel / Defender XDR), **CQL** (CrowdStrike Falcon Next-Gen SIEM) and **YARA**.

Every rule has a description, ATT&CK mapping, severity and known false positives. Every rule is checked in CI:

- **Sigma:** `sigma check` with all validators. Conversion to OpenSearch (Lucene, ECS fields), to Defender XDR KQL
  for endpoint rules and to Microsoft Sentinel KQL for Azure rules. Each rule also runs against **synthetic events it must match and must not match**: it is converted to SQL
  with the pySigma SQLite backend and executed, correlation rules included.
- **YARA:** every file compiles. Every rule matches its positive samples and none of its negative samples. Samples are
  generated in memory, including minimal PE files for the `pe` module rules.
- **KQL and CQL:** structure checks (required fields, valid ATT&CK IDs, known tables, balanced brackets). No offline
  engine exists for these languages, so each query is written against the vendor schema documentation linked in the
  rule.

The rules are a starting point, not a drop-in product. Thresholds and allow-lists need tuning against each
environment's own baseline. Each rule's false positive notes say where to start.

## Coverage

<!-- coverage:start -->
| Tactic | Sigma | KQL | CQL | YARA | Techniques |
|---|---:|---:|---:|---:|---:|
| Initial Access | 3 | 2 | 1 | 1 | 3 |
| Execution | 16 | 2 | 3 | 5 | 14 |
| Persistence | 14 | 3 | 1 | 3 | 16 |
| Privilege Escalation | 7 | 3 |  | 2 | 11 |
| Stealth | 11 | 3 | 1 | 4 | 16 |
| Defense Impairment | 8 | 1 | 1 |  | 5 |
| Credential Access | 13 | 5 | 2 | 1 | 14 |
| Discovery | 4 |  | 1 |  | 10 |
| Lateral Movement | 5 |  |  |  | 4 |
| Collection | 2 | 2 |  |  | 4 |
| Command And Control | 7 | 1 | 2 | 1 | 5 |
| Exfiltration | 4 |  | 1 |  | 4 |
| Impact | 3 |  | 1 | 2 | 4 |
| **Total rules** | **70** | **12** | **10** | **12** | **96** |
<!-- coverage:end -->

The full list with what each rule detects and its false positives is in **[docs/RULES.md](docs/RULES.md)**.
To see the coverage on the ATT&CK matrix, load
[docs/attack-navigator-layer.json](docs/attack-navigator-layer.json) in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (*Open Existing Layer* then *Upload from local*).

ATT&CK tags follow the current ATT&CK release used by pySigma, in which Defense Evasion is split into **Stealth** and
**Defense Impairment**. The Sentinel rules use Sentinel's own tactic names, as required by its analytics rule schema.

## Writeups

Longer explanations of selected detections: how the technique works, what it leaves in the logs, why the rule is
built the way it is, how to test it and what to do when it fires.

1. [Kerberoasting: detecting offline attacks on service account passwords](writeups/01-kerberoasting.md)
2. [LSASS credential dumping: four ways to see the same attack](writeups/02-lsass-credential-dumping.md)
3. [Scheduled task persistence: process, Security log and task content](writeups/03-scheduled-task-persistence.md)
4. [From a phishing document to PowerShell: following the process tree](writeups/04-office-macro-to-powershell.md)
5. [Business email compromise: inbox rules after a mailbox takeover](writeups/05-m365-inbox-rule-bec.md)

## Repository layout

```text
rules/
  sigma/<tactic>/      Sigma rules, one folder per ATT&CK tactic (win_, lnx_, azure_, k8s_ prefixes)
  kql/                 Microsoft Sentinel analytics rules (YAML with the KQL query)
  cql/                 CrowdStrike Next-Gen SIEM correlation and hunting queries
  yara/                YARA rules
converted/             Sigma rules converted to OpenSearch Lucene, Defender XDR KQL and Sentinel KQL (generated)
docs/                  Rule catalogue and ATT&CK Navigator layer (generated)
tests/                 pytest suite and synthetic events (tests/events/<tactic>.yml)
tools/                 convert.py (Sigma conversions), build_docs.py (catalogue, layer, coverage table)
writeups/              Detection writeups
```

## Using the rules

Convert a Sigma rule for your SIEM with [sigma-cli](https://github.com/SigmaHQ/sigma-cli):

```bash
pip install sigma-cli
sigma plugin install opensearch
# ecs_windows is meant for OpenSearch, but sigma-cli lists it under another backend name, hence the flag
sigma convert -t opensearch_lucene -p ecs_windows --disable-pipeline-check \
  rules/sigma/credential-access/win_proc_lsass_dump_comsvcs.yml

sigma plugin install kusto
sigma convert -t kusto -p microsoft_xdr rules/sigma/execution/win_proc_office_spawns_shell_or_script_host.yml
```

Pre-converted queries are in `converted/` (see [converted/README.md](converted/README.md)). The OpenSearch queries
use ECS field names for Windows (as shipped by Winlogbeat) and `kubernetes.audit.*` for Kubernetes. Map them to your
own index fields if they differ. Correlation rules are not converted by any backend yet; their native versions are in
`rules/kql/` and `rules/cql/`.

The KQL files follow the Microsoft Sentinel analytics rule format and can be imported as scheduled rules. The `query`
field also runs as-is in the Logs blade. The CQL queries run in Falcon's Advanced Event Search and can be saved as
correlation rules with the schedule given in each file.

## Running the checks locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
pip install --no-deps pySigma-backend-kusto==1.0.1 pySigma-backend-elasticsearch==2.1.1 pySigma-backend-opensearch==2.0.3

sigma check --fail-on-issues rules/sigma
pytest -q
python tools/convert.py       # regenerate converted/
python tools/build_docs.py    # regenerate docs/ and the coverage table above
```

### Adding a rule

1. Write the rule in `rules/sigma/<tactic>/`, using the existing files as a template (`id` is a new UUID v4).
2. Add events to `tests/events/<tactic>.yml` under the rule's file name, with at least one `match` and one
   `no_match` event. Correlation rules take a timestamped event set per correlation.
3. Run `pytest`, `python tools/convert.py` and `python tools/build_docs.py`, then commit the generated files too.

## Author

Jesus Luna Garcia, security engineer focused on SIEM engineering and detection (Microsoft Sentinel, CrowdStrike
Falcon Next-Gen SIEM).

Released under the [MIT License](LICENSE).
