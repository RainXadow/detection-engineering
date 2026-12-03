"""Native KQL (Microsoft Sentinel analytics rule format) and CQL (CrowdStrike Next-Gen SIEM) rules.

There is no offline parser for either language, so these tests check structure: required fields, valid ATT&CK
technique IDs, unique IDs, a known source table and balanced brackets. Queries were written against the vendor schema
documentation linked in each rule.
"""
import pathlib
import re
import uuid

import pytest
import yaml
from sigma.data import mitre_attack

ROOT = pathlib.Path(__file__).resolve().parents[1]
KQL = sorted((ROOT / "rules" / "kql").glob("*.yaml"))
CQL = sorted((ROOT / "rules" / "cql").glob("*.yaml"))

SENTINEL_TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution", "Persistence", "PrivilegeEscalation",
    "DefenseEvasion", "CredentialAccess", "Discovery", "LateralMovement", "Collection", "Exfiltration",
    "CommandAndControl", "Impact",
}
KQL_TABLES = {
    "SigninLogs", "AuditLogs", "OfficeActivity", "SecurityEvent", "DeviceProcessEvents",
    "DeviceNetworkEvents", "Syslog", "CommonSecurityLog", "AzureDiagnostics",
}
SIGMA_TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence", "privilege-escalation",
    "stealth", "defense-impairment", "credential-access", "discovery", "lateral-movement", "collection",
    "command-and-control", "exfiltration", "impact",
}


def strip_literals(query, regex_literals):
    """Remove string literals (and CQL /regex/ literals) so brackets inside them are not counted."""
    if regex_literals:
        query = re.sub(r"(?<![\w)])/(?:[^/\\\n]|\\.)+/[a-z]*", "//", query)
    query = re.sub(r'@?"(?:[^"\\]|\\.)*"', '""', query)
    query = re.sub(r"'(?:[^'\\]|\\.)*'", "''", query)
    return query


def balanced(query, regex_literals=False):
    pairs, stack = {")": "(", "]": "[", "}": "{"}, []
    for ch in strip_literals(query, regex_literals):
        if ch in "([{":
            stack.append(ch)
        elif ch in pairs:
            if not stack or stack.pop() != pairs[ch]:
                return False
    return not stack


def known_technique(tid):
    return tid in mitre_attack.mitre_attack_techniques


@pytest.mark.parametrize("path", KQL, ids=lambda p: p.name)
def test_kql_rule(path):
    rule = yaml.safe_load(path.read_text())
    for key in ("id", "name", "description", "severity", "requiredDataConnectors", "queryFrequency", "queryPeriod",
                "triggerOperator", "triggerThreshold", "tactics", "relevantTechniques", "query", "entityMappings", "kind"):
        assert key in rule, f"missing {key}"
    uuid.UUID(rule["id"])
    assert rule["severity"] in {"Informational", "Low", "Medium", "High"}
    assert set(rule["tactics"]) <= SENTINEL_TACTICS
    assert all(known_technique(t) for t in rule["relevantTechniques"])
    assert "False positives:" in rule["description"]
    assert any("attack.mitre.org" in r for r in rule["metadata"]["references"])
    tables = set(re.findall(r"\b([A-Z][A-Za-z]+(?:Logs|Events?|Activity|Trail|Log|Diagnostics))\b", rule["query"])) & KQL_TABLES
    assert tables, "query must read a known table"
    assert balanced(rule["query"])
    if "alertDetailsOverride" in rule:
        assert rule["alertDetailsOverride"]["alertSeverityColumnName"] in rule["query"]


@pytest.mark.parametrize("path", CQL, ids=lambda p: p.name)
def test_cql_rule(path):
    rule = yaml.safe_load(path.read_text())
    for key in ("id", "name", "description", "author", "date", "platform", "data_source", "type", "severity",
                "schedule", "attack", "references", "query"):
        assert key in rule, f"missing {key}"
    uuid.UUID(rule["id"])
    assert rule["type"] in {"correlation_rule", "hunting"}
    assert rule["severity"] in {"informational", "low", "medium", "high", "critical"}
    assert set(rule["attack"]["tactics"]) <= SIGMA_TACTICS
    assert all(known_technique(t) for t in rule["attack"]["techniques"])
    assert "False positives:" in rule["description"] or rule["type"] == "hunting"
    assert any("attack.mitre.org" in r for r in rule["references"])
    assert balanced(rule["query"], regex_literals=True)


def test_unique_ids_across_all_rules():
    ids = [yaml.safe_load(p.read_text())["id"] for p in KQL + CQL]
    for p in (ROOT / "rules" / "sigma").rglob("*.yml"):
        ids += [d["id"] for d in yaml.safe_load_all(p.read_text())]
    assert len(ids) == len(set(ids))
