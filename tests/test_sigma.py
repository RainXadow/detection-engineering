"""Quality gates for the Sigma rules.

1. Every file parses, passes metadata conventions and maps to valid ATT&CK techniques.
2. Every detection rule converts to OpenSearch Lucene; endpoint rules convert to Defender XDR KQL and Azure rules to
   Microsoft Sentinel KQL.
3. Every rule has synthetic test events: the rule is converted to SQL with the
   pySigma SQLite backend and must match the "match" events and none of the
   "no_match" events. Correlation rules are checked the same way against a set
   of timestamped events.
"""
import pathlib
import re
import sqlite3
import uuid

import sys

import pytest
import yaml
from sigma.backends.kusto import KustoBackend
from sigma.backends.sqlite import sqliteBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.rule import SigmaDetection, SigmaDetectionItem, SigmaRule

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from convert import has_correlation, opensearch_backend, sentinel_azure_pipeline, sentinel_supported, xdr_supported  # noqa: E402

RULES = sorted((ROOT / "rules" / "sigma").rglob("*.yml"))
EVENTS = {}
for f in sorted((ROOT / "tests" / "events").glob("*.yml")):
    for stem, case in (yaml.safe_load(f.read_text()) or {}).items():
        assert stem not in EVENTS, f"duplicate test case {stem}"
        EVENTS[stem] = case

PREFIX_PRODUCT = {"win": "windows", "lnx": "linux", "azure": "azure", "k8s": "kubernetes"}
LEVELS = {"informational", "low", "medium", "high", "critical"}
TACTICS = {
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
}


def load(path):
    return SigmaCollection.from_yaml(path.read_text())


def ids(path):
    return path.relative_to(ROOT / "rules" / "sigma").as_posix()


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_metadata(path):
    docs = list(yaml.safe_load_all(path.read_text()))
    prefix = path.name.split("_")[0]
    assert prefix in PREFIX_PRODUCT, "file name must start with win_, lnx_, azure_ or k8s_"
    folder_tactic = path.parent.name
    assert folder_tactic in TACTICS
    for doc in docs:
        for key in ("title", "id", "status", "description", "author", "date", "tags", "level", "falsepositives", "references"):
            assert doc.get(key), f"{doc.get('title')}: missing {key}"
        uuid.UUID(str(doc["id"]))
        assert doc["level"] in LEVELS
        assert len(doc["title"]) <= 110
        techniques = [t for t in doc["tags"] if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)]
        tactics = [t.split(".", 1)[1] for t in doc["tags"] if t.split(".", 1)[1] in TACTICS]
        assert techniques, "at least one ATT&CK technique tag"
        assert tactics, "at least one ATT&CK tactic tag"
        assert any("attack.mitre.org" in r for r in doc["references"])
        if "logsource" in doc:
            assert doc["logsource"]["product"] == PREFIX_PRODUCT[prefix]
    assert folder_tactic in [t.split(".", 1)[1] for t in docs[0]["tags"]], "folder must match a tactic of the rule"


def test_unique_ids_and_names():
    seen = {}
    for path in RULES:
        for doc in yaml.safe_load_all(path.read_text()):
            for key in ("id", "name"):
                if doc.get(key):
                    assert doc[key] not in seen, f"{doc[key]} used in {seen.get(doc[key])} and {path.name}"
                    seen[doc[key]] = path.name


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_converts_to_opensearch(path):
    collection = load(path)
    if has_correlation(collection):
        pytest.skip("correlations are not supported by the OpenSearch backend; see rules/kql and rules/cql")
    queries = opensearch_backend(collection).convert(collection)
    assert queries and all(q.strip() for q in queries)


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_converts_to_kql_sentinel(path):
    collection = load(path)
    if not sentinel_supported(collection):
        pytest.skip("not an Azure Activity or Entra ID audit rule")
    queries = KustoBackend(processing_pipeline=sentinel_azure_pipeline()).convert(collection)
    assert queries and all(q.startswith(("AzureActivity\n", "AuditLogs\n")) for q in queries)


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_converts_to_kql_defender_xdr(path):
    collection = load(path)
    if not xdr_supported(collection):
        pytest.skip("no Defender XDR table for this log source")
    queries = KustoBackend(processing_pipeline=microsoft_xdr_pipeline()).convert(collection)
    assert queries and all(q.startswith("Device") for q in queries)


# ---------------------------------------------------------------- event tests

def _fields(detection):
    if isinstance(detection, SigmaDetection):
        for item in detection.detection_items:
            yield from _fields(item)
    elif isinstance(detection, SigmaDetectionItem) and detection.field:
        yield detection.field


def rule_fields(rule):
    if isinstance(rule, SigmaCorrelationRule):
        fields = set(rule.group_by or [])
        if rule.condition.fieldref:
            fields.add(rule.condition.fieldref)
        for ref in rule.rules:
            fields |= rule_fields(ref.rule)
        return fields
    return {f for det in rule.detection.detections.values() for f in _fields(det)}


def run(rule, events):
    backend = sqliteBackend()
    if isinstance(rule, SigmaCorrelationRule):
        # The backend compiles the referenced base rules first and reuses them in the correlation query.
        for ref in rule.rules:
            backend.convert_rule(ref.rule)
        queries = backend.convert_correlation_rule(rule)
    else:
        queries = backend.convert_rule(rule)
    columns = sorted(rule_fields(rule) | {k for e in events for k in e} | {"timestamp"})
    con = sqlite3.connect(":memory:")
    # Sigma string matching is case-insensitive; NOCASE makes SQLite "=" behave the same way.
    con.execute("CREATE TABLE logs (" + ", ".join(f"`{c}` COLLATE NOCASE" for c in columns) + ")")
    for e in events:
        keys = list(e)
        con.execute(
            "INSERT INTO logs (" + ", ".join(f"`{k}`" for k in keys) + ") VALUES (" + ", ".join("?" * len(keys)) + ")",
            [str(e[k]) if k == "timestamp" else e[k] for k in keys],
        )
    return sum(len(con.execute(q).fetchall()) for q in queries)


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_rule_has_events(path):
    assert path.stem in EVENTS, f"add synthetic events for {path.stem} in tests/events/"


@pytest.mark.parametrize("path", RULES, ids=ids)
def test_events(path):
    case = EVENTS.get(path.stem)
    if case is None:
        pytest.skip("no events")
    collection = load(path)
    if "correlations" in case:
        by_title = {r.title: r for r in collection.rules if isinstance(r, SigmaCorrelationRule)}
        assert set(case["correlations"]) == set(by_title), "one event set per correlation"
        for title, sets in case["correlations"].items():
            assert run(by_title[title], sets["match"]) > 0, f"{title}: match set did not fire"
            assert run(by_title[title], sets["no_match"]) == 0, f"{title}: no_match set fired"
        return
    (rule,) = [r for r in collection.rules if isinstance(r, SigmaRule)]
    assert case["match"] and case["no_match"]
    for event in case["match"]:
        assert run(rule, [event]) == 1, f"should match: {event}"
    for event in case["no_match"]:
        assert run(rule, [event]) == 0, f"should not match: {event}"
