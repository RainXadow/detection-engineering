"""Convert the Sigma rules to OpenSearch and KQL.

    python tools/convert.py

Output, one file per rule, mirroring rules/sigma/:
  converted/opensearch-lucene/  Lucene queries for OpenSearch (Security Analytics, Discover, alerting monitors).
                                Windows and Kubernetes rules use ECS field names (Winlogbeat / Filebeat).
  converted/kql-defender-xdr/   Endpoint rules with a Defender XDR Advanced Hunting table.
  converted/kql-sentinel/       Azure Activity and Entra ID audit rules, for Microsoft Sentinel.

Correlation rules are not converted: neither backend supports them yet. Their native KQL and CQL versions are in
rules/kql and rules/cql.
"""
import pathlib
import sys

from sigma.backends.kusto import KustoBackend
from sigma.backends.opensearch import OpensearchLuceneBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.kusto_common.postprocessing import create_prepend_query_table_item
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import (
    AddFieldnamePrefixTransformation,
    FieldMappingTransformation,
    SetStateTransformation,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
SRC = ROOT / "rules" / "sigma"
OUT = ROOT / "converted"

# Sigma log source categories that map to Defender XDR Advanced Hunting tables.
XDR_CATEGORIES = {
    "process_creation": "DeviceProcessEvents",
    "registry_set": "DeviceRegistryEvents",
    "registry_add": "DeviceRegistryEvents",
    "registry_event": "DeviceRegistryEvents",
    "file_event": "DeviceFileEvents",
    "network_connection": "DeviceNetworkEvents",
    "image_load": "DeviceImageLoadEvents",
}

# Sentinel table and field for each Azure log source.
SENTINEL_AZURE = {
    "activitylogs": ("AzureActivity", {"operationName": "OperationNameValue"}),
    "auditlogs": ("AuditLogs", {"properties.message": "OperationName"}),
}


CONVERTED_README = """# Converted queries

Generated from `rules/sigma/` by `tools/convert.py`. Do not edit these files: change the Sigma rule and run the
script again. Each file has the same path as its Sigma rule.

| Folder | Target | Notes |
|---|---|---|
| `opensearch-lucene/` | OpenSearch (Discover, Security Analytics, alerting monitors) | Lucene query string. Windows and Kubernetes rules use ECS field names (`process.command_line`, `winlog.event_data.*`, `kubernetes.audit.*`). |
| `kql-defender-xdr/` | Microsoft Defender XDR Advanced Hunting | Endpoint rules only (process, registry, file, network). |
| `kql-sentinel/` | Microsoft Sentinel | Azure Activity (`AzureActivity`) and Entra ID audit (`AuditLogs`) rules. |

Correlation rules are not converted because neither backend supports them yet. The native KQL and CQL versions are
in `rules/kql/` and `rules/cql/`.
"""


def sentinel_azure_pipeline():
    items = []
    for service, (table, fields) in SENTINEL_AZURE.items():
        # Each processing item needs its own condition objects.
        condition = lambda: [LogsourceCondition(product="azure", service=service)]  # noqa: E731
        items.append(ProcessingItem(SetStateTransformation("query_table", table), rule_conditions=condition()))
        items.append(ProcessingItem(FieldMappingTransformation(fields), rule_conditions=condition()))
    return ProcessingPipeline(
        name="Microsoft Sentinel - Azure Activity and Entra ID audit logs", priority=20, items=items,
        postprocessing_items=[create_prepend_query_table_item()],
    )


def kubernetes_audit_pipeline():
    # Filebeat's kubernetes audit fields keep the audit event structure under kubernetes.audit.
    return ProcessingPipeline(
        name="Kubernetes audit fields as shipped by Filebeat", priority=20,
        items=[ProcessingItem(AddFieldnamePrefixTransformation("kubernetes.audit."))],
    )


def has_correlation(collection):
    return any(isinstance(r, SigmaCorrelationRule) for r in collection.rules)


def products(collection):
    return {r.logsource.product for r in collection.rules}


def xdr_supported(collection):
    # The base rules of a correlation are not meant to alert alone, and the backend cannot convert the correlation.
    if has_correlation(collection):
        return False
    return all(r.logsource.product == "windows" and r.logsource.category in XDR_CATEGORIES for r in collection.rules)


def sentinel_supported(collection):
    if has_correlation(collection):
        return False
    return all(r.logsource.product == "azure" and r.logsource.service in SENTINEL_AZURE for r in collection.rules)


def opensearch_backend(collection):
    pipeline = {"windows": ecs_windows, "kubernetes": kubernetes_audit_pipeline}.get(next(iter(products(collection))))
    return OpensearchLuceneBackend(processing_pipeline=pipeline() if pipeline else None)


def header(path, collection, comment):
    lines = [f"Generated from rules/sigma/{path.relative_to(SRC).as_posix()} by tools/convert.py - do not edit."]
    lines += [r.title for r in collection.rules]
    return "".join(comment.format(line) + "\n" for line in lines) + "\n"


def write(target, rel, suffix, text):
    dest = OUT / target / rel.with_suffix(suffix)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)


def main():
    counts = {"opensearch-lucene": 0, "kql-defender-xdr": 0, "kql-sentinel": 0}
    for path in sorted(SRC.rglob("*.yml")):
        rel = path.relative_to(SRC).with_suffix("")
        load = lambda: SigmaCollection.from_yaml(path.read_text())  # noqa: E731 - each backend needs a fresh copy
        collection = load()
        if has_correlation(collection):
            continue
        queries = opensearch_backend(collection).convert(collection)
        # Lucene has no comment syntax: the file holds only the query (see converted/README.md).
        write("opensearch-lucene", rel, ".lucene", "\n".join(queries) + "\n")
        counts["opensearch-lucene"] += 1
        collection = load()
        if xdr_supported(collection):
            queries = KustoBackend(processing_pipeline=microsoft_xdr_pipeline()).convert(collection)
            write("kql-defender-xdr", rel, ".kql", header(path, collection, "// {}") + "\n\n".join(queries) + "\n")
            counts["kql-defender-xdr"] += 1
        collection = load()
        if sentinel_supported(collection):
            queries = KustoBackend(processing_pipeline=sentinel_azure_pipeline()).convert(collection)
            write("kql-sentinel", rel, ".kql", header(path, collection, "// {}") + "\n\n".join(queries) + "\n")
            counts["kql-sentinel"] += 1
    (OUT / "README.md").write_text(CONVERTED_README)
    print(", ".join(f"{k}: {v}" for k, v in counts.items()))


if __name__ == "__main__":
    sys.exit(main())
