# Converted queries

Generated from `rules/sigma/` by `tools/convert.py`. Do not edit these files: change the Sigma rule and run the
script again. Each file has the same path as its Sigma rule.

| Folder | Target | Notes |
|---|---|---|
| `opensearch-lucene/` | OpenSearch (Discover, Security Analytics, alerting monitors) | Lucene query string. Windows and Kubernetes rules use ECS field names (`process.command_line`, `winlog.event_data.*`, `kubernetes.audit.*`). |
| `kql-defender-xdr/` | Microsoft Defender XDR Advanced Hunting | Endpoint rules only (process, registry, file, network). |
| `kql-sentinel/` | Microsoft Sentinel | Azure Activity (`AzureActivity`) and Entra ID audit (`AuditLogs`) rules. |

Correlation rules are not converted because neither backend supports them yet. The native KQL and CQL versions are
in `rules/kql/` and `rules/cql/`.
