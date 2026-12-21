[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0038) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0038 · IIS worker connections to internal management ports

2026-12-20 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1021.002](https://attack.mitre.org/techniques/T1021/002/), [T1021.006](https://attack.mitre.org/techniques/T1021/006/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Google Threat Intelligence Group documented PLUME CASTLE using compromised IIS and SharePoint infrastructure for lateral movement and specifically recommends restricting IIS worker processes from initiating SMB, WinRM, and RPC connections to internal infrastructure. This hunt identifies network connections made by w3wp.exe to those management ports. A match is an investigation lead: validate the server role, destination, application-pool purpose, request history, and related process or authentication activity before attribution.

## Threat

- PLUME CASTLE COLDSTART activity
- **CVEs** · CVE-2026-56164
- **Actors** · PLUME CASTLE

## Investigation question

Did an IIS worker process connect to an internal management port associated with SMB, WinRM, or RPC?

A match is an investigation lead, not proof of lateral movement. Validate the server role, application pool or service account, destination, change records, nearby web requests, and related endpoint or authentication activity.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS worker connects to SMB | 1 | — |
| IIS worker connects to WinRM port | 1 | — |
| IIS worker connects to web port | 0 | — |
| Different process connects to SMB | 0 | — |
| Stale IIS worker SMB connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0038 IIS worker connections to internal management ports
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1021.002, T1021.006
let Lookback = 7d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where InitiatingProcessFileName =~ "w3wp.exe"
| where RemotePort in (135, 445, 5985, 5986)
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm w3wp.exe initiated the connection, then record the server, application pool or service account, destination IP or URL, port, command line, and event time.
2. Determine whether the destination and port are required by an approved IIS-hosted application, deployment, backup, or monitoring workflow; review recent change records and the application-pool configuration.
3. For unexplained activity, review nearby IIS and SharePoint requests, child processes, web-root or temporary ASP.NET file changes, authentication events, and network connections under incident-response procedures.

## Known false positives

- Approved IIS or SharePoint integrations that legitimately access internal file shares, WinRM endpoints, or RPC services.
- Backup, deployment, monitoring, or application-management components intentionally hosted in an IIS application pool.

## Tuning

Requires Microsoft Defender for Endpoint network-connection telemetry with initiating-process and remote-port fields. Use the Sentinel variant only where DeviceNetworkEvents is ingested. Scope to known IIS, SharePoint, or StoreFront servers and retain the w3wp.exe plus ports 135, 445, 5985, and 5986 predicates together. Baseline approved application-pool integrations by destination and maintenance window before suppressing. This hunt cannot determine whether the connection succeeded or prove lateral movement without supporting network, authentication, and endpoint telemetry.

## Sources

- <https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1021/002/>
- <https://attack.mitre.org/techniques/T1021/006/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
