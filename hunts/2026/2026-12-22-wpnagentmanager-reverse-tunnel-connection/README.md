[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0040) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0040 · WpnAgentManager reverse tunnel connection

2026-12-22 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1090](https://attack.mitre.org/techniques/T1090/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Huntress documented an Aurora ransomware incident in which a reverse-tunnel implant named WpnAgentManager.exe connected to 136.0.213.165 and persisted through a scheduled task. This hunt identifies that exact process-and-destination pairing in Defender endpoint network telemetry. A match is an investigation lead: validate the binary, endpoint role, outbound connection, scheduled-task context, and nearby remote-access activity before attribution.

## Investigation question

Did WpnAgentManager.exe connect to the destination reported in the Aurora ransomware incident?

A match is an investigation lead, not proof of ransomware activity. Validate the binary hash and command line, endpoint role, scheduled-task context, outbound connection, and nearby remote-access activity. The synthetic cases contain invented telemetry only.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching reverse tunnel connection | 1 | — |
| Same process to different destination | 0 | — |
| Different process to reported destination | 0 | — |
| Case boundary exact pairing | 1 | — |
| Stale matching connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0040 WpnAgentManager reverse tunnel connection
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1090
let Lookback = 30d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where InitiatingProcessFileName =~ "WpnAgentManager.exe"
| where RemoteIP == "136.0.213.165"
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm the device, event time, process name, complete command line, remote IP, remote port, and any available process hash; determine whether the executable is expected on that endpoint.
2. Review nearby scheduled-task creation or modification, process creation, file events, DNS or network telemetry, and remote-access activity to establish the binary's origin and persistence context.
3. For unexplained activity, preserve relevant telemetry and investigate the endpoint, account, and outbound destination under incident-response procedures; contain the device as appropriate.

## Known false positives

- A legitimate or laboratory program deliberately using the same executable name and destination IP address.
- Telemetry attribution errors where an unrelated process is recorded with this exact process name and destination; validate the full command line and binary hash.

## Tuning

Requires Microsoft Defender for Endpoint DeviceNetworkEvents telemetry with initiating-process and remote-IP fields. Use the Sentinel variant only where that table is ingested. Retain the exact process-name and destination-IP predicates together; do not broadly suppress the process name. If an approved exception is identified, scope it to the verified signed binary, device group, and documented change window.

## Sources

- <https://www.huntress.com/blog/aurora-ransomware>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1090/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
