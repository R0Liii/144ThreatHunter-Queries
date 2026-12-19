[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0033) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0033 · Deutz updater connections to breached SerDia update host

2026-12-19 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1105](https://attack.mitre.org/techniques/T1105/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed the legitimate DeutzUpdateTool updater periodically contact a breached SerDia update host that served malicious content during a supply-chain attack. This hunt identifies the precise updater-to-host network pattern in endpoint telemetry. A match is an investigation lead: validate the updater binary, software-distribution history, connection timing, and related endpoint activity before attribution.

## Investigation question

Did DeutzUpdateTool.exe connect to the breached SerDia update host documented by Microsoft?

A match is an investigation lead, not proof that malicious content was received. Validate the updater binary and version, connection timing, software-distribution history, DNS or proxy evidence, and related endpoint activity.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Updater connects to published host | 1 | — |
| Updater name and host mixed case | 1 | — |
| Updater connects to another host | 0 | — |
| Different process connects to published host | 0 | — |
| Stale matching connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0033 Deutz updater connections to breached SerDia update host
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1105
let Lookback = 30d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where RemoteUrl =~ "deutz-diagnose.de"
| where InitiatingProcessFileName =~ "DeutzUpdateTool.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm that DeutzUpdateTool.exe initiated the connection, then record RemoteUrl, RemoteIP, port, device, process command line, updater path, signer, and software-distribution history.
2. Review DNS or proxy evidence and surrounding endpoint events for related startup artifacts, script-host execution, helper DLL activity, or unexpected file writes.
3. Determine whether the device received an affected update, preserve relevant evidence, and assess credential exposure under incident-response procedures if related activity is unapproved.

## Known false positives

- Historical or approved DeutzUpdateTool update checks to the host before the documented compromise, including retained telemetry from a legitimate software-maintenance window.
- Authorized incident-response or validation activity that intentionally records connections from the named updater to the published host.

## Tuning

Requires Microsoft Defender for Endpoint network-connection telemetry with RemoteUrl and initiating-process fields. Use the Sentinel variant only where DeviceNetworkEvents is ingested. Keep the exact deutz-diagnose.de destination and DeutzUpdateTool.exe process predicates together. Begin with a 30-day lookback and compare connection times with software-distribution records, updater version, signer, DNS or proxy history, and related Startup or script activity before allowlisting. A connection alone does not establish that malicious content was received, and this hunt cannot detect traffic absent endpoint network telemetry.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1105/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
