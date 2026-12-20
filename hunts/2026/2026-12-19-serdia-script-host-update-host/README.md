[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0034) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0034 · Windows Script Host connections to breached SerDia update host

2026-12-19 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed SerDia campaign VBScript variants use Windows Script Host to communicate with the breached SerDia update host for beaconing and payload retrieval. This hunt identifies outbound connections from Windows Script Host to that published host. A match is an investigation lead: validate the script path, parent process, updater history, and associated endpoint activity before attribution.

## Investigation question

Did Windows Script Host connect to the breached SerDia update host documented by Microsoft?

A match is an investigation lead, not proof of payload delivery or data transfer. Validate the script path and hash, parent process, updater history, DNS or proxy evidence, and related endpoint activity.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Windows Script Host connects to published host | 1 | — |
| Console Script Host and host mixed case | 1 | — |
| Windows Script Host connects elsewhere | 0 | — |
| Different process connects to published host | 0 | — |
| Stale matching script-host connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0034 Windows Script Host connections to breached SerDia update host
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1071.001
let Lookback = 30d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where RemoteUrl =~ "deutz-diagnose.de"
| where InitiatingProcessFileName in~ ("wscript.exe", "cscript.exe")
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm that wscript.exe or cscript.exe initiated the connection, then record RemoteUrl, RemoteIP, port, device, script command line, parent process, and user context.
2. Review the executed script path, hash, signer, and nearby file events for zz9911-named artifacts, Startup entries, updater activity, and helper-process execution.
3. Correlate DNS or proxy history and assess browser, Windows, cloud, or remote-access credential exposure under incident-response procedures if related activity is unapproved.

## Known false positives

- Authorized Windows Script Host automation that intentionally connects to the published host during a controlled investigation or evidence-preservation activity.
- Historical retained telemetry from a benign script that contacted a domain later used in the documented compromise.

## Tuning

Requires Microsoft Defender for Endpoint network-connection telemetry with RemoteUrl and initiating-process fields. Use the Sentinel variant only where DeviceNetworkEvents is ingested. Keep the exact deutz-diagnose.de destination and Windows Script Host process predicates together. Start with a 30-day lookback, then validate the script path, parent process, file hash, updater version, DNS or proxy history, and nearby Startup activity before allowlisting. A network match alone does not establish payload delivery or data transfer, and this hunt cannot detect traffic absent endpoint network telemetry.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/14/agentic-offensive-framework-used-software-supply-chain-attack-affecting-hundreds/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1071/001/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
