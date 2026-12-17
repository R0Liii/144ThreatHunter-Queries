[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0025) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0025 · Developer editor connections to Open VSX campaign C2

2026-12-17 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 identified malicious, typosquatted Open VSX Solidity extensions that established persistence and contacted campaign infrastructure after installation. This hunt identifies outbound connections from Visual Studio Code or its Node.js extension host to the vendor-published campaign IP addresses. A match is an investigation lead: confirm the installed extensions and process lineage before attributing activity.

## Investigation question

Did Visual Studio Code or its Node.js extension host connect to a campaign IP published for malicious Open VSX extensions?

Validate the editor or extension-host process lineage, extension inventory, and network context. A match is an investigation lead, not proof that a malicious extension was installed.

## Reproduce the checks

The [synthetic events](examples.json) cover a 30-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Editor connects to published campaign IP | 1 | — |
| Editor connects to unrelated destination | 0 | — |
| Node extension host boundary connection | 1 | — |
| Unrelated process contacts published IP | 0 | — |
| Stale matching connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0025 Developer editor connections to Open VSX campaign C2
// Platform: Microsoft Defender XDR advanced hunting.
// MITRE ATT&CK: T1071.001
let Lookback = 30d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where RemoteIP in ("91.108.240.156", "107.189.16.215", "107.189.27.46", "107.189.27.233", "178.16.54.222", "193.57.9.17", "193.57.9.155", "216.126.231.122", "158.173.51.187")
| where InitiatingProcessFileName in~ ("Code.exe", "node.exe")
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm whether Visual Studio Code or a Node.js extension host initiated the connection, and identify the signed-in developer and project context.
2. Inspect installed editor extensions and extension directories for the malicious Open VSX identifiers published by Unit 42; compare against approved developer-tool inventory.
3. Review nearby process, file, persistence, and network events for the affected device. If suspicious, follow incident-response procedures and rotate developer credentials or tokens that may have been accessible.

## Known false positives

- Developer tooling or test systems deliberately connecting to an IP that has since been reassigned.
- Security testing or incident-response activity that intentionally reproduces an indicator check.

## Tuning

Requires Defender for Endpoint network-connection telemetry with RemoteIP and initiating-process fields. Keep the published IP and editor-or-extension-host process conditions together. Start with a 30-day lookback, then validate the device owner, installed Open VSX extensions, parent process, and proxy or firewall records before allowlisting. Do not treat a destination IP alone as proof of extension compromise.

## Sources

- <https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1071/001/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
