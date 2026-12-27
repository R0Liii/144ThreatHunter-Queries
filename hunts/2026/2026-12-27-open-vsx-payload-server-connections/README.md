[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0048) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0048 · Open VSX extension payload-server connections

2026-12-27 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1105](https://attack.mitre.org/techniques/T1105/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 reported 16 malicious Open VSX extensions that retrieved a next-stage payload from attacker-controlled infrastructure. This hunt identifies endpoint network connections to the published payload-server domain or IP addresses in Defender endpoint telemetry. A result is an investigation lead: validate the initiating process and command line, developer-tool and extension inventory, destination, downloaded content, and related persistence before attributing it to this campaign.

## Investigation question

Did an endpoint connect to a payload-server destination published for the malicious Open VSX extension campaign?

A match is an investigation lead, not proof that a malicious extension was installed. Validate the destination, initiating process and command line, developer-tool and extension inventory, downloaded content, and related persistence. The synthetic cases contain invented telemetry only.

## Reproduce the checks

The [synthetic events](examples.json) cover a 14-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching published IP connection | 1 | — |
| Matching published payload domain | 1 | — |
| Different destination | 0 | — |
| Case boundary published domain | 1 | — |
| Stale matching IP connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0048 Open VSX extension payload-server connections
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1105
let Lookback = 14d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where RemoteIP in (
    "91.108.240.156", "107.189.16.215", "107.189.27.46",
    "107.189.27.233", "178.16.54.222", "193.57.9.17",
    "193.57.9.155", "216.126.231.122", "158.173.51.187")
    or RemoteUrl =~ "vault88x.secure-efficient2.su"
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
| take 100
```

## Investigate a match

1. Confirm the device, event time, remote IP or URL, port, initiating process name, and complete command line; determine whether the process and destination are expected.
2. Review installed Open VSX-compatible editor extensions and developer tooling on the device, then inspect nearby process, file, persistence, and network telemetry for related activity.
3. For unexplained activity, preserve relevant telemetry and investigate the endpoint, account, and outbound destination under incident-response procedures; contain the device as appropriate.

## Known false positives

- A legitimate system connecting to a reassigned or repurposed published IP address.
- Endpoint or proxy telemetry where an unrelated process is attributed to the destination; validate the full process context and destination ownership.

## Tuning

Requires Microsoft Defender for Endpoint DeviceNetworkEvents telemetry with Timestamp, RemoteIP, RemoteUrl, and initiating-process fields. Use the Sentinel variant only where that table is ingested. Keep the destination predicates specific to the published indicators; investigate confirmed reassignment before retaining or suppressing an IP-based match.

## Sources

- <https://unit42.paloaltonetworks.com/open-vsx-solidity-malware-ethereum/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1105/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
