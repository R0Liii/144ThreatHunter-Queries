[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0029) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0029 · Booba Project encrypted file extension

2026-12-18 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1486](https://attack.mitre.org/techniques/T1486/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 reported that Booba Project encrypts files with a .booba extension during its double-extortion ransomware activity. This hunt identifies endpoint file-system events for that exact extension. A match is an investigation lead: validate file paths, initiating process, scope, and any approved recovery activity before attributing it to the campaign.

## Threat

- Booba Project
- **Actors** · CL-CRI-1316

## Investigation question

Which recent endpoint file-system events involve the exact .booba extension reported for Booba Project?

A matching extension is an investigation lead, not proof of encryption. Review the initiating process, affected paths, event action, scope, and approved restoration or testing activity.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Matching file event | 1 | Match |
| Near miss extension | 0 | No match |
| Case boundary | 0 | No match |
| Stale matching event | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0029 Booba Project encrypted file extension
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1486
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where FileName endswith ".booba"
| project Timestamp, DeviceId, DeviceName, ReportId, ActionType, FileName, FolderPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath, InitiatingProcessCommandLine,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Validate the exact full path, file hash where available, initiating process image, command line, account, device, and surrounding endpoint timeline; preserve relevant evidence.
2. Determine the number and business role of affected files and devices, then look for a common initiating process and related file, process, network, or backup events.
3. Confirm whether the event belongs to approved restoration, incident response, or testing. For confirmed unauthorized activity, follow containment and recovery procedures and assess reachable shares and identity exposure.

## Known false positives

- Authorized incident-response, restoration, or malware-analysis work that deliberately creates files using the .booba extension.
- A non-malicious internal test or archive convention that independently uses the exact .booba suffix.

## Tuning

Requires Microsoft Defender for Endpoint DeviceFileEvents telemetry; the Sentinel variant applies where that table is ingested. The hunt intentionally uses only the exact reported extension and a seven-day lookback because Microsoft documents DeviceFileEvents as file-system telemetry while ActionType values depend on the tenant schema. Prioritize multiple affected user or shared-data paths, a common initiating process, and nearby ransom-note or recovery activity. Do not broaden the extension predicate without evidence. This hunt does not establish encryption, identify renamed files absent from retained telemetry, or detect Linux systems that are not onboarded.

## Sources

- <https://unit42.paloaltonetworks.com/booba-project-extortion/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table>
- <https://attack.mitre.org/techniques/T1486/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
