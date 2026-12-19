[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0030) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0030 · Edge connections to itkeyhelp malicious-extension C2

2026-12-19 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceNetworkEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1071.001](https://attack.mitre.org/techniques/T1071/001/), [T1555.003](https://attack.mitre.org/techniques/T1555/003/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed Microsoft Edge establish an outbound HTTPS connection to itkeyhelp.com shortly after deployment of a malicious Chromium browser extension in a Com-affiliated intrusion. This hunt identifies that narrow Edge-to-domain network pattern. A match is an investigation lead: validate browser-extension inventory, process lineage, DNS or proxy records, and nearby credential-access activity before attribution.

## Threat

- Com-affiliated malicious browser extension activity
- **Actors** · CL-CRI-1192

## Investigation question

Did Microsoft Edge connect to the itkeyhelp.com domain published for a malicious browser-extension intrusion?

Validate the Edge process lineage, browser-extension inventory, DNS or proxy context, and nearby credential or cloud activity. A match is an investigation lead, not proof that a malicious extension was installed.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Edge connects to published C2 domain | 1 | — |
| Edge connects to unrelated domain | 0 | — |
| Case-insensitive Edge executable boundary | 1 | — |
| Unrelated process connects to published domain | 0 | — |
| Stale matching connection | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0030 Edge connections to itkeyhelp malicious-extension C2
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1071.001, T1555.003
let Lookback = 7d;
DeviceNetworkEvents
| where Timestamp >= ago(Lookback)
| where RemoteUrl =~ "itkeyhelp.com"
| where InitiatingProcessFileName =~ "msedge.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, RemoteIP, RemoteUrl, RemotePort,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Investigate a match

1. Confirm that msedge.exe initiated the connection and validate RemoteUrl, RemoteIP, DNS or proxy history, device owner, and browser process lineage.
2. Review Edge and Chromium extension inventory, recent Downloads activity, and file events around the connection for unauthorized extension archives or deployment artifacts.
3. Assess nearby credential, browser-cookie, and cloud-sign-in activity for the affected identity; follow incident-response procedures if the extension or related access is unapproved.

## Known false positives

- A destination domain that was later reassigned or sinkholed, causing benign Edge connections to match historical telemetry.
- Approved security investigation or controlled testing that intentionally checks the published domain.

## Tuning

Requires Defender for Endpoint network-connection telemetry with RemoteUrl and initiating-process fields. Keep the exact itkeyhelp.com destination and msedge.exe process predicates together. Begin with the seven-day lookback, then compare browser-extension inventory, DNS or proxy records, process lineage, and user activity before any allowlisting. Do not treat a domain match alone as proof of a malicious extension.

## Sources

- <https://unit42.paloaltonetworks.com/identity-extortion-cloud-lateral-movement/>
- <https://learn.microsoft.com/en-us/microsoft-365/security/defender/advanced-hunting-devicenetworkevents-table>
- <https://attack.mitre.org/techniques/T1071/001/>
- <https://attack.mitre.org/techniques/T1555/003/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
