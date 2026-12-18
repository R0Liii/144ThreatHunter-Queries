[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0026) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0026 · IIS worker launching Certutil for web download

2026-12-18 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1105](https://attack.mitre.org/techniques/T1105/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed NemesIIS exploitation in which attackers used Certutil to download a follow-on implant from a compromised IIS or Exchange server. This hunt identifies Certutil launched directly by an IIS worker process with a web URL in its command line. A match is an investigation lead: validate approved web-application workflows and process lineage before attributing activity.

## Threat

- NemesIIS exploitation
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker directly launch Certutil with a web URL in its command line?

Review the IIS application pool, command line, destination, output file, and subsequent execution. This parent-child relationship can occur in approved application workflows, so verify ownership and change history before attributing it to exploitation.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS web download | 1 | Match |
| Command shell parent | 0 | No match |
| IIS hash verification | 0 | No match |
| Mixed case IIS download | 1 | Match |
| Stale IIS download | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0026 IIS worker launching Certutil for web download
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1105
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "certutil.exe"
| where InitiatingProcessFileName =~ "w3wp.exe"
| where ProcessCommandLine contains "http"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the device is an IIS or Exchange server, identify the application pool and web application associated with the w3wp.exe parent, and review its patch and exposure status.
2. Review the full Certutil command line, destination URL, output path, file hash, subsequent process execution, and related network or web-server telemetry.
3. If suspicious, preserve relevant IIS and endpoint telemetry, investigate for unauthorized web-shell or configuration changes, contain the server under the incident-response process, and rotate affected secrets as appropriate.

## Known false positives

- A custom IIS application or approved web-service maintenance workflow that invokes Certutil to retrieve a file.
- Legacy web applications that use IIS worker processes to launch signed Microsoft utilities; validate application ownership and change records.

## Tuning

Scope to known IIS or Exchange servers, retain the direct w3wp.exe parent and web-URL predicates, and suppress only reviewed application workflows after verifying the command line, destination, application-pool identity, and change history.

## Sources

- <https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1105/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
