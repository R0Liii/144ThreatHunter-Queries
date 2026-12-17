[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0022) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0022 · IIS worker starting MSBuild

2026-12-16 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1127](https://attack.mitre.org/techniques/T1127/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Unit 42 observed NemesIIS exploitation that used an IIS worker process to start MSBuild on vulnerable IIS or Exchange servers. This hunt detects that parent-child relationship in Defender endpoint process telemetry. Treat matches as high-priority investigation leads and validate approved application build or deployment activity before attributing them to exploitation.

## Threat

- NemesIIS exploitation
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker start MSBuild as its immediate child?

Review parent lineage, build inputs and deployment records. This process relationship is independent of a specific vulnerability and can occur in authorized builds.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS direct parent | 1 | Match |
| Build agent parent | 0 | No match |
| Mixed case names | 1 | Match |
| Similar executable name | 0 | No match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0022 IIS worker starting MSBuild
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1127
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "MSBuild.exe"
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the device is an IIS or Exchange server, its patch state, exposed application inventory, and the legitimacy of the IIS application pool involved.
2. Review the MSBuild command line, project path, created child processes, network activity, and nearby web-server or endpoint alerts for unauthorized execution.
3. If suspicious, preserve relevant IIS and endpoint telemetry, investigate configuration and machine-key exposure, contain the server under the incident-response process, and rotate affected secrets as appropriate.

## Known false positives

- Approved application build, deployment, or troubleshooting tooling that intentionally invokes MSBuild from an IIS worker process.
- Custom web applications that compile project artifacts through IIS; validate the application owner, change record, and command line.

## Tuning

Scope to known IIS or Exchange servers, retain the direct w3wp.exe parent predicate, and suppress only documented application workflows after validating command line, path, account, and deployment history.

## Sources

- <https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1127/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
