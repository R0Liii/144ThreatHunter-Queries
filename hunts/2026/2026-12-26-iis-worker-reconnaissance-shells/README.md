[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0047) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0047 · IIS worker spawning reconnaissance shells

2026-12-26 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1087](https://attack.mitre.org/techniques/T1087/), [T1016](https://attack.mitre.org/techniques/T1016/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Rapid7 observed active NemesIIS incidents in which IIS worker processes launched command shells for immediate host, identity, network, and share reconnaissance. This hunt identifies w3wp.exe directly spawning cmd.exe, powershell.exe, or pwsh.exe with a focused reconnaissance command marker. A result is an investigation lead: validate the application pool, approved automation, full command line, and related web telemetry before attribution.

## Threat

- NemesIIS post-exploitation
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker directly launch a command shell for focused reconnaissance?

Validate the IIS application pool, full command line, server role, surrounding web requests, and approved maintenance history. A result is an investigation lead; sanctioned web-application diagnostics can create matches.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS worker command-shell identity discovery | 1 | Match |
| IIS worker command shell without reconnaissance marker | 0 | No match |
| Non-IIS PowerShell reconnaissance | 0 | No match |
| Mixed case IIS network discovery | 1 | Match |
| Stale IIS shell reconnaissance | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0047 IIS worker spawning reconnaissance shells
// MITRE ATT&CK: T1059.003, T1087, T1016
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where InitiatingProcessFileName =~ "w3wp.exe"
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("whoami", "quser", "ipconfig", "net view", "net share", "net user", "net group", "systeminfo", "nslookup", "ping", "appcmd.exe")
| project Timestamp, DeviceId, DeviceName, ReportId, AccountDomain, AccountName,
    FileName, FolderPath, SHA1, ProcessCommandLine, ProcessId,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
| take 100
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the endpoint role and identify the w3wp.exe application pool, service account, patch state, and internet exposure.
2. Review the full shell command line, parent command line, children, and nearby process and network events for follow-on activity.
3. Correlate suspicious results with IIS, WAF, and proxy logs; preserve relevant evidence and contain the server under the incident-response process.

## Known false positives

- Approved IIS-hosted diagnostics, deployment tools, or application maintenance that invokes a shell.
- Custom web applications that deliberately run approved host or network inventory commands.

## Tuning

Restrict to IIS or Exchange servers and retain both the direct w3wp.exe parent and reconnaissance-marker predicates. Baseline sanctioned application-pool behavior, then suppress only documented maintenance workflows after validating the pool identity, command line, and change record.

## Sources

- <https://www.rapid7.com/blog/post/ra-exploit-agnostic-webshell-detections-how-rapid7-caught-nemesiis-cve-2026-142748-on-day-zero/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1059/003/>
- <https://attack.mitre.org/techniques/T1087/>
- <https://attack.mitre.org/techniques/T1016/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
