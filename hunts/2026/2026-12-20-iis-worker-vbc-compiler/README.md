[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0035) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0035 · IIS worker spawning Visual Basic compiler

2026-12-20 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1190](https://attack.mitre.org/techniques/T1190/), [T1059.005](https://attack.mitre.org/techniques/T1059/005/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed active NemesIIS exploitation in which IIS worker processes compile injected Visual Basic .NET code. This hunt identifies Visual Basic compiler processes launched directly by an IIS worker. A match is an investigation lead: validate the server role, application pool, associated compilation artifacts, web-request history, and subsequent process activity before attributing it to exploitation.

## Threat

- NemesIIS exploitation
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker directly launch the Visual Basic compiler?

Review the IIS application pool, compiler command line, compilation artifacts, related web requests, and subsequent process activity. Some custom ASP.NET applications legitimately compile Visual Basic code, so verify ownership and change history before attributing a match to exploitation.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| IIS worker compiler launch | 1 | Match |
| Command shell compiler launch | 0 | No match |
| IIS C sharp compiler launch | 0 | No match |
| Mixed case IIS compiler launch | 1 | Match |
| Stale IIS compiler launch | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0035 IIS worker spawning Visual Basic compiler
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1190, T1059.005
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "vbc.exe"
| where InitiatingProcessFileName =~ "w3wp.exe"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName,
    InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the device is an IIS or Exchange server, identify the parent w3wp.exe application-pool identity, and review the server's patch and internet-exposure status.
2. Review the compiler command line, folder path, hash, nearby App_Web compilation artifacts, child processes, and related endpoint events.
3. Correlate with IIS, WAF, and proxy logs for unusual requests or errors; if suspicious, preserve relevant telemetry, investigate for web shells or configuration changes, and contain the server under the incident-response process.

## Known false positives

- Custom ASP.NET applications that intentionally compile Visual Basic code through an IIS worker process.
- Legacy web applications or deployment workflows that invoke the Visual Basic compiler under an application-pool identity.

## Tuning

Scope to IIS and Exchange servers where Visual Basic compilation is not an approved workflow. Retain the direct w3wp.exe parent predicate, baseline any sanctioned compilation behavior, and suppress only reviewed applications after confirming the pool identity, command line, server role, and change history.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1190/>
- <https://attack.mitre.org/techniques/T1059/005/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
