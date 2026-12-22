[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0041) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0041 · Pythonw launching client.py reverse tunnel

2026-12-22 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1090](https://attack.mitre.org/techniques/T1090/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft documented a TerminalFix campaign that deployed a Python-based reverse-tunnel implant and launched client.py through pythonw.exe without a visible window. This hunt identifies pythonw.exe process creation whose command line references client.py in Defender endpoint telemetry. A result is an investigation lead: validate the interpreter path, script origin, command line, related network activity, and persistence context before attribution.

## Investigation question

Did pythonw.exe launch a client.py script associated with a reverse-tunnel pattern?

A match is an investigation lead, not proof of tunneling. Validate the interpreter and script path, parent process, account, network activity, persistence context, and approved application history. All fixtures are synthetic.

## Reproduce the checks

The [synthetic events](examples.json) cover a 14-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Pythonw launches client script | 1 | Match |
| Python console launches client script | 0 | No match |
| Pythonw launches unrelated script | 0 | No match |
| Case boundary Pythonw client script | 1 | Match |
| Stale Pythonw client script | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0041 Pythonw launching client.py reverse tunnel
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1090
let Lookback = 14d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName =~ "pythonw.exe"
| where ProcessCommandLine has "client.py"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, ProcessCommandLine,
    InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Review the full pythonw.exe command line, file path, parent process, account, device role, script location, and available hash or signer data.
2. Inspect nearby DeviceNetworkEvents, file creation, scheduled-task, registry-run-key, and PowerShell activity to determine whether the script and interpreter were introduced by an approved workflow.
3. For unexplained activity, preserve relevant endpoint and network telemetry, assess possible proxy or tunnel exposure, and investigate the endpoint and accessible credentials under incident-response procedures.

## Known false positives

- Approved desktop automation, engineering, or administration tools that deliberately launch a client.py script with pythonw.exe.
- Internal Python applications that use pythonw.exe to run a background client component; validate the signed interpreter, script path, account, and expected network destinations.

## Tuning

Requires Microsoft Defender for Endpoint process-creation telemetry. Retain both the pythonw.exe image and client.py command-line predicates. Baseline approved Python background applications by signed interpreter, script path, device group, account, and destination before suppressing. Use the Sentinel variant only where DeviceProcessEvents is ingested.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/08/28/terminalfix-campaign-deploys-reverse-tunnel-through-multistage-intrusion/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1090/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
