[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0001) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0001 · Web server worker processes spawning shells and recon tools

2026-11-26 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1505.003](https://attack.mitre.org/techniques/T1505/003/), [T1059.001](https://attack.mitre.org/techniques/T1059/001/), [T1059.003](https://attack.mitre.org/techniques/T1059/003/), [T1033](https://attack.mitre.org/techniques/T1033/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Exploited web apps (Exchange, SharePoint, file transfer and VPN portals) usually end with a web shell that runs commands as the web server's worker process. This hunt finds IIS, Apache, nginx, Tomcat and PHP workers launching command shells, PowerShell, or common discovery and download tools.

## Investigation question

Which web worker and account started the selected child processes?

One group represents a device, worker, command line and account. Count executions separately from distinct child names. The initial filter includes common administration tools.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

The placeholder app-pool exclusion applies only to KQL. Set local exclusions separately in your Sigma backend.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| Two child executions in one web pool | 1 | Match |
| Ordinary compiler child | 0 | No match |
| Same child outside the web pool | 0 | No match |
| Mixed case Apache worker | 1 | Match |
| Only the configured worker command is excluded | 0 | Match |
| Listed child ipconfig.exe | 1 | Match |
| Listed child quser.exe | 1 | Match |
| Listed child tasklist.exe | 1 | Match |
| Listed child wget.exe | 1 | Match |
| Listed child reg.exe | 1 | Match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0001 Web server worker processes spawning shells and recon tools
// Platform: Microsoft Defender XDR advanced hunting.
// For Microsoft Sentinel, replace Timestamp with TimeGenerated.
// MITRE ATT&CK: T1505.003, T1059.001, T1059.003, T1033
let lookback = 7d;
let WebWorkers = dynamic(["w3wp.exe", "httpd.exe", "nginx.exe", "tomcat.exe", "tomcat8.exe", "tomcat9.exe", "php-cgi.exe", "UMWorkerProcess.exe"]);
let SuspiciousChildren = dynamic(["cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe", "quser.exe", "tasklist.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "wget.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "wmic.exe", "reg.exe", "schtasks.exe"]);
DeviceProcessEvents
| where Timestamp > ago(lookback)
| where InitiatingProcessFileName in~ (WebWorkers)
| where FileName in~ (SuspiciousChildren)
// ASP.NET compilation noise is csc.exe/cvtres.exe, which are not in the child list.
// Add known-good parent command lines here after baselining:
| where not(InitiatingProcessCommandLine has_any ("<known-good-app-pool>"))
| summarize
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp),
    Executions = count(),
    Children = make_set(FileName, 20),
    SampleCommands = make_set(ProcessCommandLine, 10)
    by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, AccountName
| order by Executions desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Check the parent command line for the app pool or site name, then find the web request that matches the process start time in IIS or proxy logs.
2. Look for a new or recently modified .aspx, .ashx, .jsp or .php file in the web root around that time.
3. Review the child command line for discovery (whoami, net, nltest), download (certutil, bitsadmin, curl) or encoded PowerShell.
4. If confirmed, isolate the server, preserve the web root and logs, and hunt for the same file hash or command pattern on other servers.

## Known false positives

- ASP.NET dynamic compilation launches csc.exe and cvtres.exe from w3wp.exe (excluded in the query)
- Health-check or deployment scripts that an app pool runs on purpose
- Monitoring agents that wrap the web server process

## Tuning

Add known-good parent command lines (specific app pools or script paths) to the exclusion list, or move them to a watchlist in Sentinel. Run over 30 days first to baseline.

## Sources

- <https://attack.mitre.org/techniques/T1505/003/>
- <https://attack.mitre.org/techniques/T1059/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
