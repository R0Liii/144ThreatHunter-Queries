[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0018) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0018 · IIS workers creating ASPX files in web roots

2026-12-13 · Medium severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR |
| Telemetry | [`DeviceFileEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1505.003](https://attack.mitre.org/techniques/T1505/003/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Huntress documented ASPX web shells placed under IIS web roots in December 2026 NemesIIS incidents. This hunt looks for ASPX file creation attributed directly to an IIS worker in the default web root or its subdirectories. A match identifies an unexpected file write to investigate. Corroborate it with site logs, deployment records, and endpoint evidence before attributing it to an incident or vulnerability.

## Threat

- IIS web shell persistence observed during NemesIIS incidents
- **CVEs** · CVE-2026-142748

## Investigation question

Did an IIS worker create an ASPX file under the default web root?

Compare the file hash, content owner and creation time to the deployment manifest. A file event alone does not establish web execution.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| ASPX in root | 1 | Match |
| Different extension | 0 | No match |
| Nested directory and uppercase extension | 1 | Match |
| Similarly named directory | 0 | No match |
| Deployment tool | 0 | No match |
| Outside the 7-day scan | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0018 IIS workers creating ASPX files in web roots
// Platform: Microsoft Defender XDR advanced hunting.
// For Microsoft Sentinel, replace Timestamp with TimeGenerated if the ingested table uses it.
// MITRE ATT&CK: T1505.003
let Lookback = 7d;
DeviceFileEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "FileCreated"
| where InitiatingProcessFileName =~ "w3wp.exe" and FileName endswith ".aspx"
// Add your site's physical root if it differs from the default.
| where FolderPath endswith @"\inetpub\wwwroot" or FolderPath contains @"\inetpub\wwwroot\"
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
          InitiatingProcessAccountDomain, InitiatingProcessAccountName,
          InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Match the file path and event time to an approved deployment. Use the worker command line and account to identify the application pool and site.
2. Compare the file hash or contents with the approved release artifact using your incident-response tooling. Treat an unexpected file as evidence to preserve.
3. Check IIS or reverse-proxy logs for nearby requests to the site and requests for the new file. Correlate nearby endpoint events and escalate unexplained activity for incident response.

## Known false positives

- Legacy CMS or application workflows that generate ASPX pages under the site directory.
- Approved application maintenance that writes an ASPX file through a site administration interface.

## Tuning

Confirm DeviceFileEvents captures file creation and the initiating process on your monitored IIS servers. Add each site's configured physical path to both rules, with directory boundaries. Scope to your IIS inventory and baseline known writers by host, application pool, and deployment window before excluding activity. The KQL selects FileCreated. The Sigma file_event mapping typically uses Sysmon Event ID 11, which can also report overwrites. Both rules are scoped to writes attributed directly to the IIS worker.

## Sources

- <https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet>
- <https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table>
- <https://learn.microsoft.com/en-us/defender-endpoint/defender-endpoint-false-positives-negatives>
- <https://learn.microsoft.com/en-us/iis/get-started/getting-started-with-iis/create-a-web-site>
- <https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>
- <https://attack.mitre.org/techniques/T1505/003/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
