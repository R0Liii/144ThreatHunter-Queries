# TH-2026-0018: IIS workers creating ASPX files in web roots

**Date:** 2026-12-13 · **Severity:** medium · **Status:** experimental · **Validated:** syntax

**Platforms:** Microsoft Defender XDR · **Tables:** `DeviceFileEvents`

**MITRE ATT&CK:** [T1505.003](https://attack.mitre.org/techniques/T1505/003/)

## Why hunt for this

Huntress documented ASPX web shells placed under IIS web roots in December 2026 NemesIIS incidents. This hunt looks for ASPX file creation attributed directly to an IIS worker in the default web root or its subdirectories. A match identifies an unexpected file write to investigate. Corroborate it with site logs, deployment records, and endpoint evidence before attributing it to an incident or vulnerability.

## Threat

- **Name:** IIS web shell persistence observed during NemesIIS incidents
- **CVEs:** CVE-2026-142748

## Query (KQL)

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

## When it fires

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
*Validation level `syntax`: `syntax` means the query passed automated checks but has not been run against live data. Test in your own environment before relying on it.*
