[144 Cybersecurity](https://144company.com/cyber) · [Hunt library](https://144company.com/threat-hunting#hunt-th-2026-0024) · [Cyber Threat Map](https://144company.com/cyber-map)

# TH-2026-0024 · Application runtime reading credential files on Linux

2026-12-17 · High severity · Experimental

| Requirement | Details |
| --- | --- |
| Platform | Microsoft Defender XDR, Microsoft Sentinel |
| Telemetry | [`DeviceProcessEvents`](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table) |
| Time field in this query | `Timestamp` |
| MITRE ATT&CK | [T1552.001](https://attack.mitre.org/techniques/T1552/001/), [T1552.004](https://attack.mitre.org/techniques/T1552/004/) |

Check the table and field names in your workspace before use. Sentinel requires the relevant connector and populated logs.

## Why hunt for this

Microsoft observed Linux application contexts initiating command-line searches for configuration, credential, and key files during an intrusion linked to a CyberStrikeAI instance. This hunt identifies file-reading or search utilities launched by application runtimes with references to high-value credential material. A match is an investigation lead: validate the application role and approved maintenance before attributing activity.

## Investigation question

Did an application runtime launch a utility that references credential or key artifacts on Linux?

Review the application service account, command arguments, and target path. A match requires the observed runtime, utility, and artifact conditions; it is not proof of credential theft.

## Reproduce the checks

The [synthetic events](examples.json) cover a 7-day scan. See the [test method](../../../tests/kql/README.md) for field mappings and limitations.

| Synthetic input | Expected KQL rows | Expected Sigma result |
| --- | ---: | --- |
| PHP runtime reads application credentials | 1 | Match |
| Interactive shell reads credential file | 0 | No match |
| Node boundary uses private key name | 1 | Match |
| Application runtime runs unrelated command | 0 | No match |
| Stale matching process event | 0 | — |

A dash means this example has no Sigma assertion.

## Query (KQL)

[Open query.kql](query.kql)

```kql
// TH-2026-0024 Application runtime reading credential files on Linux
// Platform: Microsoft Defender XDR advanced hunting and Microsoft Sentinel in the Defender portal.
// MITRE ATT&CK: T1552.001, T1552.004
let Lookback = 7d;
DeviceProcessEvents
| where Timestamp >= ago(Lookback)
| where ActionType == "ProcessCreated"
| where FileName in~ ("cat", "grep", "find", "head", "tar")
| where InitiatingProcessFileName startswith "php"
    or InitiatingProcessFileName in~ ("java", "node", "sh", "bash")
| where ProcessCommandLine has_any (".env", "db.inc", "credentials.php", "wp-config.php",
    "authorized_keys", "id_rsa", ".netrc", "DB_PASSWORD", "mysql.sql-auth.json")
| project Timestamp, DeviceId, DeviceName, ReportId, FileName, FolderPath, SHA1,
    ProcessCommandLine, ProcessId, AccountDomain, AccountName, InitiatingProcessFileName,
    InitiatingProcessFolderPath, InitiatingProcessCommandLine, InitiatingProcessId,
    InitiatingProcessAccountDomain, InitiatingProcessAccountName, InitiatingProcessIntegrityLevel
| order by Timestamp desc
```

A portable [Sigma version](query.sigma.yml) is included for other SIEMs.

## Investigate a match

1. Confirm the application runtime and service account that initiated the utility, then determine whether the command and target file are expected for the workload.
2. Review surrounding process, file, network, and authentication activity on the host and related application servers for web-shell execution, internal probing, or credential use.
3. If suspicious, preserve the command line and application logs, contain the affected host under the incident-response process, and rotate credentials or keys that may have been exposed.

## Known false positives

- Application maintenance, backup, migration, or troubleshooting scripts that legitimately inspect configuration or key material.
- Security-scanning, compliance, or incident-response utilities launched through an application or service wrapper.

## Tuning

Requires Defender for Endpoint process creation telemetry from Linux devices. Keep the application-runtime, utility, and credential-artifact conditions together. Start with a 7-day lookback and validate the application owner, change record, service account, command arguments, and target path before allowlisting. This hunt does not identify direct file access without a recorded process command line.

## Sources

- <https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/>
- <https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table>
- <https://attack.mitre.org/techniques/T1552/001/>
- <https://attack.mitre.org/techniques/T1552/004/>

---

Validation level · `syntax`. Offline tests cannot establish live alert volume or coverage in your environment. [Validation history](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)
