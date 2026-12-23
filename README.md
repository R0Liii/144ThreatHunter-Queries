# 144 Cybersecurity · Threat hunting queries

[![Check the queries](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml/badge.svg?branch=main)](https://github.com/R0Liii/144ThreatHunter-Queries/actions/workflows/validate.yml)

Use these defensive KQL queries to investigate endpoint, identity, email and infrastructure events in **Microsoft Defender XDR** and **Microsoft Sentinel**. Each hunt explains the evidence it needs, what a match means and how to check a plausible benign cause.

[Search the hunt library](https://144company.com/threat-hunting#library) · [Explore the Cyber Threat Map](https://144company.com/cyber-map) · [Daily Brief](https://144company.com/brief)

## Start with your evidence

| Question | Data to check | Worked example |
| --- | --- | --- |
| Did support activity precede an installer in the same logon? | `DeviceProcessEvents` | [Quick Assist and Windows Installer](hunts/2026/2026-12-12-quick-assist-followed-by-msi-from-downloads) |
| Did an established workload sign in from a new IP? | `AADServicePrincipalSignInLogs` | [A tenant-specific 14-day baseline](hunts/2026/2026-11-28-entra-service-principal-sign-ins-from-new-ips) |
| Did one inbox rule enable two mail actions? | `OfficeActivity` | [Check both flags within one event](hunts/2026/2026-11-30-exchange-inbox-rules-that-mark-and-delete-mail) |
| Which processes are web workers starting? | `DeviceProcessEvents` | [Review the parent and child together](hunts/2026/2026-11-26-web-server-spawning-shells) |

Browse the full catalog by [platform](index/by-platform.md) or [MITRE ATT&CK technique](index/by-technique.md). The [JSON feed](feed/hunts.json) includes the query text and links to the evidence for each hunt.

## Research and testing

**[Eight differences a syntax check missed](research/2026-12-17-hunt-validation.md)** describes what happened when 144 Cybersecurity replayed 90 KQL cases and 64 Sigma checks against two revisions. All data in the experiment is synthetic. [Reproduce the results](tests/kql/README.md).

**[Why 529 Threat Map queries returned no rows](research/2026-12-17-map-coverage.md)** explains the inventory checks, host and cloud searches, and intentionally empty starters behind 2,539 saved map entries. [Try six synthetic query pairs](tests/kql/map_templates.json).

## Latest hunts

<!-- latest-hunts:start -->
| Date | ID | Hunt | ATT&CK | Severity |
| --- | --- | --- | --- | --- |
| 2026-12-22 | [TH-2026-0042](hunts/2026/2026-12-22-clickfix-pdfviewer-maintenance) | ClickFix PDFViewer maintenance and AI-runner execution | T1053.005, T1059.001 | high |
| 2026-12-22 | [TH-2026-0041](hunts/2026/2026-12-22-pythonw-clientpy-reverse-tunnel) | Pythonw launching client.py reverse tunnel | T1090 | high |
| 2026-12-22 | [TH-2026-0040](hunts/2026/2026-12-22-wpnagentmanager-reverse-tunnel-connection) | WpnAgentManager reverse tunnel connection | T1090 | high |
| 2026-12-20 | [TH-2026-0038](hunts/2026/2026-12-20-iis-worker-internal-management-ports) | IIS worker connections to internal management ports | T1021.002, T1021.006 | high |
| 2026-12-20 | [TH-2026-0037](hunts/2026/2026-12-20-terminalfix-headless-conhost-powershell) | Headless console launching PowerShell download commands | T1059.001, T1105 | high |
| 2026-12-20 | [TH-2026-0036](hunts/2026/2026-12-20-barracuda-esg-exploitation-infrastructure) | Barracuda ESG logs containing exploitation infrastructure | T1190 | high |
| 2026-12-20 | [TH-2026-0035](hunts/2026/2026-12-20-iis-worker-vbc-compiler) | IIS worker spawning Visual Basic compiler | T1190, T1059.005 | high |
| 2026-12-19 | [TH-2026-0034](hunts/2026/2026-12-19-serdia-script-host-update-host) | Windows Script Host connections to breached SerDia update host | T1071.001 | high |
| 2026-12-19 | [TH-2026-0033](hunts/2026/2026-12-19-deutz-updater-breached-update-host) | Deutz updater connections to breached SerDia update host | T1105 | high |
| 2026-12-19 | [TH-2026-0032](hunts/2026/2026-12-19-serdia-wscript-powershell) | Windows Script Host launching SerDia credential-recovery PowerShell | T1059.001, T1059.005, T1555 | high |
<!-- latest-hunts:end -->

## Use a hunt

1. Check the platform, table, time field and retention in the hunt folder. An identity or audit query built for Sentinel requires those logs. A Defender table also needs the appropriate connector if used in Sentinel.
2. Review the sample matches and near misses. Read `query.kql` and compare its projected fields with a permitted test workspace. Some folders also include a [Sigma](https://sigmahq.io/) companion.
3. Start with a bounded search in an authorized environment. Preserve any required baseline. Confirm that expected events arrive before interpreting a quiet result.
4. Review potential matches with the system owner and record expected activity before tuning. A hit alone cannot establish compromise.

### Reading the evidence

`experimental` describes the hunt's maturity. The `validated` field stays at `syntax` until a tenant test is documented. Local replay tests query behavior on synthetic rows. It cannot establish performance, coverage or false-positive rates in your environment. `lab` requires a documented lab tenant run. `production` requires deployment evidence.

## Review and contribute

[Report a reproducible result](https://github.com/R0Liii/144ThreatHunter-Queries/issues/new?template=hunt-review.yml) using invented events and expected output. Keep real logs, credentials, identifiers and customer details private. Independent reproductions and corrections are welcome.

Dot checks public reporting every two hours. Qualifying drafts must pass source checks, schema checks and offline tests before automatic publication. See the [contribution guide](CONTRIBUTING.md) and [hunt playbook](PLAYBOOK.md).

Published by [144 Cybersecurity](https://144company.com/cyber) · Maintained by [@R0Liii](https://github.com/R0Liii) · [MIT license](LICENSE)
