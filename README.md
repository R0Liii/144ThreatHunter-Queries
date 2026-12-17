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
| 2026-12-16 | [TH-2026-0022](hunts/2026/2026-12-16-iis-worker-starting-msbuild) | IIS worker starting MSBuild | T1127 | high |
| 2026-12-16 | [TH-2026-0021](hunts/2026/2026-12-16-vcenter-sso-directory-entry-creation) | vCenter SSO directory entries created by vmdird | T1098, T1136.003 | high |
| 2026-12-15 | [TH-2026-0020](hunts/2026/2026-12-15-deutz-updater-writing-startup-scripts) | Deutz updater writing scripts to Windows Startup | T1059.005, T1547.001 | high |
| 2026-12-14 | [TH-2026-0019](hunts/2026/2026-12-14-sql-server-spawning-encoded-powershell) | SQL Server spawning encoded PowerShell | T1059.001 | high |
| 2026-12-13 | [TH-2026-0018](hunts/2026/2026-12-13-iis-workers-creating-aspx-files-in-web-roots) | IIS workers creating ASPX files in web roots | T1505.003 | medium |
| 2026-12-12 | [TH-2026-0017](hunts/2026/2026-12-12-quick-assist-followed-by-msi-from-downloads) | Quick Assist followed by MSI from Downloads | T1219.002, T1218.007 | medium |
| 2026-12-11 | [TH-2026-0016](hunts/2026/2026-12-11-systemkiller-driver-service-registry-writes) | SystemKiller driver service registry writes | T1543.003 | high |
| 2026-12-01 | [TH-2026-0007](hunts/2026/2026-12-01-device-code-sign-ins-across-users-from-one-ip) | Device-code sign-ins across users from one IP | T1528 | medium |
| 2026-11-30 | [TH-2026-0006](hunts/2026/2026-11-30-exchange-inbox-rules-that-mark-and-delete-mail) | Exchange inbox rules that mark and delete mail | T1564.008 | medium |
| 2026-11-29 | [TH-2026-0005](hunts/2026/2026-11-29-rogue-screenconnect-client-services-on-windows) | Rogue ScreenConnect client services on Windows | T1219.002 | medium |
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
