# 144ThreatHunter Queries

Defensive threat hunting queries based on public reporting and vendor research.

Each hunt is written for **Microsoft Defender XDR advanced hunting and Microsoft Sentinel (KQL)**, with a
portable **Sigma** rule where it makes sense. Every hunt includes its MITRE ATT&CK mapping, the sources
it was built from, known false positives, tuning advice and triage steps for when it fires.

Maintained by Jose ([@R0Liii](https://github.com/R0Liii)) · [144 Cybersecurity](https://144company.com/cyber)

Browse the [144 Threat Hunting library](https://144company.com/threat-hunting) for defensive hunt notes and queries.

## Latest hunts

<!-- latest-hunts:start -->
| Date | ID | Hunt | ATT&CK | Severity |
| --- | --- | --- | --- | --- |
| 2026-12-16 | [TH-2026-0021](hunts/2026/2026-12-16-vcenter-sso-directory-entry-creation) | vCenter SSO directory entries created by vmdird | T1098, T1136.003 | high |
| 2026-12-15 | [TH-2026-0020](hunts/2026/2026-12-15-deutz-updater-writing-startup-scripts) | Deutz updater writing scripts to Windows Startup | T1059.005, T1547.001 | high |
| 2026-12-14 | [TH-2026-0019](hunts/2026/2026-12-14-sql-server-spawning-encoded-powershell) | SQL Server spawning encoded PowerShell | T1059.001 | high |
| 2026-12-13 | [TH-2026-0018](hunts/2026/2026-12-13-iis-workers-creating-aspx-files-in-web-roots) | IIS workers creating ASPX files in web roots | T1505.003 | medium |
| 2026-12-12 | [TH-2026-0017](hunts/2026/2026-12-12-quick-assist-followed-by-msi-from-downloads) | Quick Assist followed by MSI from Downloads | T1219.002, T1218.007 | medium |
| 2026-12-11 | [TH-2026-0016](hunts/2026/2026-12-11-systemkiller-driver-service-registry-writes) | SystemKiller driver service registry writes | T1543.003 | high |
| 2026-12-01 | [TH-2026-0007](hunts/2026/2026-12-01-device-code-sign-ins-across-users-from-one-ip) | Device-code sign-ins across users from one IP | T1528 | medium |
| 2026-11-30 | [TH-2026-0006](hunts/2026/2026-11-30-exchange-inbox-rules-that-mark-and-delete-mail) | Exchange inbox rules that mark and delete mail | T1564.008 | medium |
| 2026-11-29 | [TH-2026-0005](hunts/2026/2026-11-29-rogue-screenconnect-client-services-on-windows) | Rogue ScreenConnect client services on Windows | T1219.002 | medium |
| 2026-11-28 | [TH-2026-0004](hunts/2026/2026-11-28-entra-service-principal-sign-ins-from-new-ips) | Entra service principal sign-ins from new IPs | T1078.004 | medium |
<!-- latest-hunts:end -->

[Read TH-2026-0001 on 144company.com](https://144company.com/hunts/web-server-worker-shell-activity) for telemetry requirements and triage guidance.

Browse everything: [by ATT&CK technique](index/by-technique.md) · [by platform](index/by-platform.md) ·
[JSON feed](feed/hunts.json)

## Using a hunt

1. Open the hunt folder and read its README: why it matters, what it looks for, and what to do when it fires.
2. Copy `query.kql` into Defender XDR advanced hunting. In Sentinel, replace `Timestamp` with `TimeGenerated`.
3. Run it over 7 to 30 days to baseline, then add your known-good exclusions from the Tuning section.
4. Not on Microsoft? Convert `query.sigma.yml` with [sigma-cli](https://github.com/SigmaHQ/sigma-cli) for your SIEM.

Each hunt has a `validated` level:

| Level | Meaning |
| --- | --- |
| `syntax` | Passed automated checks (schema, KQL lint, Sigma parse). Not yet run against live data. |
| `lab` | Run against a lab tenant with simulated activity. |
| `production` | Run in a production environment; false positive notes reflect real data. |

## How hunts are made

Every two hours, Dot checks current reporting and vendor advisories for useful defensive
observations. Each distinct hunt goes through a separate pull request. GitHub Actions checks
sources, validates the query syntax and publishes qualifying hunts to the website feed.
Several hunts can appear on the same day. If the evidence is insufficient, the check skips
publication. Automatically published hunts are marked experimental and have syntax checks only.

The pipeline lives in [`pipeline/`](pipeline/); see [CONTRIBUTING.md](CONTRIBUTING.md) and [PLAYBOOK.md](PLAYBOOK.md).

## Disclaimer

These queries are provided as-is for defensive use. Test them in your own environment before relying on
them. Sources are linked in every hunt; all credit for the underlying research goes to their authors.

## License

[MIT](LICENSE) for queries, write-ups and pipeline code.
