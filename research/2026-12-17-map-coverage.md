# Why 529 Threat Map queries returned no rows

**144 Cybersecurity** · December 17, 2026 · [Cyber Threat Map](https://144company.com/cyber-map) · [Investigate a report](https://144company.com/threat-hunting#map-hunts)

A report can name an organization without saying which systems or network addresses an attacker used. Searching for connections to the organization’s own website would flag ordinary visitors. In that situation, our network query starts with an empty domain list. Even a table full of connections should produce zero matches.

We checked the queries generated from 2,539 entries in a saved edition of the map. Each entry had a KQL query and a Falcon LogScale CQL counterpart. Many share a template. The number of entries measures coverage of this snapshot, not the number of independent detection techniques.

## What each result means

| Source and count | KQL behavior in the test | CQL check | What to verify before acting |
| --- | --- | --- | --- |
| 1,925 vulnerability records | `DeviceTvmSoftwareVulnerabilities` returned the row for the matching CVE and excluded an unrelated ID. | Disabled starter | Check the affected version, installed updates and inventory freshness. Exposure alone cannot show exploitation. |
| 517 reports needing more evidence | `DeviceNetworkEvents` returned no rows with the empty domain list. | Disabled starter | Look for a corroborated technical indicator in an original advisory. Keep victim and news domains out of the list. |
| 12 outage records | The same empty-list guard excluded the example connection. | Disabled starter | Check service health before drawing a security conclusion. |
| 76 host artifact records | The union of `DeviceProcessEvents` and `DeviceFileEvents` included the example artifact and excluded unrelated and older events. | Host field patterns | Check authorized tools, process lineage, signing and timing. A filename can be shared by unrelated programs. |
| 9 reported user agents | `AWSCloudTrail` matched a reported client string within seven days and excluded unrelated and older events. | User-agent pattern | Confirm parser field names, identity, API action and expected clients. A client string can be imitated. |

The 517 report starters and 12 outage starters explain the 529 empty KQL results. The 1,925 CVE entries also have no suitable endpoint artifact for the CQL template. That puts 2,454 CQL entries behind a false condition. Removing that condition by itself would broaden the search to unrelated events.

## How we checked the saved set

1. Generate both queries for each saved entry. Bind each KQL statement to the [declared field subsets](../tests/kql/schemas.json) using Microsoft's Kusto language service.
2. Replay each KQL statement against synthetic rows in a local, read-only query engine. Check the number of rows and a projected field on positive results. For a starter, supply an ordinary connection so an accidentally unrestricted query would fail.
3. Check that disabled CQL entries include `test(1 == 0)`. For enabled entries, inspect the result limit and test the emitted expressions against the relevant source values and an empty string.

All 2,539 KQL statements passed binding and the synthetic replay. All 2,539 CQL entries passed the structural checks. We did not run a Falcon parser, contact a production tenant or evaluate real customer traffic. The checks cannot establish detection rates or compatibility with every connector.

[Public snapshot](https://144company.com/assets/cyber-map/application-snapshot.json) · SHA-256 at test time `5027ccf3c39f3c1713be92aa609811796d818edbae7f457ce532b94e0c1d0a48`. This URL can change with a future release. Reported observations can also expire. The live map will differ.

## Reproduce the template checks

Follow the [local setup instructions](../tests/kql/README.md), then run this command from the repository root.

```sh
python tests/kql/map_examples.py
```

The [six query pairs](../tests/kql/map_templates.json) use invented values. They cover the five categories above, with separate file and hash examples for the host query. The [test code](../tests/kql/map_examples.py) checks both host tables, a near-miss filename, a similar user agent, stale events, empty-list guards and CQL patterns. GitHub runs these representative checks on each change. The full snapshot experiment is separate.

For the individually documented reference hunts, see [Eight differences a syntax check missed](2026-12-17-hunt-validation.md).
