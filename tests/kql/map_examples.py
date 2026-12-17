"""Offline contract tests for frozen 144 Cyber Threat Map templates."""
import json
from pathlib import Path
import re
import re2

from replay import bind, make_db, run_case

SAMPLES = Path(__file__).with_name("map_templates.json")
HOST = ["DeviceProcessEvents", "DeviceFileEvents"]
NETWORK = ["DeviceNetworkEvents"]
TABLES = {
    "inventory": ["DeviceTvmSoftwareVulnerabilities"],
    "report": NETWORK,
    "outage": NETWORK,
    "file": HOST,
    "hash": HOST,
    "agent": ["AWSCloudTrail"],
}
# These are invented values, never indicators for use in a production hunt.
DIGEST = "a" * 64
CONTROL = {
    "inventory": ({"CveId": "CVE-2099-99999"}, {"CveId": "CVE-2099-99998"}),
    "report": (None, {"RemoteUrl": "https://news.example.invalid/"}),
    "outage": (None, {"RemoteUrl": "https://status.example.invalid/"}),
    "file": ({"FileName": "example.lab.txt"}, {"FileName": "example-lab-txt"}),
    "hash": ({"SHA256": DIGEST.upper()}, {"SHA256": "b" + DIGEST[1:]}),
    "agent": ({"UserAgent": "lab-client/1"}, {"UserAgent": "lab-client/10"}),
}
# Independently exercise pattern strings. No LogScale parser or event service runs here.
FIELDS = {"file": {"CommandLine", "ImageFileName"}, "hash": {"SHA256HashData"},
          "agent": {"userAgent"}}
PATTERN = re.compile(r"(\w+)=/((?:\\.|[^/])+)/i")


def verify_cql(key, cql, hit, miss):
    assert "limit=500)" in cql
    if key not in FIELDS:
        assert cql.splitlines()[1] == "| test(1 == 0)"
        assert not PATTERN.search(cql)
        return
    assert "test(1 == 0)" not in cql
    terms = PATTERN.findall(cql)
    assert {field for field, _ in terms} == FIELDS[key]
    for field, expression in terms:
        pattern = re2.compile("(?i)" + expression.replace(r"\/", "/"))
        assert pattern.search(next(iter(hit.values()))), field
        assert not pattern.search(next(iter(miss.values()))), field
        assert not pattern.search(""), field


def main():
    if not __debug__:
        raise RuntimeError("Run without optimization so all assertions are active")
    items = json.loads(SAMPLES.read_text())
    assert len(items) == len(TABLES) and {i["id"] for i in items} == TABLES.keys()
    bind([dict(id=i["id"], kql=i["kql"], tables=TABLES[i["id"]]) for i in items])
    cases = 0
    for item in items:
        key, kql = item["id"], item["kql"]
        tables = TABLES[key]
        hit, miss = CONTROL[key]
        assert kql.endswith("| take 500")
        verify_cql(key, item["cql"], hit, miss)
        if not hit:
            assert "dynamic([])" in kql and "array_length(IndicatorDomains) > 0" in kql
        with make_db(tables) as db:
            run_case(db, tables, kql, {"events": [miss], "expect": []})
            cases += 1
            if hit:
                field = "EventName" if key == "agent" else "DeviceId"
                for table in tables:
                    match = {**hit, "table": table, field: "lab"}
                    events = [match, miss]
                    if key != "inventory":
                        events.append({**match, "age_seconds": 8 * 86400})
                    run_case(db, tables, kql, {"events": events, "expect": [{field: "lab"}]})
                    cases += 1
    print(f"Passed {cases} offline KQL checks and {len(items)} CQL structure/pattern checks.")


if __name__ == "__main__":
    main()
