"""Replay the repository's defensive KQL against synthetic rows only."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys

import duckdb_kql

BASE = Path(__file__).resolve().parent
sys.path.insert(0, str(BASE.parents[1]))
from pipeline.common import ROOT, all_hunts
from sigma_cases import check_sigma

NOW = datetime(2026, 1, 31, 12, tzinfo=timezone.utc)
SCHEMAS = json.loads((BASE / "schemas.json").read_text())
TYPES = dict(string="VARCHAR", long="BIGINT", int="INTEGER", datetime="TIMESTAMP")
REFERENCE = {f"TH-2026-{n:04d}" for n in (1, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22)}


def bind(queries):
    subprocess.run(["node", str(BASE / "check.cjs")], input=json.dumps(queries),
                   text=True, check=True, timeout=60)


def make_db(tables):
    db = duckdb_kql.connect(config={"enable_external_access": "false", "threads": 1,
                                   "memory_limit": "256MB", "allow_unsigned_extensions": "false"})
    for name in tables:
        columns = SCHEMAS[name]
        if not all(re.fullmatch("[A-Za-z][A-Za-z0-9_]*", field) for field in [name, *columns]):
            raise ValueError("Invalid schema identifier")
        fields = ", ".join(f'"{key}" {TYPES[kind]}' for key, kind in columns.items())
        if name == "OfficeActivity":
            fields += ', "FixtureRow" BIGINT'
        db.execute(f'CREATE TABLE "{name}" ({fields})')
    return db


def seed(db, tables, events):
    for name in tables:
        db.execute(f'DELETE FROM "{name}"')
    for ordinal, ev in enumerate(events):
        name = ev.get("table", tables[0])
        if name not in tables:
            raise ValueError("Undeclared fixture table")
        fields = SCHEMAS[name]
        unknown = set(ev) - fields.keys() - {"age_seconds", "table"}
        if unknown:
            raise ValueError(f"Unknown event fields {unknown}")
        ts = (NOW - timedelta(seconds=ev.get("age_seconds", 60))).replace(tzinfo=None)
        row = [ev.get(key, ts if kind == "datetime" else "" if kind == "string" else 0)
               for key, kind in fields.items()]
        if name == "OfficeActivity":
            row.append(ordinal)
        db.execute(f'INSERT INTO "{name}" VALUES ({",".join("?" for _ in row)})', row)


def adapt(identifier, source):
    if identifier != "TH-2026-0006":
        return source
    # The translator lacks mv-apply. Carry a unique input row through expansion
    # so separate audit records can never contribute partial flags to one match.
    begin = "mv-apply Parameter = parse_json(Parameters) on (\n    extend"
    end = "\n)\n| where ReadActionCount"
    if source.count(begin) != 1 or source.count(end) != 1:
        raise ValueError("Recheck Exchange adapter after query edits")
    return source.replace(begin, "mv-expand Parameter = parse_json(Parameters)\n| extend").replace(
        end, "\n by FixtureRow, TimeGenerated, OrganizationId, OfficeId, Operation, UserId, "
        "MailboxOwnerUPN, ClientIP, ResultStatus\n| where ReadActionCount")


def run_case(db, tables, kql, case):
    seed(db, tables, case["events"])
    result = duckdb_kql.query(db, kql, query_now=NOW, allow_write=False)
    observed = [dict(zip(result.columns, row, strict=True)) for row in result.fetchall()]
    expected = case["expect"]
    if len(observed) != len(expected):
        raise AssertionError(f"expected {len(expected)} rows, got {len(observed)}")
    for actual, required in zip(observed, expected, strict=True):
        if not required:
            raise ValueError("Positive case requires named output fields")
        for name, value in required.items():
            got = actual[name]
            if isinstance(value, list):
                if isinstance(got, str):
                    got = json.loads(got)
                got, value = sorted(got), sorted(value)
            if value != got:
                raise AssertionError(f"{name} expected {value!r}, received {got!r}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--require-all", action="store_true", help="Fail on an untested new hunt")
    parser.add_argument("--baseline", action="store_true",
                        help="Compare the original December 16 queries against today's fixtures")
    args = parser.parse_args()
    hunts = all_hunts()
    orphans = set((ROOT / "hunts").rglob("query.kql")) - {h.path / "query.kql" for h in hunts}
    if orphans:
        raise SystemExit(f"Queries missing metadata: {orphans}")
    if args.baseline:
        hunts = [h for h in hunts if h.meta["id"] in REFERENCE]
        for h in hunts:
            def original(filename):
                path = (h.path / filename).relative_to(ROOT).as_posix()
                return subprocess.check_output(
                    ["git", "show", f"5ae7b7b4c0c66b2f1c21dc4fc601999bde45130d:{path}"],
                    cwd=ROOT, text=True)
            h.kql = original("query.kql")
            if h.sigma:
                h.sigma = original("query.sigma.yml")
    missing = REFERENCE - {h.meta["id"] for h in hunts}
    if missing:
        raise SystemExit(f"Missing published hunts {sorted(missing)}")
    pending, entries, errors = [], [], []
    for h in hunts:
        hid = h.meta["id"]
        path = h.path / "examples.json"
        if not path.exists():
            if args.require_all or hid in REFERENCE:
                raise SystemExit(f"Missing examples for {hid}")
            pending.append(hid)
            continue
        example = json.loads(path.read_text())
        cases = example["cases"]
        if not all(isinstance(example.get(k), str) and example[k].strip()
                   for k in ("question", "interpretation")):
            raise ValueError(f"Missing investigator context for {hid}")
        if not isinstance(example.get("window_days"), int) or example["window_days"] <= 0:
            raise ValueError(f"Invalid time range for {hid}")
        if len(cases) < 4 or not any(
                c["events"] and not c["expect"] and
                all(e.get("age_seconds", 60) > example["window_days"] * 86400 for e in c["events"])
                for c in cases):
            raise ValueError(f"Include at least four examples and a stale control for {hid}")
        if any(not c.get("events") or not c.get("case") for c in cases):
            raise ValueError(f"Each example must have a name and events for {hid}")
        if len({c["case"] for c in cases}) != len(cases):
            raise ValueError(f"Duplicate example name for {hid}")
        if example["id"] != hid or not any(c["expect"] for c in cases) or all(c["expect"] for c in cases):
            raise SystemExit(f"Need matching ID, positive and negative examples for {hid}")
        entries.append((h, cases))
    bind([dict(id=h.meta["id"], kql=h.kql, tables=h.meta["tables"]) for h, _ in entries])
    passed = sigma = 0
    for h, cases in entries:
        hid, tables = h.meta["id"], h.meta["tables"]
        tested = adapt(hid, h.kql)
        prior = passed, sigma
        with make_db(tables) as db:
            for test in cases:
                try:
                    run_case(db, tables, tested, test)
                    passed += 1
                except Exception as err:
                    errors.append(f"{hid} {test['case']}: {str(err)[:230]}")
            if h.sigma:
                try:
                    count, failures = check_sigma(h, cases)
                    sigma += count
                    errors.extend(f"{hid} Sigma: {problem}" for problem in failures)
                except Exception as err:
                    errors.append(f"{hid} Sigma: {str(err)[:280]}")
        print(f"{hid}  KQL {passed - prior[0]}/{len(cases)}  Sigma {sigma - prior[1]} passed")
    print(f"Checked {len(entries)} hunts. Passed {passed} KQL cases and {sigma} Sigma cases.")
    if pending:
        print("Pending behavioral examples:", ", ".join(pending))
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
