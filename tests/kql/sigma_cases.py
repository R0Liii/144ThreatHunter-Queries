"""Small, strict evaluator for the pySigma condition types in this catalog.

Only these mappings and correlations are exercised. A production backend
can differ in field names, normalization, null handling and event timing.
"""
from collections import defaultdict
import re
import re2
from sigma.collection import SigmaCollection
from sigma.conditions import (ConditionAND, ConditionOR, ConditionNOT,
                              ConditionFieldEqualsValueExpression)
from sigma.types import SigmaString, SigmaNull, SigmaRegularExpression


def event(row, table):
    item = dict(row)
    item["Image"] = row.get("FolderPath", "C:\\Fixture").rstrip("\\") + "\\" + row.get("FileName", "")
    item["ParentImage"] = "C:\\Fixture\\" + row.get("InitiatingProcessFileName", "")
    item["CommandLine"] = row.get("ProcessCommandLine", "")
    item["ParentCommandLine"] = row.get("InitiatingProcessCommandLine", "")
    item["TargetObject"] = row.get("RegistryKey", "") + "\\" + row.get("RegistryValueName", "")
    item["Details"] = row.get("RegistryValueData", "")
    item["Message"] = row.get("SyslogMessage", "")
    if table == "DeviceFileEvents":
        item["TargetFilename"] = item["Image"]
        item["Image"] = item["ParentImage"]
    if table == "DeviceProcessEvents":
        item["Computer"] = row.get("DeviceName", "")
        item["User"] = row.get("AccountSid", "")
    return item


def match(node, row):
    if isinstance(node, ConditionAND):
        return all(match(n, row) for n in node.args)
    if isinstance(node, ConditionOR):
        return any(match(n, row) for n in node.args)
    if isinstance(node, ConditionNOT):
        return not match(node.args[0], row)
    if not isinstance(node, ConditionFieldEqualsValueExpression):
        raise ValueError(f"Unsupported Sigma node {type(node)}")
    value = node.value
    field = row.get(node.field)
    if isinstance(value, SigmaNull):
        return field is None
    if field is None:
        return False
    if isinstance(value, SigmaString):
        pattern = re.escape(str(value)).replace(r"\*", ".*").replace(r"\?", ".")
        return re2.fullmatch("(?i)" + pattern, str(field)) is not None
    if isinstance(value, SigmaRegularExpression):
        flags = {f.name for f in value.flags}
        if flags - {"IGNORECASE"}:
            raise ValueError(f"Unsupported flags {flags}")
        return re2.search(("(?i)" if flags else "") + str(value.regexp), str(field)) is not None
    raise ValueError(f"Unsupported Sigma value {type(value)}")


def evaluate(rules, rows):
    def selected(rule, row):
        (condition,) = rule.detection.parsed_condition
        return match(condition.parsed, row)
    if len(rules) == 1:
        return any(selected(rules[0], r) for r in rows)
    corr = rules[-1]
    refs = {r.name: r for r in rules[:-1]}
    stages = [refs[ref.reference] for ref in corr.rules]
    if corr.condition.op.name != "GTE":
        raise ValueError("Unrecognized threshold")
    groups = defaultdict(list)
    for row in rows:
        groups[tuple(row.get(k) for k in corr.group_by)].append(row)
    for events in groups.values():
        events.sort(key=lambda e: -e.get("age_seconds", 60))
        for i, start in enumerate(events):
            window = [e for e in events[i:] if start.get("age_seconds", 60)
                      - e.get("age_seconds", 60) <= corr.timespan.seconds]
            if str(corr.type) == "value_count" and len(stages) == 1:
                users = {e[corr.condition.fieldref] for e in window if selected(stages[0], e)}
                if len(users) >= corr.condition.count:
                    return True
            elif str(corr.type) == "temporal_ordered" and len(stages) == corr.condition.count == 2:
                if selected(stages[0], start) and any(selected(stages[1], e) for e in window[1:]):
                    return True
            else:
                raise ValueError(f"Unsupported correlation {corr.type}")
    return False


def check_sigma(hunt, cases):
    collection = SigmaCollection.from_yaml(hunt.sigma)
    collection.resolve_rule_references()
    seen = set()
    passed = 0
    failures = []
    for case in cases:
        wanted = case.get("sigma", bool(case["expect"]))
        if wanted == "skip":
            continue
        events = [event(e, hunt.meta["tables"][0]) for e in case["events"]]
        answer = evaluate(collection.rules, events)
        if wanted is not answer:
            failures.append(f"{case['case']} expected {wanted}, received {answer}")
        else:
            passed += 1
        seen.add(wanted)
    if seen != {True, False}:
        raise ValueError("Missing positive or negative Sigma case")
    return passed, failures
