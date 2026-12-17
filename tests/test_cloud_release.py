"""Release checks use synthetic metadata and never contact a repository."""
import os
import unittest
from unittest.mock import patch

from pipeline import release_cloud_hunt as release


def draft(number):
    return dict(number=number, state="OPEN", author={"login": release.OWNER},
                baseRefName="main", headRefName=f"hunt/cloud/2026-12-16-{number:04d}",
                isCrossRepository=False, isDraft=True, labels=[{"name": "daily-hunt"}],
                reviewDecision=None)


class CloudQueueTests(unittest.TestCase):
    def test_dated_branches_and_matching_metadata(self):
        for n in (22, 23):
            pr = draft(n)
            self.assertTrue(release.eligible(pr))
            meta = {"date": "2026-12-16", "id": f"TH-2026-{n:04d}"}
            release.check_identity(pr["headRefName"], meta)
            release.check_identity("hunt/cloud/2026-12-16", meta)
            with self.assertRaises(RuntimeError):
                release.check_identity(pr["headRefName"], dict(meta, id="TH-2026-9999"))
            with self.assertRaises(RuntimeError):
                release.check_identity(pr["headRefName"], dict(meta, date="2026-12-17"))

    @patch.object(release, "run")
    def test_only_one_hunt_with_examples_can_ship(self, command):
        branch = draft(23)["headRefName"]
        folder = "hunts/2026/2026-12-16-test"
        def diff(files):
            return "".join(f"A\0{folder}/{filename}\0" for filename in files)
        required = ["query.kql", "hunt.yml", "examples.json"]
        command.side_effect = [diff(required)] + ["100644 blob hash"] * 3
        self.assertEqual(release.hunt_scope("base", "head", branch), folder)
        for names in [required[:2], required + ["code.py"]]:
            command.side_effect = [diff(names)] + ["100644 blob hash"] * len(names)
            with self.assertRaises(RuntimeError):
                release.hunt_scope("base", "head", branch)

    def test_ineligible_pull_requests(self):
        for change in [
            dict(headRefName="hunt/cloud/2026-12-16-extra"),
            dict(headRefName="hunt/cloud/2026-12-16-1234/files"),
            dict(author={"login": "other"}), dict(isCrossRepository=True),
            dict(reviewDecision="CHANGES_REQUESTED"), dict(labels=[]),
            dict(baseRefName="intel"), dict(state="CLOSED"),
        ]:
            self.assertFalse(release.eligible(dict(draft(22), **change)))
        for label in ("hold", "do-not-merge"):
            pr = draft(22)
            pr["labels"].append({"name": label})
            self.assertFalse(release.eligible(pr))

    @patch.dict(os.environ, {"DRY_RUN": "false"})
    @patch.object(release, "run")
    @patch.object(release, "gh")
    @patch.object(release, "release")
    def test_queue_continues_after_success_or_pending(self, publish, github, _run):
        github.return_value = [draft(24), draft(22), draft(23), dict(draft(25), labels=[])]
        publish.side_effect = [True, False, True]
        release.main()
        self.assertEqual([c.args[0]["number"] for c in publish.call_args_list], [22, 23, 24])

    @patch.object(release, "wait_for_validation", return_value=False)
    @patch.object(release, "run", side_effect=["", "example", "base"])
    @patch.object(release, "hunt_scope", return_value="hunts/2026/example")
    @patch.object(release, "prepare")
    def test_incomplete_validation_does_not_prepare(self, prepare, *_):
        self.assertFalse(release.release(dict(draft(22), headRefOid="example")))
        prepare.assert_not_called()


if __name__ == "__main__":
    unittest.main()
