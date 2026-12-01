import copy
import json
import unittest

from screening.cli import operation
from screening.delegation import verify
from screening.input import Rejected, hash_record
from tests.world import World


class Delegation(unittest.TestCase):
    def setUp(self):
        self.w = World(self)

    def _delegate(self, id_value="ext-1", reviewer="outsider", scan="open", expires=1400):
        scan_row = self.w.run("analyst", "show-scan", {"id": scan})
        finding = next(item for item in scan_row["findings"] if item["category"] == "component-advisory")
        return self.w.run("analyst", "delegate-review", {
            "id": id_value, "scan": scan, "finding": finding["id"],
            "reviewer": reviewer, "expires": expires, "reference": "case-77",
        }), finding

    def _evidence(self, id_value="ext-1", reviewer="outsider"):
        return self.w.run(reviewer, "delegation-evidence", {"id": id_value})

    def _opinion(self, id_value="op-1", delegation="ext-1", reviewer="outsider", *, stance="confirms",
                 evidence=None, document=None, rationale="按公告范围核对该构建"):
        chunk = evidence or self._evidence(delegation, reviewer)
        doc = document or chunk["evidence"]
        return self.w.run(reviewer, "submit-opinion", {
            "id": id_value, "delegation": delegation, "evidence": chunk["digest"],
            "component": doc["component"]["token"], "path": doc["path"],
            "stance": stance, "rationale": rationale,
        })

    def _ready(self):
        base = self.w.register()
        self.w.scan("open")
        delegation, finding = self._delegate()
        opinion = self._opinion()
        adopted = self.w.run("analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": finding["id"], "note": "独立复核确认该构建命中公告",
        })
        return base, delegation, opinion, adopted, finding

    def test_evidence_is_opaque_and_verifiable_without_revealing_unauthorized_paths(self):
        self.w.register(self.w.specimen(partner=True, clean=False))
        self.w.scan("open")
        delegation, _ = self._delegate()
        chunk = self._evidence()
        self.assertEqual(chunk["digest"], delegation["evidence"])
        document = chunk["evidence"]
        blob = json.dumps(document, ensure_ascii=False)
        for hidden in ("winter-river", "河边的冬天", "public-web", "web-player",
                       "captions/main.txt", "production/", "private-note", "1234567890abcdef"):
            self.assertNotIn(hidden, blob)
        self.assertNotIn("open", json.dumps(document["commitments"]))
        envelope = {"digest": chunk["digest"], "evidence": document}
        self.assertEqual(verify({"envelope": envelope, "expected": delegation["evidence"]}),
                         {"digest": delegation["evidence"],
                          "delegation": "ext-1",
                          "component": {"product": "caption-sandbox", "version": "1.7.1",
                                        "build": document["component"]["build"],
                                        "features": ["timed-text"]},
                          "advisory": {"id": "sandbox-caption-bounds", "revision": 1},
                          "path_length": 2, "expires": 1400})
        altered = copy.deepcopy(envelope)
        altered["evidence"]["component"]["version"] = "9.0.0"
        with self.assertRaises(Rejected) as caught:
            verify({"envelope": altered, "expected": delegation["evidence"]})
        self.assertEqual(caught.exception.code, "integrity")
        with self.assertRaises(Rejected) as caught:
            verify({"envelope": envelope, "expected": "0" * 64})
        self.assertEqual(caught.exception.code, "integrity")

    def test_external_reviewer_cannot_read_the_internal_scan_or_other_show(self):
        self.w.register()
        self.w.scan("open")
        self._delegate()
        for command, body in (
            ("show-scan", {"id": "open"}),
            ("release-status", {"scan": "open"}),
            ("trace-finding", {"scan": "open", "finding": "0" * 64}),
            ("delegation-evidence", {"id": "ext-1"}),
        ):
            if command == "delegation-evidence":
                self.assertTrue(self.w.run("outsider", command, body)["evidence"])
                self.w.rejects("permissions", "second-outsider", command, body)
                continue
            self.w.rejects("permissions", "outsider", command, body)

    def test_second_build_in_another_show_is_not_matched_by_public_identifiers(self):
        first = self.w.register()
        self.w.scan("open")
        delegation, _ = self._delegate()
        chunk = self._evidence()
        document = chunk["evidence"]
        other = copy.deepcopy(self.w.specimen())
        other.update(id="other-show", revision=1, parent=None, show="另一部合成纪录片")
        self.w.register(other)
        self.w.reopen()
        second = self.w.scan("other", package="other-show")
        second_finding = next(item for item in second["findings"] if item["category"] == "component-advisory")
        self.assertEqual(second_finding["evidence"]["build"], document["component"]["build"])
        # 公共构建摘要相同也不让外部意见套用到另一节目。
        opinion = self._opinion()
        self.w.rejects("scope", "analyst", "adopt-opinion", {
            "id": "ad-other", "opinion": opinion["id"], "scan": "other",
            "finding": second_finding["id"], "note": "试图套用到另一节目",
        })
        forged = copy.deepcopy(document)
        second_digest = hash_record({
            "delegation": "ext-1", "reviewer": "second-outsider", "component": "other",
        })
        self.assertNotEqual(second_digest, chunk["digest"])
        forged["commitments"]["scan"] = hash_record({"scan": "other"})
        with self.assertRaises(Rejected) as caught:
            self.w.run("second-outsider", "submit-opinion", {
                "id": "forged", "delegation": "ext-1", "evidence": chunk["digest"],
                "component": forged["component"]["token"], "path": forged["path"],
                "stance": "confirms", "rationale": "伪造范围",
            })
        self.assertEqual(caught.exception.code, "permissions")

    def test_opinion_must_cover_the_delegated_build_and_path(self):
        self.w.register()
        self.w.scan("open")
        self._delegate()
        chunk = self._evidence()
        document = chunk["evidence"]
        self.w.rejects("scope", "outsider", "submit-opinion", {
            "id": "wrong-path", "delegation": "ext-1", "evidence": chunk["digest"],
            "component": document["component"]["token"],
            "path": [document["component"]["token"]],
            "stance": "confirms", "rationale": "只覆盖构建未覆盖启用路径",
        })
        self.w.rejects("scope", "outsider", "submit-opinion", {
            "id": "wrong-build", "delegation": "ext-1", "evidence": chunk["digest"],
            "component": "f" * 32, "path": document["path"],
            "stance": "confirms", "rationale": "构建不同",
        })
        self.w.rejects("integrity", "outsider", "submit-opinion", {
            "id": "wrong-proof", "delegation": "ext-1", "evidence": "0" * 64,
            "component": document["component"]["token"], "path": document["path"],
            "stance": "confirms", "rationale": "证据摘要不符",
        })

    def test_dispute_and_unadopted_opinion_do_not_release(self):
        self.w.register()
        self.w.scan("open")
        delegation, finding = self._delegate()
        disputed = self._opinion(stance="disputes")
        self.w.rejects("decision", "analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": disputed["id"], "scan": "open",
            "finding": finding["id"], "note": "不应采纳",
        })
        confirmed = self._opinion(id_value="op-2")
        self.assertFalse(self.w.run("publisher", "release-status", {"scan": "open"})["eligible"])
        self.w.run("analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": confirmed["id"], "scan": "open",
            "finding": finding["id"], "note": "采纳独立确认",
        })
        self.assertTrue(self.w.run("publisher", "release-status", {"scan": "open"})["eligible"])
        # 未采纳的确认意见仍然只作历史证据。
        coverage = self.w.run("auditor", "external-coverage", {"scan": "open"})
        self.assertEqual(coverage["adopted_current"], ["op-2"])
        self.assertEqual(coverage["historical"], [])

    def test_condition_change_turns_current_opinion_into_history(self):
        base, delegation, opinion, adopted, finding = self._ready()
        issued = self.w.run("publisher", "issue-release", {"id": "rel", "scan": "open", "previous": None})
        self.assertTrue(self.w.run("publisher", "check-release", {"id": "rel"})["active"])
        self.w.run("admin", "install-policy", {**self.w.case["policies"][0], "revision": 2})
        check = self.w.run("auditor", "check-release", {"id": "rel"})
        self.assertTrue(check["external_review_changed"])
        self.assertFalse(check["active"])
        self.w.rejects("blocked", "publisher", "export-release", {"id": "rel"})
        coverage = self.w.run("auditor", "external-coverage", {"scan": "open"})
        self.assertEqual(coverage["adopted_current"], [])
        self.assertEqual(coverage["adopted_historical"], ["op-1"])
        self.assertEqual(self.w.run("auditor", "delegation-status", {"id": "ext-1"})["opinions"][0]["state"],
                         "adopted-historical")
        # 原意见仍留存，可按采纳事实回查。
        row = self.w.desk.row("SELECT * FROM adoptions WHERE id=?", "ad-1")
        self.assertEqual(row["opinion"], "op-1")
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM opinions"), 1)

    def test_revocation_stops_further_evidence_but_keeps_submitted_opinion(self):
        self.w.register()
        self.w.scan("open")
        self._delegate()
        opinion = self._opinion()
        self.w.run("admin", "revoke-delegation", {"id": "ext-1", "reason": "外部授权范围调整"})
        self.w.rejects("state", "outsider", "delegation-evidence", {"id": "ext-1"})
        self.w.rejects("state", "outsider", "submit-opinion", {
            "id": "op-2", "delegation": "ext-1", "evidence": "0" * 64,
            "component": "f" * 32, "path": ["f" * 32], "stance": "confirms", "rationale": "继续取证",
        })
        status = self.w.run("auditor", "delegation-status", {"id": "ext-1"})
        self.assertEqual(status["revoked_reason"], "外部授权范围调整")
        self.assertEqual(status["opinions"][0]["id"], opinion["id"])
        self.assertEqual(status["opinions"][0]["state"], "historical")
        self.w.rejects("state", "analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": status["finding"], "note": "撤回后不应再放行",
        })

    def test_adoption_requires_independent_internal_judgement_of_the_actual_check(self):
        self.w.register()
        self.w.scan("open")
        delegation, finding = self._delegate()
        opinion = self._opinion()
        self.w.run("admin", "add-member", {
            "id": "studio-analyst", "organization": "studio", "role": "analyst",
        })
        self.w.rejects("independence", "studio-analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": finding["id"], "note": "素材组织不能自我采纳",
        })
        other = self.w.scan("other-scan")
        self.assertEqual(other["findings"][0]["id"], finding["id"])
        self.w.rejects("scope", "analyst", "adopt-opinion", {
            "id": "ad-2", "opinion": opinion["id"], "scan": "other-scan",
            "finding": finding["id"], "note": "委托只覆盖原扫描",
        })
        adopted = self.w.run("analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": finding["id"], "note": "采纳独立意见",
        })
        self.assertFalse(adopted["replayed"])
        self.w.rejects("conflict", "analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": finding["id"], "note": "改写的采纳依据",
        })
        coverage = self.w.run("auditor", "external-coverage", {"scan": "open"})
        self.assertEqual(coverage["uncovered"], [])
        self.assertEqual(coverage["findings"][finding["id"]], "externally-reviewed")
        # 同一次扫描中的其他发现不受该意见影响。
        self.assertTrue(all(value in {"externally-reviewed", "must-fix", "awaits-review", "notice"}
                            for value in coverage["findings"].values()))

    def test_expiry_ends_use_but_keeps_the_opinion_as_history(self):
        self.w.register()
        self.w.scan("open")
        delegation, finding = self._delegate(expires=1100)
        opinion = self._opinion()
        self.w.run("analyst", "adopt-opinion", {
            "id": "ad-1", "opinion": opinion["id"], "scan": "open",
            "finding": finding["id"], "note": "期限内采纳",
        })
        self.assertTrue(self.w.run("publisher", "release-status", {"scan": "open"})["eligible"])
        self.w.at = 1100
        self.w.reopen()
        self.assertFalse(self.w.run("publisher", "release-status", {"scan": "open"})["eligible"])
        self.w.rejects("state", "outsider", "delegation-evidence", {"id": "ext-1"})
        coverage = self.w.run("auditor", "external-coverage", {"scan": "open"})
        self.assertEqual(coverage["adopted_historical"], ["op-1"])
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM adoptions"), 1)

    def test_audit_reconcile_detects_delegation_or_opinion_drift(self):
        self.w.register()
        self.w.scan("open")
        self._delegate()
        self._opinion()
        self.assertTrue(self.w.run("auditor", "reconcile")["valid"])
        record = json.loads(self.w.desk.scalar("SELECT review_scope FROM delegations WHERE id='ext-1'"))
        record["component"]["version"] = "9.9.9"
        self.w.desk.change("UPDATE delegations SET review_scope=? WHERE id='ext-1'", json.dumps(record))
        checked = self.w.run("auditor", "reconcile")
        self.assertFalse(checked["valid"])
        self.assertEqual(checked["issues"], [{"kind": "delegation-proof-mismatch",
                                              "delegation": "ext-1", "scan": "open"}])

    def test_redelegation_replays_the_same_private_evidence(self):
        self.w.register()
        self.w.scan("open")
        first, _ = self._delegate()
        chunk = self._evidence()
        again, _ = self._delegate()
        self.assertTrue(again["replayed"])
        self.assertEqual(again["evidence"], first["evidence"])
        self.assertEqual(self._evidence()["digest"], chunk["digest"])

    def test_two_authorizations_for_the_same_build_share_no_cross_reference(self):
        self.w.register(self.w.specimen(partner=True))
        self.w.scan("open")
        first, _ = self._delegate("ext-1", "outsider")
        second, _ = self._delegate("ext-2", "second-outsider")
        left = self._evidence("ext-1", "outsider")
        right = self._evidence("ext-2", "second-outsider")
        self.assertNotEqual(left["digest"], right["digest"])
        self.assertNotEqual(left["evidence"]["component"]["token"],
                            right["evidence"]["component"]["token"])
        # 一名复核人的意见不能代入另一名复核人的授权。
        self.w.rejects("integrity", "second-outsider", "submit-opinion", {
            "id": "cross", "delegation": "ext-2", "evidence": left["digest"],
            "component": left["evidence"]["component"]["token"],
            "path": left["evidence"]["path"], "stance": "confirms", "rationale": "套用他人授权",
        })
        self.w.rejects("permissions", "second-outsider", "delegation-evidence", {"id": "ext-1"})
        self.w.rejects("permissions", "outsider", "delegation-evidence", {"id": "ext-2"})
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM opinions"), 0)

    def test_delegate_requires_enrolled_external_reviewer(self):
        self.w.register()
        self.w.scan("open")
        self.w.run("admin", "add-member", {
            "id": "related", "organization": "review-team", "role": "external",
        })
        scan_row = self.w.run("analyst", "show-scan", {"id": "open"})
        finding = scan_row["findings"][0]["id"]
        self.w.rejects("permissions", "analyst", "delegate-review", {
            "id": "ext-9", "scan": "open", "finding": finding,
            "reviewer": "analyst", "expires": 1400,
        })
        self.w.rejects("independence", "analyst", "delegate-review", {
            "id": "ext-9", "scan": "open", "finding": finding,
            "reviewer": "related", "expires": 1400,
        })
        self.w.rejects("permissions", "analyst", "delegate-review", {
            "id": "ext-9", "scan": "open", "finding": finding,
            "reviewer": "editor", "expires": 1400,
        })
        self.assertEqual(self.w.desk.scalar("SELECT COUNT(*) FROM delegations"), 0)
