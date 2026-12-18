"""Local regression tests. No server, connections or repository model needed."""
import csv
import hashlib
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

from audit import audit_target_evidence
from benchmark.export_dataset import reviewed_label
from ml.dataset import read_dataset
from ml.train_triage import main
from ml.triage import TriageEngine


def sample(**overrides):
    row = dict(target="fixture-a", endpoint="/", probe_type="cors", baseline_status=200,
               probe_status=200, status_delta=0, content_type_cat="other", baseline_body_len=0,
               token_reflected=0, unescaped_char_count=0, acao_reflected=0, acac_true=0,
               location_host_match=0, rule_triggered=1, label="UNLABELED")
    return {**row, **overrides}


class DatasetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.out = self.root / "local.joblib"

    def write(self, rows, name="input.csv"):
        path = self.root / name
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=sample())
            writer.writeheader()
            writer.writerows(rows)
        return path

    def run_cli(self, path, *args):
        with redirect_stdout(io.StringIO()) as stream:
            code = main(["--dataset", str(path), "--out", str(self.out), *args])
        return code, stream.getvalue()

    def test_unlabeled_never_trains_or_replaces_model(self):
        path = self.write([sample(), sample()])
        self.out.write_bytes(b"existing")
        code, output = self.run_cli(path)
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(output)["training"]["eligible_findings"], 0)
        self.assertEqual(self.out.read_bytes(), b"existing")

    def test_check_only(self):
        path = self.write([sample(), sample(), sample(target="fixture-b")])
        code, output = self.run_cli(path, "--check-only")
        self.assertEqual(code, 0)
        stats = json.loads(output)["training"]
        self.assertEqual((stats["unique_records"], stats["repeat_rows"], stats["unique_vectors"]), (2, 1, 1))
        self.assertFalse(self.out.exists())

    def test_no_invented_negatives(self):
        entry = {"endpoint": "/", "rule_or_cwe": "CWE-demo"}
        truth = {"expected_findings": [entry]}
        self.assertEqual(reviewed_label("/x", "demo", "CWE-demo", truth, True), "UNLABELED")
        self.assertEqual(reviewed_label("/", "demo", "CWE-demo", truth, True), "TP")
        truth["expected_negatives"] = [entry]
        self.assertEqual(reviewed_label("/", "demo", "CWE-demo", truth, False), "UNLABELED")

    def test_conflict_and_non_findings(self):
        path = self.write([sample(label="TP"), sample(label="FP"), sample(label="TN", rule_triggered=0)])
        dataset = read_dataset(path)
        self.assertEqual(dataset.counts["conflicts"], 1)
        self.assertEqual(dataset.samples, [])

    def test_invalid_fields(self):
        for kwargs in (dict(baseline_body_len="nan"), dict(status_delta=99), dict(label="bad"),
                       dict(label="FN"), dict(rule_triggered=2), dict(target="")):
            with self.subTest(fields=kwargs), self.assertRaisesRegex(ValueError, "line 2"):
                read_dataset(self.write([sample(**kwargs)]))

    def test_single_class(self):
        data = read_dataset(self.write([sample(label="TP")]))
        self.assertTrue(data.blockers(1))

    def test_overlapping_holdout(self):
        path = self.write([sample(label="TP"), sample(label="FP", endpoint="/b")])
        code, output = self.run_cli(path, "--validation", str(path))
        self.assertEqual(code, 2)
        self.assertIn("share targets", output)
        self.assertFalse(self.out.exists())

    def test_temporary_artifact_round_trip(self):
        # Dummy data exercises serialization only. No accuracy assertions.
        def rows(group, size):
            return [sample(target=group, endpoint=str(i), label="FP" if i % 2 else "TP",
                           baseline_body_len=i) for i in range(size)]
        train = self.write(rows("one", 40))
        validation = self.write(rows("two", 4), "holdout.csv")
        code, output = self.run_cli(train, "--validation", str(validation))
        self.assertEqual(code, 0)
        digest = hashlib.sha256(self.out.read_bytes()).hexdigest()
        self.assertIn(digest, output)
        with patch.dict(os.environ, VULNORA_MODEL_SHA256=digest):
            self.assertEqual(TriageEngine(self.out).state, "ready")
            self.out.write_bytes(b"changed")
            with patch("joblib.load") as load:
                self.assertEqual(TriageEngine(self.out).state, "digest_mismatch")
                load.assert_not_called()


@patch.dict(os.environ, VULNORA_MODEL_SHA256="")
class AdvisoryTests(unittest.TestCase):
    def test_no_automatic_trust(self):
        engine = TriageEngine()
        self.assertEqual(engine.state, "not_configured")
        finding = engine.score_finding({"rule": "open_redirect", "severity": "HIGH"}, {})
        self.assertEqual(finding["triage_status"], "UNSCORED")
        self.assertIsNone(finding["confidence"])

    def test_passive_has_no_fabricated_confidence(self):
        result = TriageEngine().score_finding({"rule": "cookie_example"}, {})
        self.assertEqual(result["triage_status"], "RULE_ONLY")
        self.assertIsNone(result["confidence"])

    def test_no_rounding_before_threshold_and_invalid_scores(self):
        engine = TriageEngine()
        engine.model = Mock()
        for score, status in [(0.54999, "BELOW_THRESHOLD"), (0.55, "SCORED"),
                              (float("nan"), "UNSCORED"), (1.1, "UNSCORED")]:
            engine.model.predict_proba.return_value = [[1-score, score]]
            result = engine.score_finding({"rule": "open_redirect", "severity": "HIGH"}, {})
            self.assertEqual(result["triage_status"], status)
            self.assertEqual(result["severity"], "HIGH")
            if status == "UNSCORED":
                self.assertIsNone(result["confidence"])

    def test_score_does_not_change_verdict(self):
        engine = TriageEngine()
        engine.state = "ready"
        engine.model = Mock()
        engine.model.predict_proba.return_value = [[0.9, 0.1]]
        target = {"routes": [{"status_code": 200, "endpoint": "/"}]}
        finding = {"rule": "open_redirect", "severity": "HIGH"}
        with patch("audit.evaluate_route_evidence", return_value=([finding], [], [], {})), \
                patch("ml.triage.TriageEngine", return_value=engine):
            _, summary, _, _ = audit_target_evidence(target, enable_ml_triage=True)
        self.assertEqual(summary["verdict"], "VULNERABLE")
        self.assertEqual(summary["severity_counts"]["HIGH"], 1)
        self.assertEqual(summary["likely_fp_filtered"], 0)
        self.assertEqual(summary["triage"]["counts"]["BELOW_THRESHOLD"], 1)
