"""Offline checks for the exported CSV. Never infer labels from scanner output."""
import csv
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ml.features import raw_dict_to_vector

FLAGS = ("token_reflected", "acao_reflected", "acac_true", "location_host_match", "rule_triggered")
NUMBERS = ("baseline_status", "probe_status", "status_delta", "baseline_body_len", "unescaped_char_count")
REQUIRED = {"target", "endpoint", "probe_type", "content_type_cat", "label", *NUMBERS, *FLAGS}
LABELS = ("TP", "FP", "TN", "FN", "UNLABELED")
MIN_TRAIN = 40  # Retain the old bootstrap boundary, but never invent missing examples.


def normalize(row):
    if None in row or any(not (row[key] or "").strip() for key in REQUIRED):
        raise ValueError("missing value or extra CSV field")
    data = {key: row[key].strip() for key in REQUIRED}
    data["label"] = data["label"].upper()
    if data["label"] not in LABELS:
        raise ValueError("unknown label")
    if data["probe_type"] not in {"cors", "open_redirect", "reflected_xss"}:
        raise ValueError("unknown probe_type")
    if data["content_type_cat"] not in {"html", "json", "text", "other"}:
        raise ValueError("unknown content_type_cat")
    for key in (*NUMBERS, *FLAGS):
        try:
            data[key] = int(data[key])
        except ValueError:
            raise ValueError(f"expected integer in {key}") from None
    if any(data[k] not in (0, 1) for k in FLAGS):
        raise ValueError("expected binary flag")
    if min(data["baseline_body_len"], data["unescaped_char_count"]) < 0:
        raise ValueError("negative length or count")
    base, probe = data["baseline_status"], data["probe_status"]
    if not (100 <= base <= 599 and 100 <= probe <= 599 and data["status_delta"] == probe - base):
        raise ValueError("invalid status or inconsistent delta")
    if data["label"] != "UNLABELED" and bool(data["rule_triggered"]) != (data["label"] in {"TP", "FP"}):
        raise ValueError("label contradicts rule_triggered")
    if max(data["unescaped_char_count"], data["baseline_body_len"]) > 2**63 - 1:
        raise ValueError("length or count exceeds supported range")
    return data


@dataclass
class Dataset:
    counts: dict
    samples: list

    def blockers(self, minimum):
        issues = []
        if self.counts["conflicts"]:
            issues.append("conflicting labels for identical records")
        if len(self.samples) < minimum:
            issues.append(f"need {minimum} distinct labeled findings, got {len(self.samples)}")
        if {r["label"] for r in self.samples} != {"TP", "FP"}:
            issues.append("both TP and FP labels are required")
        return issues

    @property
    def targets(self):
        return {row["target"].casefold().rstrip("/") for row in self.samples}


def read_dataset(path: Path) -> Dataset:
    labels = Counter()
    targets, vectors, conflicts = set(), set(), set()
    unique = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream, strict=True)
        fields = reader.fieldnames or []
        if len(set(fields)) != len(fields) or not REQUIRED.issubset(fields):
            raise ValueError("duplicate or missing CSV columns")
        for item in reader:
            try:
                row = normalize(item)
            except ValueError as exc:
                raise ValueError(f"line {reader.line_num}: {exc}") from exc
            labels[row["label"]] += 1
            targets.add(row["target"])
            vector = tuple(raw_dict_to_vector(row))
            vectors.add(vector)
            key = (row["target"], row["endpoint"], vector, row["rule_triggered"])
            previous = unique.get(key)
            if previous is None or previous["label"] == "UNLABELED":
                unique[key] = row
            elif row["label"] not in {"UNLABELED", previous["label"]}:
                conflicts.add(key)

    samples = [row for key, row in unique.items()
               if key not in conflicts and row["label"] in {"TP", "FP"}]
    counts = {
        "rows": labels.total(), "targets": len(targets), "unique_records": len(unique),
        "repeat_rows": labels.total() - len(unique), "unique_vectors": len(vectors),
        "labels": {label: labels[label] for label in LABELS},
        "eligible_findings": len(samples), "conflicts": len(conflicts),
    }
    return Dataset(counts, samples)
