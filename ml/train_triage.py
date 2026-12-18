"""Audit label quality or evaluate the existing baseline on a separate CSV."""
import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ml.dataset import MIN_TRAIN, read_dataset
from ml.features import FEATURE_COLUMNS, raw_dict_to_vector
from ml.triage import MODEL_PATH, SCHEMA, THRESHOLD


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=Path("datasets/triage_dataset.csv"))
    parser.add_argument("--validation", type=Path, help="Independent, labeled holdout CSV")
    parser.add_argument("--check-only", action="store_true", help="Print a JSON data audit and exit")
    parser.add_argument("--out", type=Path, default=MODEL_PATH)
    args = parser.parse_args(argv)

    try:
        train = read_dataset(args.dataset)
        issues = train.blockers(MIN_TRAIN)
        report = {"training": train.counts, "blockers": issues}
        if args.validation:
            test = read_dataset(args.validation)
            report["validation"] = test.counts
            issues.extend("validation: " + issue for issue in test.blockers(2))
            if train.targets & test.targets:
                issues.append("training and validation share targets")
        else:
            issues.append("independent --validation CSV required")
    except (OSError, csv.Error, ValueError) as exc:
        parser.error(str(exc))

    print(json.dumps(report, indent=2))
    if args.check_only:
        return 0
    if issues:
        return 2
    if args.out.resolve() in {args.dataset.resolve(), args.validation.resolve()}:
        parser.error("output must not overwrite a dataset")

    import joblib
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

    def arrays(dataset):
        return ([raw_dict_to_vector(row) for row in dataset.samples],
                [int(row["label"] == "TP") for row in dataset.samples])

    X_train, y_train = arrays(train)
    X_test, y_test = arrays(test)
    clf = RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced",
        random_state=42,
        max_depth=6
    )
    clf.fit(X_train, y_train)

    predicted = clf.predict_proba(X_test)[:, list(clf.classes_).index(1)] >= THRESHOLD
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_test, predicted, average="binary", zero_division=0
    )
    metrics = {
        "precision": float(precision), "recall": float(recall), "f1": float(f1),
        "confusion_matrix": confusion_matrix(y_test, predicted, labels=[0, 1]).tolist(),
    }
    artifact = {
        "model": clf, "schema": SCHEMA, "feature_columns": FEATURE_COLUMNS,
        "threshold": THRESHOLD, "trained_at": datetime.now(timezone.utc).isoformat(),
        "metrics": metrics, "data_audit": report,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, args.out)
    digest = hashlib.sha256(args.out.read_bytes()).hexdigest()
    print(json.dumps({"holdout_metrics": metrics, "sha256": digest}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
