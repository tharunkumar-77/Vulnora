#!/usr/bin/env python3
"""
ml/train_triage.py - Train the machine-learning false positive triage classifier.
CLI: python ml/train_triage.py --dataset datasets/triage_dataset.csv --out ml/triage_model.joblib
"""

import sys
import os
from pathlib import Path

# Ensure project root is in sys.path when running script directly
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

import argparse
from datetime import datetime, timezone
import pandas as pd
import numpy as np
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

from ml.features import FEATURE_COLUMNS, raw_dict_to_vector


def generate_synthetic_samples() -> list[dict]:
    """
    Generate realistic synthetic training samples for active-probe edge cases.
    Returns a list of dicts with raw features and labels (1 for TP, 0 for FP/TN).
    """
    samples = []

    # 1. Reflected XSS
    # True Positives: Unescaped HTML metacharacters reflected in HTML response
    for body_len in [256, 512, 1024, 2048, 4096]:
        for unescaped, status in [(3, 200), (2, 200), (1, 200)]:
            samples.append({
                "probe_type": "reflected_xss",
                "baseline_status": 200,
                "probe_status": status,
                "status_delta": status - 200,
                "content_type_cat": "html",
                "baseline_body_len": body_len,
                "token_reflected": 1,
                "unescaped_char_count": unescaped,
                "acao_reflected": 0,
                "acac_true": 0,
                "location_host_match": 0,
                "label": 1
            })

    # False Positives: Reflected inside JSON, plain text, or properly escaped HTML
    for body_len in [128, 512, 1024, 2048]:
        # JSON API reflection (not HTML context)
        samples.append({
            "probe_type": "reflected_xss",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": "json",
            "baseline_body_len": body_len,
            "token_reflected": 1,
            "unescaped_char_count": 3,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })
        # Plain-text reflection
        samples.append({
            "probe_type": "reflected_xss",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": "text",
            "baseline_body_len": body_len,
            "token_reflected": 1,
            "unescaped_char_count": 2,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })
        # HTML context but properly escaped (0 unescaped chars)
        samples.append({
            "probe_type": "reflected_xss",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": "html",
            "baseline_body_len": body_len,
            "token_reflected": 1,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })
        # No reflection at all
        samples.append({
            "probe_type": "reflected_xss",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": "html",
            "baseline_body_len": body_len,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })

    # 2. Open Redirect
    # True Positives: 30x redirect response pointing to evil host
    for status in [301, 302, 303, 307, 308]:
        for base_status in [200, status]:
            samples.append({
                "probe_type": "open_redirect",
                "baseline_status": base_status,
                "probe_status": status,
                "status_delta": status - base_status,
                "content_type_cat": "other",
                "baseline_body_len": 300,
                "token_reflected": 0,
                "unescaped_char_count": 0,
                "acao_reflected": 0,
                "acac_true": 0,
                "location_host_match": 1,
                "label": 1
            })

    # False Positives: 200 OK with Location header / body reflection, or 302 to local path
    for base_status in [200, 302, 404]:
        # Status 200 with URL in body or header (not an actual HTTP redirect)
        samples.append({
            "probe_type": "open_redirect",
            "baseline_status": base_status,
            "probe_status": 200,
            "status_delta": 200 - base_status,
            "content_type_cat": "html",
            "baseline_body_len": 1500,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 1,
            "label": 0
        })
        # 302 redirecting internally to safe path (no evil host match)
        samples.append({
            "probe_type": "open_redirect",
            "baseline_status": base_status,
            "probe_status": 302,
            "status_delta": 302 - base_status,
            "content_type_cat": "other",
            "baseline_body_len": 200,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })
        # Error responses
        samples.append({
            "probe_type": "open_redirect",
            "baseline_status": base_status,
            "probe_status": 500,
            "status_delta": 500 - base_status,
            "content_type_cat": "other",
            "baseline_body_len": 50,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })

    # 3. CORS Misconfigurations
    # True Positives: Arbitrary origin reflected or wildcard with credentials
    for ct in ["json", "other", "html"]:
        # Reflected origin + credentials
        samples.append({
            "probe_type": "cors",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": ct,
            "baseline_body_len": 450,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 1,
            "acac_true": 1,
            "location_host_match": 0,
            "label": 1
        })
        # Reflected origin without credentials
        samples.append({
            "probe_type": "cors",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": ct,
            "baseline_body_len": 450,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 1,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 1
        })
        # Wildcard origin with credentials
        samples.append({
            "probe_type": "cors",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": ct,
            "baseline_body_len": 450,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 1,
            "location_host_match": 0,
            "label": 1
        })

    # False Positives: No origin reflection, rejected origin (403/400), or harmless same-origin
    for ct in ["json", "other", "html"]:
        samples.append({
            "probe_type": "cors",
            "baseline_status": 200,
            "probe_status": 200,
            "status_delta": 0,
            "content_type_cat": ct,
            "baseline_body_len": 450,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })
        samples.append({
            "probe_type": "cors",
            "baseline_status": 200,
            "probe_status": 403,
            "status_delta": 203,
            "content_type_cat": ct,
            "baseline_body_len": 80,
            "token_reflected": 0,
            "unescaped_char_count": 0,
            "acao_reflected": 0,
            "acac_true": 0,
            "location_host_match": 0,
            "label": 0
        })

    return samples


def main():
    parser = argparse.ArgumentParser(description="Train ML false positive triage model.")
    parser.add_argument("--dataset", default="datasets/triage_dataset.csv", help="Path to input dataset CSV")
    parser.add_argument("--out", default="ml/triage_model.joblib", help="Output path for trained model artifact")
    args = parser.parse_args()

    dataset_path = Path(args.dataset)
    real_samples = []

    if dataset_path.is_file():
        try:
            df = pd.read_csv(dataset_path)
            # Filter to labeled rows: TP -> 1, FP/TN -> 0
            if "label" in df.columns:
                labeled_df = df[df["label"].isin(["TP", "FP", "TN"])].copy()
                for _, row in labeled_df.iterrows():
                    lbl = 1 if row["label"] == "TP" else 0
                    d = dict(row)
                    d["label"] = lbl
                    real_samples.append(d)
        except Exception as e:
            print(f"[-] Warning: Failed to parse {dataset_path}: {e}")

    real_count = len(real_samples)
    synthetic_count = 0
    all_samples = list(real_samples)

    # Check if augmentation/bootstrap is needed (< 40 labeled samples or single class)
    has_both_classes = any(s["label"] == 1 for s in real_samples) and any(s["label"] == 0 for s in real_samples)
    if real_count < 40 or not has_both_classes:
        synthetic_samples = generate_synthetic_samples()
        synthetic_count = len(synthetic_samples)
        all_samples.extend(synthetic_samples)

    print("=" * 60)
    print(" DAST ML False-Positive Triage Training")
    print("=" * 60)
    print(f"[*] Dataset file        : {dataset_path}")
    print(f"[*] Real labeled rows   : {real_count}")
    print(f"[*] Synthetic rows      : {synthetic_count}")
    print(f"[*] Total training rows : {len(all_samples)}")

    # Vectorize samples using shared feature transformation
    X = []
    y = []
    for s in all_samples:
        vec = raw_dict_to_vector(s)
        X.append(vec)
        y.append(int(s["label"]))

    X = np.array(X, dtype=np.float32)
    y = np.array(y, dtype=np.int32)

    pos_count = int(np.sum(y == 1))
    neg_count = int(np.sum(y == 0))
    print(f"[*] Class distribution  : TP={pos_count}, FP/TN={neg_count}")

    # Train / Test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced",
        random_state=42,
        max_depth=6
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    precision = precision_score(y_test, y_pred, zero_division=0)
    recall = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    cm = confusion_matrix(y_test, y_pred)

    print("\nEvaluation Metrics (Test Set):")
    print(f"  • Precision : {precision:.4f}")
    print(f"  • Recall    : {recall:.4f}")
    print(f"  • F1-Score  : {f1:.4f}")
    print("\nConfusion Matrix:")
    print(f"  [[TN={cm[0][0]}, FP={cm[0][1]}],")
    print(f"   [FN={cm[1][0]}, TP={cm[1][1]}]]")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    artifact = {
        "model": clf,
        "feature_columns": FEATURE_COLUMNS,
        "threshold": 0.55,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "metrics": {
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1)
        }
    }
    joblib.dump(artifact, out_path)
    print(f"\n[+] Saved model artifact to: {out_path}")
    print("=" * 60)


if __name__ == "__main__":
    main()
