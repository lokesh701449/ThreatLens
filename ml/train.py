"""Train and evaluate the NSL-KDD Random Forest pipeline, then save artifacts."""

import json
import platform
import time
from pathlib import Path

import joblib
import matplotlib
import numpy as np
import pandas as pd
import sklearn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    ConfusionMatrixDisplay,
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

# Use a non-interactive backend so plots save cleanly without a GUI window.
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from ml.schema import CATEGORICAL, CLASSES, NUMERIC, load_dataset  # noqa: E402

RANDOM_STATE = 42
TRAIN_FILE = Path("data/KDDTrain+.txt")
TEST_FILE = Path("data/KDDTest+.txt")
ARTIFACTS_DIR = Path("ml/artifacts")


def build_pipeline() -> Pipeline:
    """Create a scikit-learn Pipeline: OneHotEncoder + passthrough + RandomForest."""
    preprocessor = ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
            ("num", "passthrough", NUMERIC),
        ]
    )
    classifier = RandomForestClassifier(
        n_estimators=150,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    return Pipeline(
        steps=[
            ("preprocessor", preprocessor),
            ("classifier", classifier),
        ]
    )


def compute_binary_metrics(y_true: pd.Series, y_pred: np.ndarray) -> dict[str, float]:
    """Compute binary attack-vs-normal metrics (positive = any attack)."""
    y_true_bin = (y_true != "Normal").astype(int)
    y_pred_bin = (pd.Series(y_pred) != "Normal").astype(int)

    acc = float(accuracy_score(y_true_bin, y_pred_bin))
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, average="binary", pos_label=1, zero_division=0
    )

    # Confusion matrix in binary form: [[TN, FP], [FN, TP]]
    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    return {
        "accuracy": round(acc, 6),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "false_positive_rate": round(fpr, 6),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
    }


def measure_single_row_latency_ms(
    pipeline: Pipeline, X_sample: pd.DataFrame, n_rows: int = 500
) -> float:
    """Measure average per-record predict_proba latency in milliseconds."""
    sample = X_sample.iloc[: min(n_rows, len(X_sample))]
    start = time.perf_counter()
    for i in range(len(sample)):
        pipeline.predict_proba(sample.iloc[i : i + 1])
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return round(elapsed_ms / len(sample), 4)


def save_confusion_matrix_plot(cm: np.ndarray, output_path: Path) -> None:
    """Save the 5-class confusion matrix figure."""
    fig, ax = plt.subplots(figsize=(8, 6))
    disp = ConfusionMatrixDisplay(confusion_matrix=cm, display_labels=CLASSES)
    disp.plot(ax=ax, cmap="Blues", values_format="d", colorbar=True)
    ax.set_title("ThreatLens NSL-KDD Test Set Confusion Matrix")
    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def save_feature_importance_plot(
    pipeline: Pipeline, output_path: Path, top_n: int = 15
) -> None:
    """Save a horizontal bar chart of the top N most important features."""
    preprocessor = pipeline.named_steps["preprocessor"]
    classifier = pipeline.named_steps["classifier"]

    feature_names = preprocessor.get_feature_names_out()
    importances = classifier.feature_importances_

    top_idx = np.argsort(importances)[-top_n:]
    top_names = [
        name.replace("cat__", "").replace("num__", "") for name in feature_names[top_idx]
    ]
    top_scores = importances[top_idx]

    fig, ax = plt.subplots(figsize=(9, 6))
    ax.barh(top_names, top_scores)
    ax.set_xlabel("Feature Importance")
    ax.set_title(f"Top {top_n} Random Forest Features")
    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def main() -> None:
    """Load data, split 90/10, train pipeline, evaluate on KDDTest+, and save artifacts."""
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading datasets...")
    X_full_train, y_full_train = load_dataset(TRAIN_FILE)
    X_test, y_test = load_dataset(TEST_FILE)

    # Hold out 10% stratified validation set from training data; never tune on KDDTest+.
    X_train, X_val, y_train, y_val = train_test_split(
        X_full_train,
        y_full_train,
        test_size=0.10,
        stratify=y_full_train,
        random_state=RANDOM_STATE,
    )

    print(
        f"Dataset sizes -> train: {len(X_train):,}, "
        f"val: {len(X_val):,}, test: {len(X_test):,}"
    )

    pipeline = build_pipeline()
    print("Training Random Forest pipeline...")
    t0 = time.perf_counter()
    pipeline.fit(X_train, y_train)
    train_seconds = round(time.perf_counter() - t0, 2)
    print(f"Training completed in {train_seconds:.2f}s")

    # Validation metrics (internal check only, never tuned on KDDTest+).
    y_val_pred = pipeline.predict(X_val)
    val_acc = round(float(accuracy_score(y_val, y_val_pred)), 6)
    val_binary = compute_binary_metrics(y_val, y_val_pred)

    # Final evaluation on KDDTest+.
    t_batch = time.perf_counter()
    y_test_pred = pipeline.predict(X_test)
    batch_ms_per_row = round(
        ((time.perf_counter() - t_batch) * 1000.0) / len(X_test), 4
    )

    test_acc = round(float(accuracy_score(y_test, y_test_pred)), 6)
    test_binary = compute_binary_metrics(y_test, y_test_pred)
    cm = confusion_matrix(y_test, y_test_pred, labels=CLASSES)

    report = classification_report(
        y_test, y_test_pred, labels=CLASSES, output_dict=True, zero_division=0
    )
    per_class = {
        cls: {
            "precision": round(float(report[cls]["precision"]), 6),
            "recall": round(float(report[cls]["recall"]), 6),
            "f1": round(float(report[cls]["f1-score"]), 6),
            "support": int(report[cls]["support"]),
        }
        for cls in CLASSES
    }

    single_row_latency_ms = measure_single_row_latency_ms(pipeline, X_test, n_rows=500)

    metrics = {
        "dataset_sizes": {
            "full_train": int(len(X_full_train)),
            "train": int(len(X_train)),
            "validation": int(len(X_val)),
            "test": int(len(X_test)),
        },
        "validation": {
            "accuracy_5class": val_acc,
            "binary": val_binary,
        },
        "test_5class_accuracy": test_acc,
        "per_class": per_class,
        "test_binary": test_binary,
        "false_positive_rate": test_binary["false_positive_rate"],
        "confusion_matrix": {
            "labels": CLASSES,
            "matrix": cm.tolist(),
        },
        "latency_ms": {
            "avg_single_record_ms": single_row_latency_ms,
            "batch_per_record_ms": batch_ms_per_row,
        },
        "training_seconds": train_seconds,
        "library_versions": {
            "python": platform.python_version(),
            "scikit-learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
            "joblib": joblib.__version__,
        },
    }

    model_path = ARTIFACTS_DIR / "model.joblib"
    metrics_path = ARTIFACTS_DIR / "metrics.json"
    cm_path = ARTIFACTS_DIR / "confusion_matrix.png"
    fi_path = ARTIFACTS_DIR / "feature_importance.png"

    joblib.dump(pipeline, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    save_confusion_matrix_plot(cm, cm_path)
    save_feature_importance_plot(pipeline, fi_path, top_n=15)

    # Print readable terminal summary.
    print("\n=== Validation (10% stratified split) ===")
    print(
        f"5-class accuracy: {val_acc:.4f} | "
        f"Binary recall: {val_binary['recall']:.4f} | "
        f"Binary precision: {val_binary['precision']:.4f} | "
        f"FPR: {val_binary['false_positive_rate']:.4f}"
    )

    print("\n=== Test Evaluation (KDDTest+) ===")
    print(f"5-class accuracy:   {test_acc:.4f}")
    print(f"Binary accuracy:    {test_binary['accuracy']:.4f}")
    print(f"Binary precision:   {test_binary['precision']:.4f}")
    print(f"Binary recall:      {test_binary['recall']:.4f}")
    print(f"Binary F1:          {test_binary['f1']:.4f}")
    print(f"False positive rate:{test_binary['false_positive_rate']:.4f}")
    print(
        f"Avg latency/record: {single_row_latency_ms:.4f} ms (single-row), "
        f"{batch_ms_per_row:.4f} ms (batch)"
    )

    print("\nPer-class metrics (KDDTest+):")
    print(f"{'Class':<8} {'Precision':>10} {'Recall':>10} {'F1':>10} {'Support':>10}")
    for cls in CLASSES:
        m = per_class[cls]
        print(
            f"{cls:<8} {m['precision']:>10.4f} {m['recall']:>10.4f} "
            f"{m['f1']:>10.4f} {m['support']:>10d}"
        )

    print("\nSaved artifacts in ml/artifacts/:")
    for p in (model_path, metrics_path, cm_path, fi_path):
        print(f"  - {p}")


if __name__ == "__main__":
    main()
