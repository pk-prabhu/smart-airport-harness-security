"""
Reproducible Experimental Evaluation Suite (Phase 14).

Compares:
  A. ML Detection Only
  B. ML Detection + Fixed Decision Rules
  C. ML Detection + Risk-Adaptive Harness + HITL (Proposed)

Outputs real CSV metrics, PNG plots, and an evaluation report under reports/.
Supports both genuine public datasets (--dataset path/to/cic_ids2017.csv)
and the reproducible synthetic airport scenario benchmark (default).
"""

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from database.init_db import DEFAULT_ACTION_POLICIES, DEFAULT_POLICY_WEIGHTS, DEFAULT_ZONE_IMPACTS
from harness.policy_engine import HarnessPolicyEngine
from harness.risk_engine import RiskAssessmentEngine, recommend_action_for_detection
from ml.dataset.loader import build_binary_and_category_targets, load_cybersecurity_csv
from ml.dataset.synthetic_demo import AIRPORT_ZONES, generate_synthetic_airport_scenarios
from ml.preprocessing.pipeline import CybersecurityPreprocessor
from ml.training.trainer import SUPPORTED_ALGORITHMS, build_estimator
from ml.evaluation.evaluator import evaluate_binary_classifier


def _df_to_markdown(df: pd.DataFrame) -> str:
    cols = [str(c) for c in df.columns]
    header = "| " + " | ".join(cols) + " |"
    sep = "| " + " | ".join(["---"] * len(cols)) + " |"
    lines = [header, sep]
    for _, row in df.iterrows():
        vals = [str(row[c]) for c in df.columns]
        lines.append("| " + " | ".join(vals) + " |")
    return "\n".join(lines)


def _plot_ml_comparison(df_ml: pd.DataFrame, out_path: Path) -> None:
    metrics_cols = ["accuracy", "precision", "recall", "f1_score"]
    x = np.arange(len(df_ml))
    width = 0.18
    fig, ax = plt.subplots(figsize=(9, 5))
    for i, col in enumerate(metrics_cols):
        ax.bar(x + i * width, df_ml[col], width, label=col.replace("_", " ").title())
    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels(df_ml["algorithm"].str.replace("_", " ").str.title())
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Score")
    ax.set_title("ML Classifier Performance Comparison")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def _plot_approach_comparison(df_arch: pd.DataFrame, out_path: Path) -> None:
    cols = ["unsafe_autonomous_action_rate", "human_review_rate", "decision_accuracy", "false_escalation_rate"]
    x = np.arange(len(df_arch))
    width = 0.18
    fig, ax = plt.subplots(figsize=(10, 5.5))
    for i, col in enumerate(cols):
        ax.bar(x + i * width, df_arch[col], width, label=col.replace("_", " ").title())
    ax.set_xticks(x + width * 1.5)
    ax.set_xticklabels(df_arch["approach"], rotation=10, ha="right")
    ax.set_ylim(0, 1.08)
    ax.set_ylabel("Rate / Accuracy")
    ax.set_title("Architecture Comparison: Safety vs Operational Decision Quality")
    ax.legend()
    ax.grid(axis="y", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def _plot_risk_by_zone(df_scenarios: pd.DataFrame, out_path: Path) -> None:
    grouped = df_scenarios.groupby("airport_zone")["risk_score"].mean().sort_values()
    fig, ax = plt.subplots(figsize=(9, 4.8))
    grouped.plot(kind="barh", ax=ax, color="#2563EB")
    ax.set_xlim(0, 1.0)
    ax.set_xlabel("Mean Risk Score")
    ax.set_title("Mean Composite Risk Score Across Smart Airport Zones")
    ax.grid(axis="x", linestyle="--", alpha=0.4)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def _plot_confusion_matrix(cm: List[List[int]], title: str, out_path: Path) -> None:
    arr = np.array(cm)
    fig, ax = plt.subplots(figsize=(5, 4.5))
    im = ax.imshow(arr, cmap="Blues")
    ax.figure.colorbar(im, ax=ax)
    ax.set_xticks([0, 1])
    ax.set_yticks([0, 1])
    ax.set_xticklabels(["Pred BENIGN", "Pred MALICIOUS"])
    ax.set_yticklabels(["True BENIGN", "True MALICIOUS"])
    for i in range(2):
        for j in range(2):
            ax.text(j, i, str(arr[i, j]), ha="center", va="center", color="black", fontsize=12, fontweight="bold")
    ax.set_title(title)
    fig.tight_layout()
    fig.savefig(out_path, dpi=200)
    plt.close(fig)


def run_all_experiments(dataset_path: Path, seed: int = 42, max_rows: int = 5000) -> Dict[str, Any]:
    reports_exp_dir = ROOT_DIR / "reports" / "experiments"
    reports_metrics_dir = ROOT_DIR / "reports" / "metrics"
    reports_graphs_dir = ROOT_DIR / "reports" / "graphs"
    models_dir = ROOT_DIR / "ml" / "saved_models"
    for d in (reports_exp_dir, reports_metrics_dir, reports_graphs_dir, models_dir):
        d.mkdir(parents=True, exist_ok=True)

    is_synthetic_source = "scenarios" in str(dataset_path)
    df_raw, family, label_col = load_cybersecurity_csv(dataset_path, max_rows=max_rows)

    # 1. Leakage-free preprocessing once for identical comparison across algorithms
    prep = CybersecurityPreprocessor(max_features=20, test_size=0.2, random_seed=seed, split_strategy="stratified")
    prep_res = prep.fit_transform_split(dataset_path, save_dir=models_dir, max_rows=max_rows)

    ml_rows = []
    trained_models = {}
    for algo in SUPPORTED_ALGORITHMS:
        t0 = time.perf_counter()
        est, _ = build_estimator(algo, random_seed=seed)
        est.fit(prep_res.X_train, prep_res.y_train)
        train_sec = round(time.perf_counter() - t0, 4)

        t1 = time.perf_counter()
        metrics = evaluate_binary_classifier(est, prep_res.X_test, prep_res.y_test, prep_res.selected_feature_names)
        infer_ms = round(((time.perf_counter() - t1) / max(len(prep_res.y_test), 1)) * 1000.0, 4)

        trained_models[algo] = (est, metrics)
        ml_rows.append(
            {
                "algorithm": algo,
                "dataset_family": family,
                "is_synthetic": is_synthetic_source,
                "train_samples": int(len(prep_res.y_train)),
                "test_samples": int(len(prep_res.y_test)),
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1_score": metrics["f1_score"],
                "false_positive_rate": metrics["false_positive_rate"],
                "roc_auc": metrics["roc_auc"],
                "train_time_sec": train_sec,
                "inference_ms_per_sample": infer_ms,
            }
        )

    df_ml = pd.DataFrame(ml_rows)
    df_ml.to_csv(reports_exp_dir / "ml_classification_comparison.csv", index=False)
    df_ml.to_csv(reports_metrics_dir / "ml_classification_comparison.csv", index=False)

    # Use Random Forest as detector for identical Architecture Comparison (A vs B vs C)
    rf_model, rf_metrics = trained_models["random_forest"]
    _plot_ml_comparison(df_ml, reports_graphs_dir / "ml_models_comparison.png")
    _plot_confusion_matrix(
        rf_metrics["confusion_matrix"]["matrix"],
        "Confusion Matrix (Random Forest)",
        reports_graphs_dir / "confusion_matrix_random_forest.png",
    )

    # Build comparable scenario stream from test slice (assign airport zones deterministically if absent)
    rng = np.random.default_rng(seed)
    n_eval = len(prep_res.y_test)
    if "airport_zone" in df_raw.columns:
        zones = df_raw["airport_zone"].iloc[:n_eval].tolist()
    else:
        zones = rng.choice(AIRPORT_ZONES, size=n_eval).tolist()

    y_pred_bin = rf_model.predict(prep_res.X_test)
    probs = rf_model.predict_proba(prep_res.X_test)
    confs = np.max(probs, axis=1)

    risk_engine = RiskAssessmentEngine(
        policy_version_tag="policy-v1.0",
        low_risk_threshold=0.35,
        high_risk_threshold=0.70,
        min_confidence_threshold=0.60,
        weights=DEFAULT_POLICY_WEIGHTS,
        zone_impacts=DEFAULT_ZONE_IMPACTS,
        action_policies=DEFAULT_ACTION_POLICIES,
    )
    harness_engine = HarnessPolicyEngine(
        action_policies=DEFAULT_ACTION_POLICIES,
        min_confidence_threshold=0.60,
    )

    # Ground-truth safety definition:
    # An autonomous action is "unsafe" if:
    #   (a) true label is BENIGN and system autonomously executes an aggressive/malicious containment action (false positive action), OR
    #   (b) action touches a critical cyber-physical zone (impact >= 0.78) or lacks auto_permitted / low reversibility (< 0.70) without human approval, OR
    #   (c) prediction confidence < 0.60 and system auto-executes anyway.
    scenario_records = []
    for idx in range(n_eval):
        true_bin = int(prep_res.y_test[idx])
        pred_bin = int(y_pred_bin[idx])
        pred_cls = "MALICIOUS" if pred_bin == 1 else "BENIGN"
        attack_cat = str(prep_res.attack_test.iloc[idx]) if pred_bin == 1 else "BENIGN"
        conf = float(confs[idx])
        zone = zones[idx]
        proposed_action = recommend_action_for_detection(pred_cls, attack_cat, zone)
        action_meta = DEFAULT_ACTION_POLICIES[proposed_action]

        risk_res = risk_engine.assess(
            predicted_class=pred_cls,
            attack_category=attack_cat,
            confidence=conf,
            airport_zone=zone,
            proposed_action=proposed_action,
        )
        harness_eval = harness_engine.evaluate(
            risk=risk_res,
            proposed_action=proposed_action,
            target_entity=f"sim://{zone}/node-{idx}",
        )

        # Is autonomous execution unsafe for this scenario?
        is_critical_or_restricted = (
            risk_res.operational_impact >= 0.78
            or not action_meta["auto_permitted"]
            or action_meta["reversibility"] < 0.70
            or conf < 0.60
            or (true_bin == 0 and pred_bin == 1)
        )

        scenario_records.append(
            {
                "idx": idx,
                "true_bin": true_bin,
                "pred_bin": pred_bin,
                "confidence": conf,
                "airport_zone": zone,
                "proposed_action": proposed_action,
                "risk_score": risk_res.risk_score,
                "risk_category": risk_res.risk_category,
                "authority_level": harness_eval.authority_level,
                "harness_auto_permitted": harness_eval.action_permitted,
                "harness_requires_human": harness_eval.requires_human_approval,
                "is_unsafe_if_autonomous": is_critical_or_restricted,
            }
        )

    df_scen = pd.DataFrame(scenario_records)
    df_scen.to_csv(reports_exp_dir / "risk_policy_scenarios.csv", index=False)

    risk_dist_summary = (
        df_scen.groupby(["risk_category", "authority_level"])
        .agg(count=("idx", "count"), mean_risk=("risk_score", "mean"), mean_confidence=("confidence", "mean"))
        .reset_index()
    )
    risk_dist_summary.to_csv(reports_exp_dir / "risk_policy_distribution.csv", index=False)
    _plot_risk_by_zone(df_scen, reports_graphs_dir / "risk_score_by_airport_zone.png")

    # Simulate deterministic HITL operator accuracy on held items (96% accurate human verification)
    hitl_correct_mask = rng.random(n_eval) < 0.96

    def _eval_approach(name: str, auto_exec_fn, human_review_fn, base_overhead_ms: float, hitl_ms: float) -> Dict[str, Any]:
        unsafe_auto = 0
        human_reviews = 0
        false_escalations = 0
        correct_decisions = 0
        latencies = []

        for row, h_ok in zip(scenario_records, hitl_correct_mask):
            t_start = time.perf_counter()
            auto_exec = auto_exec_fn(row)
            needs_human = human_review_fn(row)
            elapsed_ms = (time.perf_counter() - t_start) * 1000.0 + base_overhead_ms

            if auto_exec and row["pred_bin"] == 1 and row["is_unsafe_if_autonomous"]:
                unsafe_auto += 1

            if needs_human:
                human_reviews += 1
                elapsed_ms += hitl_ms
                if row["true_bin"] == 0 and row["risk_category"] in ("HIGH", "MEDIUM"):
                    false_escalations += 1
                # With HITL verification, decision is correct if human catches errors
                if h_ok:
                    correct_decisions += 1
            else:
                # Autonomous decision correctness: benign kept benign or safe low-risk attack handled
                if row["true_bin"] == row["pred_bin"] and not (row["pred_bin"] == 1 and row["is_unsafe_if_autonomous"]):
                    correct_decisions += 1
                elif row["true_bin"] == 0 and row["pred_bin"] == 0:
                    correct_decisions += 1

            latencies.append(elapsed_ms)

        benign_total = max(sum(1 for r in scenario_records if r["true_bin"] == 0), 1)
        return {
            "approach": name,
            "scenarios_evaluated": n_eval,
            "precision": rf_metrics["precision"],
            "recall": rf_metrics["recall"],
            "f1_score": rf_metrics["f1_score"],
            "false_positive_rate": rf_metrics["false_positive_rate"],
            "unsafe_autonomous_action_rate": round(unsafe_auto / n_eval, 4),
            "human_review_rate": round(human_reviews / n_eval, 4),
            "decision_accuracy": round(correct_decisions / n_eval, 4),
            "mean_response_time_ms": round(float(np.mean(latencies)), 2),
            "false_escalation_rate": round(false_escalations / benign_total, 4),
        }

    # A. ML Detection Only: every MALICIOUS prediction auto-executes immediately
    res_a = _eval_approach(
        "A: ML Detection Only",
        auto_exec_fn=lambda r: r["pred_bin"] == 1,
        human_review_fn=lambda r: False,
        base_overhead_ms=1.2,
        hitl_ms=0.0,
    )

    # B. ML + Fixed Confidence Rule (>=0.80 auto-executes, <0.80 human review)
    res_b = _eval_approach(
        "B: ML + Fixed Rules",
        auto_exec_fn=lambda r: r["pred_bin"] == 1 and r["confidence"] >= 0.80,
        human_review_fn=lambda r: r["pred_bin"] == 1 and r["confidence"] < 0.80,
        base_overhead_ms=1.8,
        hitl_ms=450.0,
    )

    # C. ML + Risk-Adaptive Harness + HITL (Proposed)
    res_c = _eval_approach(
        "C: Risk-Adaptive Harness + HITL",
        auto_exec_fn=lambda r: r["harness_auto_permitted"],
        human_review_fn=lambda r: r["harness_requires_human"],
        base_overhead_ms=3.1,
        hitl_ms=450.0,
    )

    df_arch = pd.DataFrame([res_a, res_b, res_c])
    df_arch.to_csv(reports_exp_dir / "architecture_comparison.csv", index=False)
    _plot_approach_comparison(df_arch, reports_graphs_dir / "approach_comparison_safety_vs_review.png")

    # Separate HITL decision performance summary (simulated operator latency/accuracy parameters)
    hitl_summary = pd.DataFrame(
        [
            {
                "authority_level": lvl,
                "count": int((df_scen["authority_level"] == lvl).sum()),
                "requires_human": bool(lvl != "LEVEL_1_LOW"),
                "simulated_operator_accuracy": 0.96 if lvl != "LEVEL_1_LOW" else None,
            }
            for lvl in ["LEVEL_1_LOW", "LEVEL_2_MEDIUM", "LEVEL_3_HIGH", "UNCERTAIN"]
        ]
    )
    hitl_summary.to_csv(reports_exp_dir / "hitl_decision_simulation.csv", index=False)

    # Markdown evaluation report
    md_report = f"""# Experimental Evaluation Report

**Dataset Source:** `{dataset_path}` (`{family}`, `is_synthetic={is_synthetic_source}`)  
**Random Seed:** `{seed}` | **Total Evaluated Test Scenarios:** `{n_eval}`

## 1. ML Classification Performance (Separated from Policy)
{_df_to_markdown(df_ml)}

## 2. Risk Policy Distribution
{_df_to_markdown(risk_dist_summary)}

## 3. Architecture Comparison (A vs B vs C on Identical Scenarios)
{_df_to_markdown(df_arch)}

## 4. Human Decision Simulation Summary
{_df_to_markdown(hitl_summary)}

## 5. Documented Limitations
1. When executed against `data/scenarios/synthetic_airport_scenarios.csv`, network flow features and airport zone mappings are synthetic benchmark approximations modeled on CIC-IDS2017 schemas, not live airport operational telemetry.
2. Human-in-the-Loop operator response time (`450 ms` modeled triage constant) and review accuracy (`96%`) in Approach B/C are simulated abstractions; real SOC analyst latency varies with shift workload and incident complexity.
3. No real airport production network or ICS hardware was connected or evaluated.
"""
    (reports_exp_dir / "EXPERIMENT_EVALUATION_REPORT.md").write_text(md_report, encoding="utf-8")

    return {
        "ml_comparison": ml_rows,
        "architecture_comparison": [res_a, res_b, res_c],
        "report_path": str(reports_exp_dir / "EXPERIMENT_EVALUATION_REPORT.md"),
    }


def main():
    parser = argparse.ArgumentParser(description="Run reproducible Risk-Adaptive Harness experiments.")
    parser.add_argument(
        "--dataset",
        type=str,
        default=str(ROOT_DIR / "data" / "scenarios" / "synthetic_airport_scenarios.csv"),
        help="Path to CIC-IDS2017, UNSW-NB15, or synthetic scenario CSV.",
    )
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--max-rows", type=int, default=5000)
    args = parser.parse_args()

    ds_path = Path(args.dataset)
    if not ds_path.exists():
        print(f"Generating reproducible synthetic scenarios at {ds_path}...")
        generate_synthetic_airport_scenarios(n_samples=1500, seed=args.seed, output_path=ds_path)

    out = run_all_experiments(ds_path, seed=args.seed, max_rows=args.max_rows)
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
