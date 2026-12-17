"""Tests for dataset validation, leakage-free preprocessing, ML training, loading, and prediction."""

from ml.dataset.validator import validate_dataset
from ml.preprocessing.pipeline import CybersecurityPreprocessor
from ml.training.trainer import ModelBundle, predict_single_event, train_and_evaluate_model


def test_dataset_validation_report(test_dataset_path, tmp_path):
    report_out = tmp_path / "val_report.json"
    report = validate_dataset(test_dataset_path, save_report_path=report_out)

    assert report["is_valid_for_training"] is True
    assert report["dataset_family"] == "CIC-IDS2017"
    assert report["row_count"] == 300
    assert report["infinite_values_total"] >= 1
    assert report["missing_values_total"] >= 1
    assert report_out.exists()


def test_leakage_free_preprocessing_and_persistence(test_dataset_path, tmp_path):
    prep = CybersecurityPreprocessor(max_features=12, test_size=0.2, random_seed=42)
    res = prep.fit_transform_split(test_dataset_path, save_dir=tmp_path)

    assert res.X_train.shape[0] + res.X_test.shape[0] <= 300
    assert res.X_train.shape[1] == len(res.selected_feature_names) <= 12
    # Target label and leakage columns must never appear in selected features
    assert "Label" not in res.selected_feature_names
    assert "is_synthetic" not in res.selected_feature_names
    assert "airport_zone" not in res.selected_feature_names

    loaded = CybersecurityPreprocessor.load(res.preprocessor_path)
    single_vec = loaded.transform_single({"Destination Port": 80, "Flow Duration": 50000})
    assert single_vec.shape == (1, len(res.selected_feature_names))


def test_ml_training_loading_and_prediction_all_algorithms(test_dataset_path, tmp_path):
    for algo in ("decision_tree", "random_forest", "xgboost"):
        res = train_and_evaluate_model(
            dataset_path=test_dataset_path,
            algorithm=algo,
            save_dir=tmp_path / algo,
            dataset_name="CIC-IDS2017-Test",
            max_features=12,
            random_seed=42,
        )
        m = res["metrics"]
        assert 0.0 <= m["accuracy"] <= 1.0
        assert 0.0 <= m["f1_score"] <= 1.0
        assert 0.0 <= m["false_positive_rate"] <= 1.0
        assert "matrix" in m["confusion_matrix"]

        bundle = ModelBundle.load(res["model_path"])
        prep = CybersecurityPreprocessor.load(res["preprocessor_path"])
        pred = predict_single_event(
            bundle,
            prep,
            {
                "Destination Port": 80,
                "Flow Duration": 5000,
                "Total Fwd Packets": 500,
                "Total Backward Packets": 1,
                "Fwd Packet Length Mean": 70.0,
                "SYN Flag Count": 1,
            },
            include_shap=True,
        )
        assert pred["predicted_class"] in ("BENIGN", "MALICIOUS")
        assert 0.0 <= pred["confidence"] <= 1.0
        assert pred["model_version"] == res["version_tag"]
        assert pred["shap_explanation"] is not None
