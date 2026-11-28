
import json
import time
from pathlib import Path

import joblib
import pandas as pd

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    roc_auc_score
)

from src.detection.url_analyzer import extract_url_features


# ==========================================
# 1. PROJECT PATHS
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    PROJECT_ROOT
    / "data"
    / "raw"
    / "phishing_dataset.csv"
)

ARTIFACTS_DIR = PROJECT_ROOT / "artifacts"

MODEL_PATH = ARTIFACTS_DIR / "phishing_model.joblib"

FEATURES_PATH = ARTIFACTS_DIR / "model_features.json"


# ==========================================
# 2. MAIN TRAINING FUNCTION
# ==========================================

def main():

    start_time = time.time()

    print("=" * 50)
    print("CYBERSHIELD PHISHING ML MODEL")
    print("=" * 50)

    # --------------------------------------
    # Load dataset
    # --------------------------------------

    print("\n[1/6] Loading dataset...")

    if not DATASET_PATH.exists():
        print("Dataset file not found!")
        print("Expected location:")
        print(DATASET_PATH)
        return

    df = pd.read_csv(DATASET_PATH)

    print("Dataset shape:", df.shape)

    # --------------------------------------
    # Check required columns
    # --------------------------------------

    if "URL" not in df.columns:
        print("ERROR: URL column is missing.")
        return

    if "label" not in df.columns:
        print("ERROR: label column is missing.")
        return

    # Dataset labels:
    # 1 = legitimate
    # 0 = phishing
    #
    # Our model labels:
    # 0 = legitimate
    # 1 = phishing

    df["phishing_target"] = 1 - df["label"]

    print("\nOriginal label distribution:")
    print(df["label"].value_counts())

    print("\nModel target distribution:")
    print(df["phishing_target"].value_counts())

    # --------------------------------------
    # Extract URL features
    # --------------------------------------

    print("\n[2/6] Extracting URL features...")

    feature_rows = []
    targets = []

    total_rows = len(df)

    for index, row in df.iterrows():

        url = str(row["URL"])

        try:
            features = extract_url_features(url)

            feature_rows.append(features)

            targets.append(
                int(row["phishing_target"])
            )

        except Exception as error:

            print(
                f"Skipping row {index}: {error}"
            )

        if (index + 1) % 25000 == 0:

            print(
                f"Processed {index + 1} "
                f"of {total_rows} URLs"
            )

    # --------------------------------------
    # Create feature matrix
    # --------------------------------------

    print("\n[3/6] Preparing feature matrix...")

    X = pd.DataFrame(feature_rows)

    y = pd.Series(
        targets,
        name="phishing_target"
    )

    X = X.apply(
        pd.to_numeric,
        errors="coerce"
    )

    X = X.fillna(0)

    feature_names = list(X.columns)

    print("Feature matrix:", X.shape)

    print("\nFeatures used:")
    print(feature_names)

    # --------------------------------------
    # Split dataset
    # --------------------------------------

    print("\n[4/6] Splitting dataset...")

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    print("Training records:", len(X_train))
    print("Testing records:", len(X_test))

    # --------------------------------------
    # Train Random Forest
    # --------------------------------------

    print("\n[5/6] Training Random Forest...")

    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    model.fit(X_train, y_train)

    print("Training completed!")

    # --------------------------------------
    # Evaluate model
    # --------------------------------------

    print("\n[6/6] Evaluating model...")

    predictions = model.predict(X_test)

    probabilities = model.predict_proba(
        X_test
    )[:, 1]

    accuracy = accuracy_score(
        y_test,
        predictions
    )

    auc = roc_auc_score(
        y_test,
        probabilities
    )

    print("\n" + "=" * 50)
    print("MODEL EVALUATION RESULTS")
    print("=" * 50)

    print(
        "\nAccuracy:",
        round(accuracy * 100, 2),
        "%"
    )

    print(
        "ROC-AUC:",
        round(auc, 4)
    )

    print("\nClassification Report:")

    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "Legitimate",
                "Phishing"
            ]
        )
    )

    print("\nConfusion Matrix:")

    print(
        confusion_matrix(
            y_test,
            predictions
        )
    )

    # --------------------------------------
    # Save trained model
    # --------------------------------------

    print("\nSaving trained model...")

    ARTIFACTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    joblib.dump(
        model,
        MODEL_PATH
    )

    with open(
        FEATURES_PATH,
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            feature_names,
            file,
            indent=4
        )

    print("\nModel saved at:")
    print(MODEL_PATH)

    print("\nFeature names saved at:")
    print(FEATURES_PATH)

    elapsed = time.time() - start_time

    print(
        "\nTotal training time:",
        round(elapsed, 2),
        "seconds"
    )

    print("\nCyberShield ML training finished!")


# ==========================================
# 3. RUN SCRIPT
# ==========================================

if __name__ == "__main__":
    main()
