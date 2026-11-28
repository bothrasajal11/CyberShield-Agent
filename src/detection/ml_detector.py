
import json
from pathlib import Path

import joblib
import pandas as pd

from src.detection.url_analyzer import extract_url_features


# ==========================================
# MODEL PATHS
# ==========================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

MODEL_PATH = (
    PROJECT_ROOT
    / "artifacts"
    / "phishing_model.joblib"
)

FEATURES_PATH = (
    PROJECT_ROOT
    / "artifacts"
    / "model_features.json"
)


# ==========================================
# LOAD TRAINED MODEL
# ==========================================

model = None
feature_names = None


def load_model():

    global model, feature_names

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained model not found: {MODEL_PATH}"
        )

    if not FEATURES_PATH.exists():
        raise FileNotFoundError(
            f"Feature file not found: {FEATURES_PATH}"
        )

    model = joblib.load(MODEL_PATH)

    with open(
        FEATURES_PATH,
        "r",
        encoding="utf-8"
    ) as file:
        feature_names = json.load(file)

    print("ML phishing model loaded successfully!")


# ==========================================
# PREDICT URL
# ==========================================

def predict_url(url):

    global model, feature_names

    if model is None or feature_names is None:
        load_model()

    # Extract the same features used during training
    features = extract_url_features(url)

    # Convert features into a DataFrame
    input_data = pd.DataFrame([features])

    # Keep exactly the same feature order
    input_data = input_data.reindex(
        columns=feature_names,
        fill_value=0
    )

    input_data = input_data.apply(
        pd.to_numeric,
        errors="coerce"
    ).fillna(0)

    # Predict class
    prediction = int(
        model.predict(input_data)[0]
    )

    # Probability of phishing class
    probabilities = model.predict_proba(
        input_data
    )[0]

    phishing_probability = float(
        probabilities[1]
    )

    legitimate_probability = float(
        probabilities[0]
    )

    if prediction == 1:
        result = "PHISHING"
    else:
        result = "LEGITIMATE"

    return {
        "url": url,
        "prediction": result,
        "phishing_probability": round(
            phishing_probability * 100,
            2
        ),
        "legitimate_probability": round(
            legitimate_probability * 100,
            2
        )
    }


# ==========================================
# TESTING
# ==========================================

if __name__ == "__main__":

    test_url = input(
        "Enter URL for ML prediction: "
    )

    result = predict_url(test_url)

    print("\n========== ML PREDICTION ==========")
    print("URL:", result["url"])
    print("Prediction:", result["prediction"])
    print(
        "Phishing Probability:",
        result["phishing_probability"],
        "%"
    )
    print(
        "Legitimate Probability:",
        result["legitimate_probability"],
        "%"
    )
    print("==================================")
