# use the trained model to predict on new data
import sys
import pandas as pd
import numpy as np
import joblib
import feature_extraction

def load_model(model_path):
    """Load a trained model from a file."""
    return joblib.load(model_path)

def predict(model, data):
    """Make predictions using the trained model."""
    return model.predict(data)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python main.py <url>")
        sys.exit(1)

    url = sys.argv[1]
    print(f"URL: {url}")
    # url = "https://www.youtube.com/watch?v=_AbFXuGDRTs"

    # Extract features
    features_dict = feature_extraction.extract_features(url)
    # Remove 'url' key if present
    if 'url' in features_dict:
        features_dict.pop('url')

    # Convert to DataFrame for scaler/model
    X = pd.DataFrame([features_dict])
    # print the features
    
    print("Feature values as array:")
    print(X.values[0].tolist())

    # Try to load scaler
    try:
        scaler = joblib.load('scaler.joblib')
        X_scaled = pd.DataFrame(scaler.transform(X), columns=X.columns)
        print("Features scaled using saved scaler.")
    except Exception as e:
        print("Warning: scaler.joblib not found or failed to load. Proceeding without scaling.")
        X_scaled = X.values

    # Load models
    models = {
        'Decision Tree': 'decision_tree_model.joblib',
        'Random Forest': 'random_forest_model.joblib',
        'Logistic Regression': 'logistic_regression_model.joblib',
    }

    for name, path in models.items():
        try:
            model = load_model(path)
            pred = predict(model, X_scaled)
            print(f"{name} prediction: {pred[0]}")
        except Exception as e:
            print(f"{name} failed: {e}")