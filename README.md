**Author:** Ramchandra K C (S390550)  
**Institution:** Charles Darwin University, Sydney Campus  

# Phishing Website Detection
This project is done by Ramchandra K C from Charles darwin University, Sydney Campus for the Assessment II of PRT565

It implements a machine learning pipeline to detect phishing websites using extracted features from URLs. It includes data preprocessing, feature engineering, model training, and prediction using trained models.

## Project Structure

- `main.py` — Command-line tool for predicting if a URL is phishing or legitimate.
- `feature_extraction.py` — Extracts features from URLs for model input.
- `phishing_detection_full_pipeline.ipynb` — Jupyter notebook with the full pipeline: data cleaning, feature engineering, model training, evaluation, and saving models.
- `decision_tree_model.joblib`, `random_forest_model.joblib`, `logistic_regression_model.joblib` — Trained model files.
- `scaler.joblib` — Fitted scaler for feature normalization.
- `dataset_phishing.csv`, `dataset_phishing_cleaned.csv`, `cleaned_phishing_data.csv` — Raw and cleaned datasets.
- `requirements.txt` — Python dependencies.

## Usage

### 1. Install Dependencies

```sh
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Predict Phishing for a URL

```sh
python main.py <url>
```
Example:
```sh
python main.py https://www.example.com
```

### 3. Train or Retrain Models

Open and run all cells in [`phishing_detection_full_pipeline.ipynb`](phishing_detection_full_pipeline.ipynb) to preprocess data, train models, and save them as `.joblib` files.

## Features

- Extracts over 70 features from URLs (length, special characters, DNS info, etc.).
- Trains and evaluates Logistic Regression, Decision Tree, and Random Forest models.
- Saves trained models and scaler for future predictions.

## Output

- Prints extracted features and prediction for the given URL.
- Model accuracy and evaluation metrics are available in the notebook.

## References

- Dataset: [dataset_phishing.csv](dataset_phishing.csv)
- Feature extraction logic: [`feature_extraction.py`](feature_extraction.py)
- Model training pipeline: [`phishing_detection_full_pipeline.ipynb`](phishing_detection_full_pipeline.ipynb)