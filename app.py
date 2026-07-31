from flask import Flask, render_template, request
import joblib
import pandas as pd
from urllib.parse import urlparse
import re
import math
from collections import Counter
import shap
import numpy as np

app = Flask(__name__)

# ----------------------------
# Load Model & Feature Names
# ----------------------------
model = joblib.load("models/phishing_rf_model.joblib")
feature_names = joblib.load("models/feature_names.joblib")
explainer = shap.TreeExplainer(model)

# ----------------------------
# Feature Extraction Functions
# ----------------------------
def url_entropy(url):
    counter = Counter(url)
    length = len(url)

    entropy = 0
    for count in counter.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def extract_features(url):
    parsed = urlparse(url)

    features = {}

    # Basic Features
    features["url_length"] = len(url)
    features["domain_length"] = len(parsed.netloc)
    features["path_length"] = len(parsed.path)

    features["num_dots"] = url.count(".")
    features["num_hyphens"] = url.count("-")
    features["num_underscores"] = url.count("_")
    features["num_slashes"] = url.count("/")
    features["num_digits"] = sum(c.isdigit() for c in url)

    # Special Characters
    features["num_at"] = url.count("@")
    features["num_question"] = url.count("?")
    features["num_equal"] = url.count("=")
    features["num_ampersand"] = url.count("&")
    features["num_percent"] = url.count("%")

    # Security
    features["has_https"] = 1 if parsed.scheme == "https" else 0

    ip_pattern = r"(\d{1,3}\.){3}\d{1,3}"
    features["has_ip"] = 1 if re.search(ip_pattern, url) else 0

    # Keywords
    keywords = [
        "login",
        "verify",
        "secure",
        "update",
        "account",
        "bank",
        "paypal",
        "signin"
    ]

    for word in keywords:
        features[f"has_{word}"] = 1 if word in url.lower() else 0
    # Extra Features

    # URL Shortener
    shorteners = [
        "bit.ly", "tinyurl.com", "goo.gl", "t.co",
        "ow.ly", "buff.ly", "is.gd", "cutt.ly",
        "rb.gy", "rebrand.ly"
    ]
    features["is_shortened"] = int(any(s in url.lower() for s in shorteners))

    # Suspicious TLD
    suspicious_tlds = [".tk", ".ml", ".ga", ".cf", ".gq"]
    features["suspicious_tld"] = int(
        any(parsed.netloc.endswith(tld) for tld in suspicious_tlds)
    )

    # Double slash after protocol
    features["double_slash"] = int(url[8:].find("//") != -1)

    # Tilde (~)
    features["has_tilde"] = int("~" in url)

    # 'http' inside URL path
    features["has_http"] = int("http" in parsed.path.lower())

    # Number of parameters
    features["num_parameters"] = url.count("=")

    # Number of fragments
    features["num_fragments"] = url.count("#")

    # Advanced
    features["num_subdomains"] = max(0, parsed.netloc.count(".") - 1)
    features["entropy"] = url_entropy(url)

    return features


def explain_prediction(url, features):
    reasons = []

    if features["url_length"] > 75:
        reasons.append("Long URL detected")

    if features["has_ip"] == 1:
        reasons.append("IP address used instead of domain")

    if features["num_subdomains"] > 2:
        reasons.append("Multiple subdomains detected")

    if features["is_shortened"] == 1:
        reasons.append("Shortened URL detected")

    if features["suspicious_tld"] == 1:
        reasons.append("Suspicious top-level domain (.tk, .ml, .ga, etc.)")

    if features["has_login"] == 1:
        reasons.append("Contains keyword 'login'")

    if features["has_verify"] == 1:
        reasons.append("Contains keyword 'verify'")

    if features["has_secure"] == 1:
        reasons.append("Contains keyword 'secure'")

    if features["entropy"] > 4.5:
        reasons.append("High URL entropy")

    if not reasons:
        reasons.append("No major suspicious indicators found")

    return reasons

# ----------------------------
# Home Page
# ----------------------------
@app.route("/")
def home():
    return render_template("index.html")


feature_labels = {
    "url_length": "URL Length",
    "domain_length": "Domain Length",
    "path_length": "URL Path Length",
    "num_digits": "Number of Digits",
    "num_hyphens": "Hyphens in URL",
    "num_underscores": "Underscores in URL",
    "num_subdomains": "Subdomains",
    "has_https": "HTTPS Security",
    "has_ip": "IP Address in URL",
    "is_shortened": "Shortened URL",
    "has_at_symbol": "@ Symbol in URL",
    "has_double_slash": "Double Slash",
    "has_suspicious_words": "Suspicious Keywords"
}
# ----------------------------
# Prediction
# ----------------------------
@app.route("/predict", methods=["POST"])
def predict():

    url = request.form["url"]

    features = extract_features(url)

    # reasons = explain_prediction(url,features)

    input_df = pd.DataFrame([features])

    input_df = input_df[feature_names]

    prediction = model.predict(input_df)[0]
    shap_values = explainer(input_df)
    feature_importance = []

    values = shap_values.values[0]
    print(type(values))
    print(values)

    for feature, value in zip(feature_names, values):
        feature_importance.append((feature, float(value[1])))

    feature_importance = sorted(
        feature_importance,
        key=lambda x: abs(x[1]),
        reverse=True
    )

    top_features = [
    (feature_labels.get(feature, feature), value)
    for feature, value in feature_importance[:5]
    ]
    probability = model.predict_proba(input_df)[0]
    confidence = round(max(probability)*100,2)

    if prediction == 1:
        result = "⚠️ Phishing Website Detected"
        result_class = "phishing"
    else:
         result = "✅ Legitimate Website"
         result_class = "safe"

    return render_template(
        "index.html",
        prediction_text=result,
        entered_url=url,
        confidence=confidence,
        result_class=result_class,
        top_features=top_features
    )


# ----------------------------
# Run App
# ----------------------------
if __name__ == "__main__":
    app.run(debug=True)