# app.py
from flask import Flask, request, render_template_string
import joblib
import re
from urllib.parse import urlparse

# Load model + feature columns
model, feature_cols = joblib.load("phishing_model.pkl")

app = Flask(__name__)

# Simple HTML form
HTML_PAGE = """
<!DOCTYPE html>
<html>
<head><title>Phishing URL Detector</title></head>
<body>
  <h2>🔎 Phishing URL Detection</h2>
  <form method="post">
    <input type="text" name="url" placeholder="Enter a URL" size="60" required>
    <input type="submit" value="Check">
  </form>
  {% if result is not none %}
    <h3>Result: {{ result }}</h3>
  {% endif %}
</body>
</html>
"""

def extract_features(url):
    features = {}
    parsed = urlparse(url)

    # Features we trained on
    features["length_url"] = len(url)
    features["length_hostname"] = len(parsed.netloc)
    features["nb_dots"] = url.count(".")
    features["nb_hyphens"] = url.count("-")
    features["nb_at"] = url.count("@")
    features["nb_qm"] = url.count("?")
    features["nb_slash"] = url.count("/")
    features["ratio_digits_url"] = sum(c.isdigit() for c in url) / len(url)
    features["punycode"] = 1 if "xn--" in parsed.netloc else 0
    features["https_token"] = 1 if "https" in parsed.netloc else 0

    return [features[col] for col in feature_cols]

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    if request.method == "POST":
        url = request.form["url"]
        features = extract_features(url)
        pred = model.predict([features])[0]
        result = "⚠️ Phishing" if pred == 1 else "✅ Legitimate"
    return render_template_string(HTML_PAGE, result=result)

if __name__ == "__main__":
    app.run(debug=True)
