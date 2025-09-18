# train_model.py
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report
import joblib

# Load dataset
df = pd.read_csv("phishing.csv")   # make sure your dataset filename matches

# Select only simple, explainable features
feature_cols = [
    "length_url", "length_hostname", "nb_dots", "nb_hyphens",
    "nb_at", "nb_qm", "nb_slash", "ratio_digits_url",
    "punycode", "https_token"
]

X = df[feature_cols]
y = df["status"].apply(lambda x: 1 if x == "phishing" else 0)  # convert to 0/1

# Split data
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# Evaluate
y_pred = model.predict(X_test)
print(classification_report(y_test, y_pred))

# Save model
joblib.dump((model, feature_cols), "phishing_model.pkl")
print("✅ Model trained and saved as phishing_model.pkl")

