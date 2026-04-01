import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib

# ------------------ LOAD DATA ------------------
df = pd.read_csv("nsl_kdd_sample.csv")

# ------------------ PREPROCESS ------------------

# Encode protocol
le_protocol = LabelEncoder()
df['protocol_type'] = le_protocol.fit_transform(df['protocol_type'])

# Features & Target
features = ['duration', 'protocol_type', 'src_bytes', 'dst_bytes']
X = df[features]
y = df['label']

# Convert label to binary
y = y.apply(lambda x: 0 if x == "normal" else 1)

# ------------------ TRAIN TEST SPLIT ------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# ------------------ MODEL ------------------
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# ------------------ EVALUATION ------------------
y_pred = model.predict(X_test)

print("\n📊 Model Evaluation")
print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification Report:\n", classification_report(y_test, y_pred))
print("\nConfusion Matrix:\n", confusion_matrix(y_test, y_pred))

# ------------------ SAVE EVERYTHING ------------------
joblib.dump(model, "nids_model.pkl")
joblib.dump(le_protocol, "encoder.pkl")
joblib.dump(features, "features.pkl")

print("\n✅ Model, Encoder, and Features Saved Successfully!")
