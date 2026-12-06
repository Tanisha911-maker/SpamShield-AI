
from pathlib import Path
import pickle

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

PROJECT_DIR = Path(__file__).parent

train_df = pd.read_csv(PROJECT_DIR / "emails_train.csv")
test_df = pd.read_csv(PROJECT_DIR / "emails_test.csv")

# Remove rows with missing email text or labels
train_df = train_df.dropna(subset=["text", "label"])
test_df = test_df.dropna(subset=["text", "label"])

# Build a machine-learning pipeline
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        lowercase=True,
        stop_words="english",
        max_features=30000
    )),
    ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced"))
])

print("Training SpamShield AI model...")

model.fit(train_df["text"], train_df["label"])

# Evaluate on emails held out from training
predictions = model.predict(test_df["text"])
# Confusion Matrix
cm = confusion_matrix(
    test_df["label"],
    predictions,
    labels=["ham", "spam"]
)

tn, fp, fn, tp = cm.ravel()

print("\nConfusion Matrix:")
print("                 Predicted Ham   Predicted Spam")
print(f"Actual Ham       {tn:<15}{fp}")
print(f"Actual Spam      {fn:<15}{tp}")

print(f"\nTrue Negatives: {tn}")
print(f"False Positives: {fp}")
print(f"False Negatives: {fn}")
print(f"True Positives: {tp}")

# Save confusion matrix
cm_df = pd.DataFrame(
    cm,
    index=["Actual_Ham", "Actual_Spam"],
    columns=["Predicted_Ham", "Predicted_Spam"]
)

cm_df.to_csv(PROJECT_DIR / "confusion_matrix.csv")

# Export incorrectly classified emails
misclassified = test_df.loc[
    test_df["label"].to_numpy() != predictions,
    ["text", "label"]
].copy()

misclassified["predicted_label"] = predictions[
    test_df["label"].to_numpy() != predictions
]

misclassified.to_csv(
    PROJECT_DIR / "misclassified_emails.csv",
    index=False
)

print(f"\nMisclassified emails saved: {len(misclassified)}")

accuracy = accuracy_score(test_df["label"], predictions)

print(f"\nTest accuracy: {accuracy:.2%}")
print("\nClassification report:")
print(classification_report(test_df["label"], predictions))

# Save the trained model
model_path = PROJECT_DIR / "spamshield_model.pkl"

with open(model_path, "wb") as file:
    pickle.dump(model, file)

print(f"\nModel saved successfully: {model_path}")