# SpamShield AI

SpamShield AI is an educational email-screening prototype built with **Python, Streamlit, scikit-learn, and Tesseract OCR**. It classifies pasted email text, extracts text from email screenshots, highlights selected URL warning signs, and shows model-oriented explanations and evaluation results.

> **Important:** SpamShield AI is a learning project, not a production email-security product. A `LEGITIMATE` prediction does not verify that an email or link is safe. Do not use it as the sole basis for security decisions.

## Features

- **Email classification:** TF-IDF text features and a Logistic Regression classifier.
- **Screenshot scanning:** OCR extraction using Tesseract.
- **URL indicators:** Heuristic checks for HTTP URLs, known URL shorteners, IP-address hosts, internationalized/punycode host labels, and URL user-information fields.
- **Model explanations:** Shows words whose learned Logistic Regression coefficients push the current message toward the spam or ham class.
- **Scan history:** Keeps a session-level history in the Streamlit app.
- **Scan report:** Generates a downloadable PNG report for screenshot scans.
- **Model Performance tab:** Compares the original and class-weight-balanced model using saved confusion matrices.

URL checks are heuristic only. The app does not visit links, follow redirects, query threat-intelligence services, verify sender identity, or prove that a URL is malicious or safe. Likewise, the explanation terms describe model associations; they are not causal explanations or security rules.

## Technology

- Python
- Streamlit
- pandas
- scikit-learn
- TF-IDF Vectorizer
- Logistic Regression
- Tesseract OCR (`pytesseract`)
- Pillow

## Model and evaluation

The training data was prepared from the **Apache SpamAssassin Public Corpus** archives `20050311_spam_2`, `20030228_easy_ham`, and `20030228_hard_ham`. The project parser extracted readable plain-text email content, removed empty records and exact duplicate text, and produced the following dataset:

| Dataset | Spam | Legitimate (ham) | Total |
|---|---:|---:|---:|
| Prepared dataset | 670 | 2,592 | 3,262 |
| Training split (80%) | — | — | 2,609 |
| Test split (20%) | 134 | 519 | 653 |

The split is stratified and uses `random_state=42` in `train_model.py`.

### Original vs. class-weight-balanced model

Both configurations were evaluated against the same 653-email test split. The balanced configuration used `class_weight="balanced"` in Logistic Regression.

| Metric | Original model | Balanced model |
|---|---:|---:|
| Accuracy | 96.48% | **97.40%** |
| Spam precision | 99.12% | 92.70% |
| Spam recall | 83.58% | **94.78%** |
| Spam F1-score | 90.69% | **93.73%** |
| False positives (ham flagged as spam) | 1 | 10 |
| False negatives (spam missed as ham) | 22 | 7 |

Balanced-model confusion matrix:

| Actual / Predicted | Ham | Spam |
|---|---:|---:|
| Ham | 509 | 10 |
| Spam | 7 | 127 |

**Evaluation caveat:** The same held-out split was used to compare configurations and choose the balanced model. These figures are therefore development/evaluation results, not a final independent estimate of generalisation. Before making strong performance claims, evaluate the chosen configuration once on a new untouched test set. Results on this older corpus may not represent performance on modern phishing or spam campaigns.

## Project structure

The repository should contain the app, model, scripts, requirements, documentation, preview image, and the two small confusion-matrix CSV files used by the dashboard. A typical layout is:

```text
SpamShield-AI/
├── app.py
├── spamshield_model.pkl
├── train_model.py
├── train_ml_model.py
├── requirements.txt
├── confusion_matrix.csv
├── confusion_matrix_unbalanced.csv
├── spamshield-preview.png
├── README.md
└── .gitignore
```

Do **not** commit raw email archives, extracted email folders, training/test CSVs containing email text, `misclassified_emails.csv`, local backups, or personal data.

## Setup

### 1. Clone the repository

```bash
git clone <YOUR_GITHUB_REPOSITORY_URL>
cd SpamShield-AI
```

### 2. Create and activate a virtual environment

Windows PowerShell:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

macOS / Linux:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install Python dependencies

```bash
python -m pip install --upgrade pip
pip install -r requirements.txt
```

### 4. Install Tesseract OCR separately

`pytesseract` is a Python wrapper; the Tesseract OCR executable must also be installed on the computer and available on the system `PATH` (or configured in `app.py`). After installation, verify it from a terminal:

```bash
tesseract --version
```

### 5. Run the app

```bash
python -m streamlit run app.py
```

The app loads `spamshield_model.pkl` from the project directory. Keep the model file alongside `app.py`.

## Rebuild the model (optional)

Model training requires the SpamAssassin corpus files. Download the three archives from the SpamAssassin public corpus archive and extract their contents into these folders inside the project directory:

```text
spam_2/
easy_ham/
hard_ham/
```

Then run:

```bash
python train_model.py
python train_ml_model.py
```

`train_model.py` creates `emails_train.csv` and `emails_test.csv`. `train_ml_model.py` trains and evaluates the classifier, saves `spamshield_model.pkl`, and writes evaluation outputs. These CSV files contain email text and should remain local; do not commit them to a public repository.

The Model Performance tab also expects `confusion_matrix_unbalanced.csv` (the saved original-model matrix) and `confusion_matrix.csv` (the current balanced-model matrix) in the project directory. If you retrain, preserve/recreate the original comparison matrix deliberately rather than overwriting it unintentionally.

## Limitations and responsible use

- The SpamAssassin corpus is an older dataset; email language and attack patterns change over time.
- The class distribution is imbalanced, and the model's false-positive/false-negative trade-off depends on the training data and threshold.
- OCR may misread text in low-resolution, cropped, stylised, or multilingual screenshots.
- URL heuristics can flag benign URLs and miss malicious URLs. HTTPS does not guarantee trustworthiness.
- The classifier's probability-like scores are model outputs, not verified or necessarily calibrated risk probabilities.
- Do not paste confidential, personal, or sensitive emails into a public demo.
- Do not treat a `LEGITIMATE` label as proof that an email, sender, attachment, or URL is safe.

## Future improvements

- Evaluate on a fresh, untouched test dataset and more recent spam/phishing samples.
- Add threshold tuning based on a documented precision/recall objective.
- Improve multilingual and HTML-email processing.
- Add stronger domain and sender reputation checks using trusted threat-intelligence services.
- Add automated tests and deployment configuration.
- Move from the Streamlit prototype to a React frontend with a Python API as a separate development phase.

## License

Add a license file before publishing the repository. Confirm the licensing terms of the dataset and any third-party assets you include. Do not assume that the source corpus grants rights to redistribute every message or attachment in your own repository.
