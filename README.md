

# 🛡️ SpamShield AI

### Intelligent Spam & Phishing Email Detection System

[![Live Demo](https://img.shields.io/badge/Live%20Demo-Open%20App-brightgreen?style=for-the-badge)](https://spamshield-ai-tanisha.streamlit.app/)

[![Automated Tests](https://github.com/Tanisha911-maker/SpamShield-AI/actions/workflows/python-tests.yml/badge.svg)](https://github.com/Tanisha911-maker/SpamShield-AI/actions/workflows/python-tests.yml)

**Live Application:** https://spamshield-ai-tanisha.streamlit.app/

SpamShield AI is a machine-learning-powered email security application that analyses email content, identifies suspicious patterns and helps users recognize potential spam and phishing threats.

Built using **Python, Streamlit, Scikit-learn, NLP and Tesseract OCR**, it combines three-outcome email classification, screenshot scanning, URL risk indicators and email-header analysis in one interactive application.

**Key capabilities:**
- Three-outcome email classification.
- Explainable AI insights.
- Screenshot-based email scanning using OCR.
- Suspicious URL analysis.
- Email header inspection.
- Scan history and downloadable reports.

> **Note:** This is an educational prototype, not a production email-security product. Always independently verify suspicious emails and links.


> **Important:** SpamShield AI is an educational prototype, not a production email-security product. A Likely Legitimate result does not guarantee that an email, sender or URL is safe. Always verify suspicious messages independently.
---

## ✨ Features


### 1. Email Spam Classification

- Classifies emails into three outcomes: Likely Spam, Needs Review and Likely Legitimate.
- Uses TF-IDF text features and Logistic Regression.
- Displays spam and legitimate probability scores.
- Uses a threshold-based classification system:
- 70% or higher spam probability: Likely Spam.
- 50% to below 70%: Needs Review.
- Below 50%: Likely Legitimate.
- Provides explainable AI insights showing words associated with spam and legitimate predictions.
- Includes built-in sample emails for testing.


### 2. Screenshot Email Scanner
- Upload email screenshots in PNG, JPG and JPEG formats.
- Extract text using Tesseract OCR.
- Edit extracted text before analysis.
- Analyse extracted email content.
- Review URL warning indicators.
- Download a PNG scan report.

### 3. Email Header Analyzer
- Upload `.eml` email files (maximum 5 MB).
- Extract From, Reply-To, Return-Path and Subject.
- Display Date and Message-ID.
- Identify differences between From and Reply-To addresses.
- Inspect Received routing headers.
- Display reported SPF, DKIM and DMARC authentication results.
- Inspect whether a DKIM-Signature header is present.

Authentication results are extracted from the uploaded headers. They are not independently verified cryptographic or DNS authentication results.

### 4. URL Safety Indicators
Checks selected characteristics of URLs found in email text:
- HTTP instead of HTTPS.
- Known URL shorteners.
- IP-address-based hosts.
- Internationalised or punycode domains.
- Username information embedded in URLs.

These are heuristic indicators, not a complete phishing or malware detection service.

### 5. Explainable AI
Displays words associated with the model's Spam and Ham predictions using learned Logistic Regression coefficients.

### 6. Scan History
Maintains a session-level history of analysed emails during the active application session.

### 7. Model Performance Dashboard
Compares the original Logistic Regression model and the class-weight-balanced configuration using saved confusion matrices and evaluation metrics.

---

## 🖥️ Application Screenshots

### 1. Classifier Dashboard
![SpamShield AI Classifier](assets/screenshots/01-classifier.png)

### 2. Spam Detection Results
![Spam Detection Results](assets/screenshots/02-detection-result.png)

### 3. Scan History
![Scan History](assets/screenshots/03-history.png)

### 4. How It Works
![How SpamShield AI Works](assets/screenshots/04-how-it-works.png)

### 5. Model Performance
![Model Performance Dashboard](assets/screenshots/05-model-performance.png)

### 6. Screenshot Email Scanner
![Screenshot Email Scanner](assets/screenshots/06-screenshot-scanner.png)

### 7. Email Header Analyzer
![Email Header Analyzer](assets/screenshots/07-email-head-analyzer.png)


## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| Python | Application development |
| Streamlit | Interactive web interface |
| Scikit-learn | Machine learning |
| TF-IDF | Text feature extraction |
| Logistic Regression | Email classification |
| pandas | Data processing |
| Tesseract OCR | Screenshot text extraction |
| pytesseract | Python OCR integration |
| Pillow | Image processing and PNG reports |
| Pytest | Automated testing |
| GitHub Actions | Continuous integration |
| Git & GitHub | Version control |

The Email Header Analyzer uses Python's built-in email parsing libraries.

---

## 🏗️ Project Architecture


```mermaid
flowchart TD
    A[User Input] --> B[SpamShield AI]

    B --> C[Email Text Classifier]
    B --> D[Screenshot Scanner]
    B --> E[Email Header Analyzer]

    C --> F[TF-IDF Vectorization]
    D --> G[Tesseract OCR]
    G --> F

    F --> H[Logistic Regression Model]

    H --> I{Classification Result}

    I --> J[Likely Spam]
    I --> K[Needs Review]
    I --> L[Likely Legitimate]

    E --> M[Header and Authentication Analysis]

    J --> N[Analysis Report]
    K --> N
    L --> N
    M --> N


---

## 📊 Model Training & Evaluation

The model was trained using prepared email data from the **Apache SpamAssassin Public Corpus**.

### Dataset summary

| Dataset | Spam | Legitimate | Total |
|---|---:|---:|---:|
| Prepared dataset | 670 | 2,592 | 3,262 |
| Training split | — | — | 2,609 |
| Test split | 134 | 519 | 653 |

The data split was stratified, using `random_state=42`.

### Original vs Balanced Model

| Metric | Original Model | Balanced Model |
|---|---:|---:|
| Accuracy | 96.48% | 97.40% |
| Spam Precision | 99.12% | 92.70% |
| Spam Recall | 83.58% | 94.78% |
| Spam F1-Score | 90.69% | 93.73% |
| False Positives | 1 | 10 |
| False Negatives | 22 | 7 |

The balanced configuration uses `class_weight="balanced"` in Logistic Regression.

**Evaluation limitation:** Both configurations were compared using the same 653-email held-out split, which was also used to select the balanced configuration. These are development results, not a final independent estimate of generalisation. A new untouched test set is needed for a stronger final performance claim.

---

## 📁 Project Structure

```text
SpamShield-AI/
│
├── .github/
│   └── workflows/
│       └── python-tests.yml
│
├── tests/
│   └── test_email_parser.py
│
├── app.py
├── email_parser.py
├── spamshield_model.pkl
│
├── train_model.py
├── train_ml_model.py
│
├── confusion_matrix.csv
├── confusion_matrix_unbalanced.csv
│
├── spamshield-preview.png
├── requirements.txt
├── README.md
└── .gitignore
```

---

## 🚀 Installation & Setup

### 1. Clone the repository

```bash
git clone https://github.com/Tanisha911-maker/SpamShield-AI.git

cd SpamShield-AI
```

### 2. Create a virtual environment

**Windows PowerShell**

```powershell
python -m venv .venv

.\.venv\Scripts\Activate.ps1
```

**macOS / Linux**

```bash
python3 -m venv .venv

source .venv/bin/activate
```

### 3. Install application dependencies

```bash
python -m pip install --upgrade pip

python -m pip install -r requirements.txt
```

### 4. Install Tesseract OCR

Tesseract must be installed separately because `pytesseract` is a Python wrapper, not the OCR executable itself.

Verify the installation:

```powershell
tesseract --version
```

Make sure Tesseract is available through your system PATH or configure its executable location in `app.py`.

### 5. Run the application

```bash
python -m streamlit run app.py
```

Open the local Streamlit URL displayed in the terminal.

The application requires `spamshield_model.pkl` and the confusion-matrix CSV files to be available in the project directory.

---

## 🧪 Automated Testing

SpamShield AI uses Pytest to test its email-header parsing functionality.

### Install Pytest

```bash
python -m pip install pytest
```

### Run the test suite

```bash
python -m pytest tests/ -v
```

### Current test coverage

The Email Header Analyzer has eight automated test cases:

1. Valid email header parsing.
2. Sender and Reply-To mismatch detection.
3. Missing authentication headers.
4. Missing Reply-To address.
5. Empty email rejection.
6. Oversized email rejection.
7. Malformed email handling.
8. Invalid input type handling.

The current test suite validates the email parser; it does not represent full end-to-end testing of the Streamlit application, OCR or machine-learning model.

---

## ⚙️ Continuous Integration — GitHub Actions

GitHub Actions automatically runs the testing workflow when code is pushed to `main` or a pull request targets `main`.

The workflow:
1. Checks out the repository.
2. Sets up Python 3.13.
3. Installs Pytest.
4. Checks Python syntax.
5. Runs the automated test suite.

[View GitHub Actions workflow](https://github.com/Tanisha911-maker/SpamShield-AI/actions)

---

## ⚠️ Limitations & Responsible Use

- This is an educational prototype, not a production security solution.
- The SpamAssassin dataset is older and may not represent modern phishing campaigns.
- Model outputs are not necessarily calibrated probabilities.
- URL checks use heuristics and do not visit links or query external threat-intelligence services.
- HTTPS does not guarantee a URL is trustworthy.
- OCR accuracy depends on screenshot quality and language.
- Email authentication results are read from uploaded headers and are not independently verified.
- Email headers may contain forged or untrusted information.
- A legitimate classification is not proof of safety.
- Avoid uploading confidential or sensitive email content to public demonstrations.

---

## 🔮 Future Improvements

- Evaluate the model on a new untouched dataset.
- Implement threshold tuning and probability calibration.
- Add deeper email authentication verification.
- Introduce advanced URL threat-intelligence integration.
- Improve HTML email and multilingual text processing.
- Expand automated testing to cover the full application.
- Deploy the application as a publicly accessible web demo.
- Explore a React frontend with a Python API backend.

---

## 👩‍💻 Developer

**Developed by Tanisha Pardhi**

SpamShield AI is developed as an ongoing learning and portfolio project focused on Machine Learning, NLP, cybersecurity fundamentals and software engineering.

---

## 📄 License

No licence file is currently included. Add an appropriate licence after confirming the rights associated with the project code, datasets and third-party assets.

---

⭐ If you find this educational project useful, consider starring the repository.
