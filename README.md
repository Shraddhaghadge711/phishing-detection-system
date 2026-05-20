# Phishing Detection System

A Python-based cybersecurity project designed to detect phishing threats in URLs, emails, SMS messages, QR codes, and phone call transcripts using threat analysis, authentication checks, and risk scoring techniques.

---

## Features

- URL phishing detection
- Email threat analysis
- SMS scam detection
- QR code analysis
- Phone call phishing detection
- SPF & DMARC authentication checks
- Suspicious keyword detection
- PDF report generation
- Risk score calculation system

---

## Technologies Used

- Python
- Flask
- OpenCV
- Requests
- ReportLab
- Whois
- DNS Resolver

---

## Project Structure

```bash
phishing-detection-system/
│
├── app.py
├── email_detectors.py
├── requirements.txt
├── README.md
├── Procfile
├── .gitignore
└── reports/
```

---

## Installation

Clone the repository:

```bash
git clone https://github.com/Shraddhaghadge711/phishing-detection-system.git
```

Move into the project folder:

```bash
cd phishing-detection-system
```

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Run the Project

```bash
python app.py
```

---

## Deployment

This project can be deployed using:

- Railway
- Render
- Vercel (limited backend support)

---

## Threat Detection Modules

### URL Analysis
- Domain age check
- SSL verification
- Redirect analysis

### Email Analysis
- SPF validation
- DMARC validation
- Suspicious content detection

### SMS Analysis
- Scam keyword detection
- Link analysis

### Phone Call Analysis
- Threat language detection
- OTP request detection
- Bank detail request detection

### QR Analysis
- URL extraction
- Malicious link detection

---

## Future Improvements

- AI-powered phishing prediction
- Machine learning integration
- Real-time URL scanning
- Web dashboard UI
- Database integration
- API support

---

## Author

Shraddha Ghadge

GitHub:
https://github.com/Shraddhaghadge711

---

## Disclaimer

This project is developed for educational and cybersecurity awareness purposes only.
