import re
import requests
import whois
import dns.resolver
import cv2
from datetime import datetime
from urllib.parse import urlparse
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

#  URL ANALYSIS 

def check_domain_age(domain):
    try:
        data = whois.whois(domain)
        creation_date = data.creation_date

        if isinstance(creation_date, list):
            creation_date = creation_date[0]

        if creation_date:
            age_days = (datetime.now() - creation_date.replace(tzinfo=None)).days
            return 30 if age_days < 30 else 0
    except:
        return 10


def check_ssl(url):
    return 0 if url.startswith("https") else 20


def check_redirects(url):
    try:
        response = requests.get(url, allow_redirects=True, timeout=5)
        redirects = len(response.history)
        return 20 if redirects > 3 else 0
    except:
        return 10


def url_risk(url):
    domain = urlparse(url).netloc
    score = 0
    score += check_domain_age(domain)
    score += check_ssl(url)
    score += check_redirects(url)
    return min(score, 50)

#  CONTENT ANALYSIS 

def content_risk(text):
    score = 0
    text = text.lower()

    if any(word in text for word in ["urgent", "immediately"]):
        score += 10

    if any(word in text for word in ["otp", "password", "bank"]):
        score += 15

    if "click" in text:
        score += 5

    return min(score, 30)

# AUTH CHECK 

def check_spf(domain):
    try:
        records = dns.resolver.resolve(domain, 'TXT')
        return any("v=spf1" in str(r) for r in records)
    except:
        return False


def check_dmarc(domain):
    try:
        records = dns.resolver.resolve("_dmarc." + domain, 'TXT')
        return any("v=DMARC1" in str(r) for r in records)
    except:
        return False


def auth_risk(domain):
    score = 0
    if not check_spf(domain):
        score += 10
    if not check_dmarc(domain):
        score += 10
    return min(score, 20)

#  SMS ANALYSIS 

def analyze_sms(sms):
    urls = re.findall(r'https?://\S+', sms)
    url_score = sum(url_risk(u) for u in urls) if urls else 0
    return final_score(sms, url_score)

#  EMAIL ANALYSIS 

def analyze_email(text, sender):
    domain = sender.split("@")[-1]
    urls = re.findall(r'https?://\S+', text)

    url_score = sum(url_risk(u) for u in urls) if urls else 0
    content_score = content_risk(text)
    auth_score = auth_risk(domain)

    return generate_output(text, url_score, content_score, auth_score)

#  PHONE CALL ANALYSIS

def analyze_phone_call(call_transcript):
    """Analyze phone call transcripts for phishing threats"""
    transcript = call_transcript.lower()
    threat_score = 0
    detected_threats = []
    
    # Large money demand indicators
    money_keywords = ["thousand", "lakh", "crore", "million", "billion", "rupee", "dollar", "urgent payment", "immediate payment"]
    money_amount_pattern = r'(\d+\s*(thousand|lakh|crore|million|k|l|cr|rs|usd|inr|₹|\$))'
    
    if re.search(money_amount_pattern, transcript):
        threat_score += 25
        detected_threats.append("Money demand detected")
    
    if any(keyword in transcript for keyword in money_keywords):
        threat_score += 10
        detected_threats.append("Monetary terminology detected")
    
    # Threatening/dangerous language
    threat_keywords = ["kill", "danger", "threat", "harm", "hurt", "arrest", "police", "court", "legal action", "lawsuit", "freeze account", "block account", "suspension"]
    
    for keyword in threat_keywords:
        if keyword in transcript:
            threat_score += 15
            detected_threats.append(f"Threatening language detected: '{keyword}'")
            break
    
    # Bank detail requests (unreasonable)
    bank_keywords = ["bank account", "account number", "ifsc", "routing number", "account holder", "card number", "cvv", "expiry", "pin", "atm"]
    bank_threat_keywords = ["verify", "confirm", "provide", "share", "send"]
    
    bank_request_found = False
    for bank_term in bank_keywords:
        if bank_term in transcript:
            for request_word in bank_threat_keywords:
                if request_word in transcript:
                    threat_score += 20
                    detected_threats.append("Unreasonable bank detail request detected")
                    bank_request_found = True
                    break
            if bank_request_found:
                break
    
    # OTP request detection
    otp_keywords = ["otp", "one-time password", "verification code", "security code", "passcode"]
    otp_request_words = ["send", "provide", "share", "give", "tell", "read", "confirm"]
    
    for otp_term in otp_keywords:
        if otp_term in transcript:
            for request_word in otp_request_words:
                if request_word in transcript:
                    threat_score += 20
                    detected_threats.append("OTP/Security code request detected")
                    break
    
    # Urgency indicators
    urgency_keywords = ["immediately", "urgent", "right now", "asap", "quickly", "quickly", "without delay", "hurry"]
    if any(keyword in transcript for keyword in urgency_keywords):
        threat_score += 10
        detected_threats.append("Urgency language detected")
    
    # Impersonation attempts
    impersonation_keywords = ["i am from", "calling from", "bank", "government", "tax", "police", "rbi", "cyber", "department"]
    if any(keyword in transcript for keyword in impersonation_keywords):
        threat_score += 10
        detected_threats.append("Possible impersonation detected")
    
    threat_score = min(threat_score, 100)
    
    return generate_phone_output(call_transcript, threat_score, detected_threats)


def generate_phone_output(transcript, threat_score, threats):
    """Generate structured output for phone call analysis"""
    if threat_score >= 70:
        verdict = "HIGH RISK (Phishing Call) - BLOCK IMMEDIATELY"
    elif threat_score >= 40:
        verdict = "SUSPICIOUS - VERIFY BEFORE PROCEEDING"
    else:
        verdict = "Low Risk"
    
    print("\n--- PHONE CALL ANALYSIS RESULT ---")
    print(f"Threat Score: {threat_score}/100")
    print(f"VERDICT: {verdict}")
    print(f"Detected Threats: {', '.join(threats) if threats else 'None'}")
    
    return {
        "input": transcript[:100] + "..." if len(transcript) > 100 else transcript,
        "threat_score": threat_score,
        "verdict": verdict,
        "threats_detected": threats,
        "total_threats": len(threats),
        "recommendation": "Block this call immediately" if threat_score >= 70 else "Proceed with caution" if threat_score >= 40 else "Safe to continue"
    }

#  QR ANALYSIS 

import cv2

def analyze_qr(path):
    detector = cv2.QRCodeDetector()

    img = cv2.imread(path)

    data, bbox, _ = detector.detectAndDecode(img)

    if data:
        print("[+] QR Data:", data)

        if data.startswith("http"):
            print("[+] URL detected in QR")
            return final_score(data, url_risk(data))
        else:
            print("[!] QR does not contain a URL")
            return None
    else:
        print("[!] No QR code detected")
        return None
    

#  FINAL SCORING 

def final_score(text, url_score=0):
    content_score = content_risk(text)
    total = url_score + content_score
    return generate_output(text, url_score, content_score, 0)


def generate_output(text, url_s, content_s, auth_s):
    total = url_s + content_s + auth_s

    if total >= 70:
        verdict = "High Risk (Phishing)"
    elif total >= 40:
        verdict = "Suspicious"
    else:
        verdict = "Safe"

    print("\n--- RESULT ---")
    print(f"URL Risk: {url_s}/50")
    print(f"Content Risk: {content_s}/30")
    print(f"Auth Risk: {auth_s}/20")
    print(f"TOTAL: {total}/100")
    print("VERDICT:", verdict)

    return {
        "input": text,
        "url_score": url_s,
        "content_score": content_s,
        "auth_score": auth_s,
        "total": total,
        "verdict": verdict,
        "observations": ["Auto-generated analysis"]
    }

#  PDF REPORT 

def generate_pdf(data):
    doc = SimpleDocTemplate("report.pdf")
    styles = getSampleStyleSheet()
    content = []

    content.append(Paragraph("Threat Analysis Report", styles["Title"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"Input: {data['input']}", styles["Normal"]))
    content.append(Spacer(1, 10))

    content.append(Paragraph(f"URL Risk: {data['url_score']}", styles["Normal"]))
    content.append(Paragraph(f"Content Risk: {data['content_score']}", styles["Normal"]))
    content.append(Paragraph(f"Auth Risk: {data['auth_score']}", styles["Normal"]))

    content.append(Spacer(1, 10))
    content.append(Paragraph(f"Total: {data['total']}", styles["Normal"]))
    content.append(Paragraph(f"Verdict: {data['verdict']}", styles["Normal"]))

    doc.build(content)
    print("[+] PDF Generated")

#  MAIN MENU

while True:
    print("""
1. Analyze URL
2. Analyze SMS
3. Analyze Email
4. Analyze QR
5. Exit
""")

    choice = input("Enter choice: ")

    if choice == "1":
        url = input("Enter URL: ")
        data = final_score(url, url_risk(url))

    elif choice == "2":
        sms = input("Enter SMS: ")
        data = analyze_sms(sms)

    elif choice == "3":
        email = input("Enter Email text: ")
        sender = input("Enter sender email: ")
        data = analyze_email(email, sender)

    elif choice == "4":
        path = input("Enter QR image path: ")
        data = analyze_qr(path)

    else:
        break

    if data:
        generate_pdf(data)
            