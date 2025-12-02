# AI-Powered Phishing Email & URL Detector

A comprehensive web application that uses AI and machine learning techniques to detect phishing emails and malicious URLs. This tool helps users identify potential security threats before they become a problem.

## Features

### URL Detection
- **Domain Analysis**: Checks domain age, SSL certificates, and reputation
- **Pattern Detection**: Identifies suspicious patterns like IP addresses, URL shorteners, and suspicious keywords
- **ML-Based Classification**: Uses machine learning models to classify URLs
- **Real-time Analysis**: Fast and efficient URL checking

### Email Detection
- **Content Analysis**: Analyzes email content for suspicious patterns
- **Header Analysis**: Checks sender information and email headers
- **Keyword Detection**: Identifies common phishing keywords and urgency tactics
- **Link Analysis**: Detects and analyzes links within emails
- **ML-Based Classification**: Uses machine learning models to classify emails

## Installation

1. **Clone or download this repository**

2. **Install Python dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

1. **Start the Flask server**:
   ```bash
   python app.py
   ```

2. **Open your web browser** and navigate to:
   ```
   http://localhost:5000
   ```

3. **Use the application**:
   - **URL Checker**: Enter any URL to check if it's safe
   - **Email Checker**: Paste email content (with optional sender and subject) to analyze

## How It Works

### URL Detection Algorithm
1. Extracts features from the URL (length, special characters, patterns)
2. Checks for suspicious indicators (IP addresses, shorteners, keywords)
3. Performs domain reputation checks (WHOIS, SSL validation)
4. Uses ML model to calculate phishing probability
5. Returns confidence score and detailed analysis

### Email Detection Algorithm
1. Extracts features from email content and headers
2. Analyzes for suspicious keywords and patterns
3. Checks for urgency tactics (excessive exclamation marks, etc.)
4. Analyzes links within the email
5. Uses ML model to calculate phishing probability
6. Returns confidence score and detailed analysis

## Technology Stack

- **Backend**: Flask (Python)
- **Frontend**: HTML, CSS, JavaScript
- **Machine Learning**: scikit-learn, NumPy
- **Domain Analysis**: python-whois, SSL/TLS validation
- **UI**: Modern, responsive design with gradient backgrounds

## API Endpoints

### Check URL
```
POST /api/check-url
Body: { "url": "https://example.com" }
Response: { "is_phishing": false, "confidence": 0.15, "reasons": [], ... }
```

### Check Email
```
POST /api/check-email
Body: { "sender": "sender@example.com", "subject": "Subject", "content": "Email content" }
Response: { "is_phishing": false, "confidence": 0.2, "reasons": [], ... }
```

## Security Features

- ✅ HTTPS/SSL validation
- ✅ Domain age verification
- ✅ Suspicious pattern detection
- ✅ URL shortener detection
- ✅ Keyword analysis
- ✅ ML-based threat classification

## Limitations

- This tool is for educational and assistance purposes
- Always use multiple security tools and practices
- Some legitimate emails/URLs may be flagged as suspicious
- Some phishing attempts may not be detected
- Always verify important communications through official channels

## Future Enhancements

- [ ] Integration with threat intelligence feeds
- [ ] Real-time database of known phishing URLs
- [ ] Email header analysis (SPF, DKIM, DMARC)
- [ ] Browser extension
- [ ] API key authentication
- [ ] Historical analysis and reporting

## License

This project is open source and available for educational purposes.

## Disclaimer

This tool is provided as-is for educational and assistance purposes. Always use multiple security measures and verify important communications through official channels. The authors are not responsible for any security incidents.

