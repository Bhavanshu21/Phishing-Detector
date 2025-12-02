from flask import Flask, render_template, request, jsonify
from flask_cors import CORS
import re
import urllib.parse
import whois
import socket
import ssl
import requests
from datetime import datetime
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
import joblib
import os
import pickle

app = Flask(__name__)
CORS(app)

# Initialize models (will be trained on first run if not exists)
vectorizer = None
url_model = None
email_model = None

def extract_url_features(url):
    """Extract features from URL for ML model"""
    features = {}
    
    # Basic URL features
    features['url_length'] = len(url)
    features['num_dots'] = url.count('.')
    features['num_hyphens'] = url.count('-')
    features['num_underscores'] = url.count('_')
    features['num_slashes'] = url.count('/')
    features['num_question_marks'] = url.count('?')
    features['num_equals'] = url.count('=')
    features['num_ampersands'] = url.count('&')
    features['num_percent'] = url.count('%')
    
    # Check for suspicious patterns
    features['has_ip'] = bool(re.search(r'\d+\.\d+\.\d+\.\d+', url))
    features['has_shortener'] = any(short in url.lower() for short in ['bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly'])
    features['has_suspicious_words'] = any(word in url.lower() for word in ['secure', 'verify', 'update', 'account', 'login', 'bank', 'paypal'])
    features['has_https'] = url.startswith('https://')
    features['has_http'] = url.startswith('http://')
    
    # Domain features
    try:
        parsed = urllib.parse.urlparse(url)
        domain = parsed.netloc or parsed.path.split('/')[0]
        features['domain_length'] = len(domain)
        features['num_subdomains'] = domain.count('.')
        features['has_port'] = ':' in domain
    except:
        features['domain_length'] = 0
        features['num_subdomains'] = 0
        features['has_port'] = False
    
    return features

def extract_email_features(email_content, subject="", sender=""):
    """Extract features from email for ML model"""
    features = {}
    full_text = f"{subject} {email_content}".lower()
    
    # Basic features
    features['content_length'] = len(email_content)
    features['subject_length'] = len(subject)
    features['num_links'] = len(re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', email_content))
    features['num_images'] = len(re.findall(r'<img', email_content, re.IGNORECASE))
    features['num_exclamation'] = email_content.count('!')
    features['num_question'] = email_content.count('?')
    features['num_uppercase'] = sum(1 for c in email_content if c.isupper())
    
    # Suspicious keywords
    suspicious_keywords = ['urgent', 'verify', 'suspended', 'expired', 'click here', 'limited time', 
                          'act now', 'confirm', 'update', 'security', 'alert', 'warning']
    features['suspicious_keywords'] = sum(1 for keyword in suspicious_keywords if keyword in full_text)
    
    # Sender features
    features['sender_has_number'] = bool(re.search(r'\d', sender))
    features['sender_has_suspicious'] = any(word in sender.lower() for word in ['noreply', 'no-reply', 'support', 'security'])
    
    # Link features
    links = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', email_content)
    if links:
        features['has_shortened_links'] = any(short in ' '.join(links).lower() for short in ['bit.ly', 'tinyurl', 'goo.gl'])
    else:
        features['has_shortened_links'] = False
    
    return features

def check_url_reputation(url):
    """Check URL reputation using various methods"""
    results = {
        'is_phishing': False,
        'confidence': 0.0,
        'reasons': [],
        'domain_info': {},
        'ssl_info': {},
        'features': {}
    }
    
    try:
        # Extract features
        features = extract_url_features(url)
        results['features'] = features
        
        # Check for IP address
        if features['has_ip']:
            results['reasons'].append('URL contains IP address instead of domain name')
            results['confidence'] += 0.3
        
        # Check for shorteners
        if features['has_shortener']:
            results['reasons'].append('URL uses URL shortener service')
            results['confidence'] += 0.2
        
        # Check URL length
        if features['url_length'] > 75:
            results['reasons'].append('URL is unusually long')
            results['confidence'] += 0.15
        
        # Check for suspicious words
        if features['has_suspicious_words']:
            results['reasons'].append('URL contains suspicious keywords')
            results['confidence'] += 0.2
        
        # Check HTTPS
        if not features['has_https']:
            results['reasons'].append('URL does not use HTTPS')
            results['confidence'] += 0.1
        
        # Try to get domain info
        try:
            parsed = urllib.parse.urlparse(url)
            domain = parsed.netloc or parsed.path.split('/')[0]
            domain = domain.split(':')[0]  # Remove port if present
            
            # Try WHOIS lookup
            try:
                w = whois.whois(domain)
                if w.creation_date:
                    if isinstance(w.creation_date, list):
                        creation_date = w.creation_date[0]
                    else:
                        creation_date = w.creation_date
                    age_days = (datetime.now() - creation_date).days
                    results['domain_info']['age_days'] = age_days
                    if age_days < 30:
                        results['reasons'].append(f'Domain is very new ({age_days} days old)')
                        results['confidence'] += 0.3
            except:
                pass
            
            # Check SSL certificate
            try:
                context = ssl.create_default_context()
                with socket.create_connection((domain, 443), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        results['ssl_info']['valid'] = True
                        results['ssl_info']['issuer'] = dict(x[0] for x in cert.get('issuer', []))
            except:
                results['ssl_info']['valid'] = False
                results['reasons'].append('SSL certificate validation failed')
                results['confidence'] += 0.2
        except Exception as e:
            pass
        
        # Use ML model if available
        if url_model and vectorizer:
            try:
                # Convert features to array format
                feature_array = np.array([[
                    features['url_length'],
                    features['num_dots'],
                    features['num_hyphens'],
                    features['num_slashes'],
                    features['has_ip'],
                    features['has_shortener'],
                    features['has_suspicious_words'],
                    features['has_https'],
                    features['domain_length'],
                    features['num_subdomains']
                ]])
                prediction = url_model.predict_proba(feature_array)[0]
                ml_confidence = prediction[1] if len(prediction) > 1 else 0.5
                results['confidence'] = max(results['confidence'], ml_confidence)
            except:
                pass
        
        # Normalize confidence
        results['confidence'] = min(results['confidence'], 1.0)
        results['is_phishing'] = results['confidence'] >= 0.5
        
    except Exception as e:
        results['reasons'].append(f'Error analyzing URL: {str(e)}')
    
    return results

def check_email_reputation(email_content, subject="", sender=""):
    """Check email reputation using various methods"""
    results = {
        'is_phishing': False,
        'confidence': 0.0,
        'reasons': [],
        'features': {}
    }
    
    try:
        # Extract features
        features = extract_email_features(email_content, subject, sender)
        results['features'] = features
        
        # Check for multiple links
        if features['num_links'] > 3:
            results['reasons'].append('Email contains multiple suspicious links')
            results['confidence'] += 0.2
        
        # Check for suspicious keywords
        if features['suspicious_keywords'] > 3:
            results['reasons'].append('Email contains multiple suspicious keywords')
            results['confidence'] += 0.3
        
        # Check for urgency indicators
        if features['num_exclamation'] > 5:
            results['reasons'].append('Email uses excessive exclamation marks (urgency tactic)')
            results['confidence'] += 0.15
        
        # Check sender
        if features['sender_has_suspicious']:
            results['reasons'].append('Sender address contains suspicious patterns')
            results['confidence'] += 0.1
        
        # Check for shortened links
        if features['has_shortened_links']:
            results['reasons'].append('Email contains shortened URLs')
            results['confidence'] += 0.2
        
        # Check content length (very short emails are suspicious)
        if features['content_length'] < 50:
            results['reasons'].append('Email content is unusually short')
            results['confidence'] += 0.1
        
        # Use ML model if available
        if email_model and vectorizer:
            try:
                # Convert features to array format
                feature_array = np.array([[
                    features['content_length'],
                    features['subject_length'],
                    features['num_links'],
                    features['num_exclamation'],
                    features['suspicious_keywords'],
                    features['has_shortened_links'],
                    features['sender_has_suspicious']
                ]])
                prediction = email_model.predict_proba(feature_array)[0]
                ml_confidence = prediction[1] if len(prediction) > 1 else 0.5
                results['confidence'] = max(results['confidence'], ml_confidence)
            except:
                pass
        
        # Normalize confidence
        results['confidence'] = min(results['confidence'], 1.0)
        results['is_phishing'] = results['confidence'] >= 0.5
        
    except Exception as e:
        results['reasons'].append(f'Error analyzing email: {str(e)}')
    
    return results

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/check-url', methods=['POST'])
def check_url():
    try:
        data = request.json
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        results = check_url_reputation(url)
        return jsonify(results)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/check-email', methods=['POST'])
def check_email():
    try:
        data = request.json
        email_content = data.get('content', '').strip()
        subject = data.get('subject', '').strip()
        sender = data.get('sender', '').strip()
        
        if not email_content:
            return jsonify({'error': 'Email content is required'}), 400
        
        results = check_email_reputation(email_content, subject, sender)
        return jsonify(results)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

