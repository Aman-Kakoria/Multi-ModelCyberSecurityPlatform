from flask import Flask, request, jsonify
from flask_cors import CORS
import ipaddress
import numpy as np
import pickle
from urllib.parse import urlparse
import requests as req
import re
import socket

app = Flask(__name__)
CORS(app)

# ---- Feature Extraction ----

def get_domain(url):
    domain = urlparse(url).netloc
    if re.match(r"^www\.", domain):
        domain = domain.replace("www.", "")
    return domain

def domain_exists(url):
    try:
        socket.gethostbyname(get_domain(url))
        return 0
    except:
        return 1

def having_ip(url):
    try:
        ipaddress.ip_address(url)
        return 1
    except:
        return 0

def have_at_sign(url):
    return 1 if "@" in url else 0

def get_length(url):
    return 0 if len(url) < 54 else 1

def get_depth(url):
    return sum(1 for s in urlparse(url).path.split('/') if s)

def redirection(url):
    pos = url.rfind('//')
    return 1 if pos > 7 else 0

def http_domain(url):
    return 1 if 'https' in urlparse(url).netloc else 0

def tiny_url(url):
    return 1 if re.search(r"bit\.ly|tinyurl|goo\.gl|t\.co", url) else 0

def prefix_suffix(url):
    return 1 if '-' in urlparse(url).netloc else 0

def web_traffic(url):
    return 0  # placeholder

def iframe(response):
    return 0 if re.findall(r"[<iframe>|<frameBorder>]", response.text) else 1

def mouse_over(response):
    return 1 if re.findall(r"<script>.+onmouseover.+</script>", response.text) else 0

def forwarding(response):
    return 1 if len(response.history) > 2 else 0

FEATURE_NAMES = [
    "IP in URL", "@ Symbol", "URL Length", "URL Depth", "Redirection",
    "HTTPS in Domain", "Tiny URL", "Prefix/Suffix", "Domain Exists",
    "DNS Age", "DNS End", "Web Traffic",
    "iFrame", "Mouse Over", "Forwarding"
]

def extract_features(url):
    features = [
        having_ip(url),
        have_at_sign(url),
        get_length(url),
        get_depth(url),
        redirection(url),
        http_domain(url),
        tiny_url(url),
        prefix_suffix(url),
        domain_exists(url),
        0,  # dns_age placeholder
        0,  # dns_end placeholder
        web_traffic(url),
    ]

    try:
        response = req.get(url, timeout=5)
        features += [
            iframe(response),
            mouse_over(response),
            forwarding(response),
        ]
        reachable = True
    except:
        features += [1, 0, 1]
        reachable = False

    return features, reachable


@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json()
    url = data.get('url', '').strip()

    if not url:
        return jsonify({'error': 'No URL provided'}), 400

    if not url.startswith('http'):
        url = 'http://' + url

    features, reachable = extract_features(url)

    try:
        with open('mlp_model.pkl', 'rb') as f:
            model = pickle.load(f)
        # Model was trained with right_click at index 14; insert 0 placeholder so shape matches
        features_for_model = features[:14] + [0] + features[14:]
        prediction = int(model.predict(np.array([features_for_model]))[0])
    except Exception as e:
        return jsonify({'error': f'Model error: {str(e)}'}), 500

    feature_details = [
        {'name': FEATURE_NAMES[i], 'value': features[i]}
        for i in range(len(FEATURE_NAMES))
    ]

    return jsonify({
        'url': url,
        'prediction': prediction,
        'is_phishing': prediction == 0,
        'reachable': reachable,
        'features': feature_details
    })


if __name__ == '__main__':
    app.run(debug=True, port=8080)
