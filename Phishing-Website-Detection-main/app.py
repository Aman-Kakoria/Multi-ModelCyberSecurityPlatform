import streamlit as st
import ipaddress
import numpy as np
import pickle
from urllib.parse import urlparse
import requests
import re
import socket

# ---------------- DOMAIN FUNCTIONS ----------------

def get_domain(url):  
    domain = urlparse(url).netloc
    if re.match(r"^www.", domain):
        domain = domain.replace("www.", "")
    return domain

def domain_exists(url):
    try:
        domain = get_domain(url)
        socket.gethostbyname(domain)
        return 0   # exists (safe)
    except:
        return 1   # suspicious

# ---------------- URL FEATURES ----------------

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
    s = urlparse(url).path.split('/')
    return sum(1 for i in s if i)

def redirection(url):
    pos = url.rfind('//')
    return 1 if pos > 7 else 0

def http_domain(url):
    return 1 if 'https' in urlparse(url).netloc else 0

def tiny_url(url):
    return 1 if re.search(r"bit\.ly|tinyurl|goo\.gl|t\.co", url) else 0

def prefix_suffix(url):
    return 1 if '-' in urlparse(url).netloc else 0 

# ---------------- WEB TRAFFIC ----------------

def web_traffic(url):
    try:
        domain = get_domain(url)

        querystring = {"domain": domain}
        headers = {
            "X-RapidAPI-Key": "cd4733fedbmsh6f2cfc21cf195f2p1d088djsn84e6c824c74e",
            "X-RapidAPI-Host": "similar-web.p.rapidapi.com"
        }

        response = requests.get(
            "https://similar-web.p.rapidapi.com/get-analysis",
            headers=headers,
            params=querystring,
            timeout=5
        )

        data = response.json()
        rank = data.get('GlobalRank', {}).get('Rank', None)

        if rank is None:
            return 0

        rank = int(rank)

    except:
        return 0

    return 1 if rank < 100000 else 0

# ---------------- HTML FEATURES ----------------

def iframe(response):
    return 0 if re.findall(r"[<iframe>|<frameBorder>]", response.text) else 1

def mouse_over(response): 
    return 1 if re.findall("<script>.+onmouseover.+</script>", response.text) else 0

def right_click(response):
    return 0 if re.findall(r"event.button ?== ?2", response.text) else 1

def forwarding(response):
    return 1 if len(response.history) > 2 else 0

# ---------------- HTTP REQUEST ----------------

def get_http_response(url):
    try:
        return requests.get(url, timeout=5)
    except:
        return None

# ---------------- FEATURE EXTRACTION ----------------

def extract_features(url):
    features = []

    # Address features
    features.append(having_ip(url))
    features.append(have_at_sign(url))
    features.append(get_length(url))
    features.append(get_depth(url))
    features.append(redirection(url))
    features.append(http_domain(url))
    features.append(tiny_url(url))
    features.append(prefix_suffix(url))

    # Domain features
    features.append(domain_exists(url))   # 🔥 FIX 3 added
    features.append(0)  # dns_age (placeholder)
    features.append(0)  # dns_end (placeholder)
    features.append(web_traffic(url))

    response = get_http_response(url)

    # 🔥 FIX 2: If website not reachable → phishing
    if response is None:
        st.error("⚠️ Suspicious URL: Domain not reachable")
        return None

    # HTML features
    features.append(iframe(response))
    features.append(mouse_over(response))
    features.append(right_click(response))
    features.append(forwarding(response))

    return features

# ---------------- MODEL ----------------

def predict_phishing(features):
    with open('mlp_model.pkl', 'rb') as file:
        model = pickle.load(file)

    data = np.array([features])
    return model.predict(data)

# ---------------- MAIN ----------------

def main():
    st.title('Phishing URL Detector')
    st.write("Enter a URL to check if it's phishing or not.")
    
    url = st.text_input("Enter URL:")
    
    if st.button("Check"):
        st.write("Extracting features...")

        features = extract_features(url)

        # If unreachable → already phishing
        if features is None:
            st.error("🚨 Phishing Alert! Invalid or unreachable domain.")
            return

        st.write("Predicting...")
        prediction = predict_phishing(features)
        
        st.write("Prediction made:")

        if prediction[0] == 0:
            st.error("🚨 Phishing Alert! This URL is classified as phishing.")
        else:
            st.success("✅ No Phishing Detected. This URL seems safe.")

if __name__ == '__main__':
    main()