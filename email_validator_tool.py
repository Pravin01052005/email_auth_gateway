import streamlit as st
import dns.resolver
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import base64
import re

st.set_page_config(page_title="Secure Email Auth Gateway", page_icon="🔒", layout="wide")

st.title("🛡️ Secure Email Authentication Gateway (SPF, DKIM, DMARC)")
st.markdown("Design and deploy email authentication controls to protect against spoofing and phishing.")

tab1, tab2, tab3 = st.tabs(["1. DNS & Policy Config", "2. DKIM Key Generator", "3. Email Header Analyzer"])

# --- TAB 1: SPF & DMARC CONFIGURATION ---
with tab1:
    st.header("Step 1: DNS Record Generator for SPF & DMARC")
    
    domain = st.text_input("Enter Your Domain Name", value="example.com")
    mail_server_ip = st.text_input("Authorized Mail Server IP (for SPF)", value="192.0.2.1")
    
    st.subheader("Generated DNS Records:")
    
    # SPF Record
    spf_record = f"v=spf1 ip4:{mail_server_ip} -all"
    st.text_input("SPF TXT Record (@)", value=spf_record)
    
    # DMARC Policy Selection
    dmarc_policy = st.selectbox("DMARC Policy (p)", ["none", "quarantine", "reject"])
    pct = st.slider("DMARC Sample Percentage (pct)", 1, 100, 100)
    rua_email = st.text_input("Aggregate Reports Email (rua)", value=f"dmarc-reports@{domain}")
    
    dmarc_record = f"v=DMARC1; p={dmarc_policy}; pct={pct}; rua=mailto:{rua_email}; sp=strict; adkim=s; aspf=s;"
    st.text_input("DMARC TXT Record (_dmarc)", value=dmarc_record)
    
    st.info("💡 **Implementation Note**: Start DMARC in **'none'** monitoring mode initially, analyze reports, and then upgrade to **'quarantine'** or **'reject'** after validating domain alignment.")

# --- TAB 2: DKIM KEY GENERATOR ---
with tab2:
    st.header("Step 2: DKIM Key Pair Generation & Signing")
    
    selector = st.text_input("DKIM Selector (s)", value="mail2026")
    
    if st.button("Generate RSA Key Pair"):
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        
        priv_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode('utf-8')
        
        pub_key = private_key.public_key()
        pub_pem = pub_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode('utf-8')
        
        # Format public key for DNS (strip headers and newlines)
        pub_der_base64 = base64.b64encode(pub_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )).decode('utf-8')
        
        dkim_dns_record = f"v=DKIM1; k=rsa; p={pub_der_base64}"
        
        st.success("DKIM cryptographic key pair generated successfully!")
        st.text_area("Private Key (Keep Secure on Mail Server):", priv_pem, height=150)
        st.text_area(f"Publish this in DNS at `{selector}._domainkey.{domain}`:", dkim_dns_record, height=100)

# --- TAB 3: EMAIL HEADER ANALYZER ---
with tab3:
    st.header("Step 3: Email Header Authentication & Gateway Analyzer")
    st.markdown("Paste a raw email header below to evaluate its SPF, DKIM, and DMARC results.")
    
    sample_header = """Received: from mail.example.com (mail.example.com [192.0.2.1])
    by mx.receiver.com with ESMTPS id X12345
    for <user@receiver.com>; Thu, 26 Nov 2026 12:00:00 +0000
Authentication-Results: mx.receiver.com;
    spf=pass (mx.receiver.com: domain of sender@example.com designates 192.0.2.1 as permitted sender) smtp.mailfrom=sender@example.com;
    dkim=pass header.i=@example.com header.s=mail2026 header.b=AbCdEfGh;
    dmarc=pass (policy=reject) header.from=example.com
From: sender@example.com
To: user@receiver.com
Subject: Test Secure Email"""

    raw_header = st.text_area("Paste Raw Email Header:", value=sample_header, height=200)
    
    if st.button("Analyze Headers"):
        st.subheader("Authentication Gateway Evaluation Results")
        
        # Basic parsing simulation
        auth_results_match = re.search(r"Authentication-Results:(.*?)(?=\n[A-Za-z\-]+:|\Z)", raw_header, re.DOTALL)
        
        col1, col2, col3 = st.columns(3)
        
        # Check SPF
        with col1:
            st.markdown("### SPF Status")
            if "spf=pass" in raw_header.lower():
                st.success("✅ SPF: PASS\nAuthorized sending IP confirmed.")
            elif "spf=fail" in raw_header.lower():
                st.error("❌ SPF: FAIL\nUnauthorized IP address.")
            else:
                st.warning("⚠️ SPF: NOT FOUND / NEUTRAL")
                
        # Check DKIM
        with col2:
            st.markdown("### DKIM Status")
            if "dkim=pass" in raw_header.lower():
                st.success("✅ DKIM: PASS\nCryptographic signature valid.")
            elif "dkim=fail" in raw_header.lower():
                st.error("❌ DKIM: FAIL\nSignature verification failed.")
            else:
                st.warning("⚠️ DKIM: NOT FOUND")
                
        # Check DMARC
        with col3:
            st.markdown("### DMARC Status")
            if "dmarc=pass" in raw_header.lower():
                st.success("✅ DMARC: PASS\nAlignment verified successfully.")
            elif "dmarc=fail" in raw_header.lower():
                st.error("❌ DMARC: FAIL\nAlignment or policy check failed.")
            else:
                st.warning("⚠️ DMARC: NOT FOUND / NONE")
                
        st.markdown("---")
        st.subheader("Detailed Parsed Authentication Block")
        if auth_results_match:
            st.code(auth_results_match.group(1).strip())
        else:
            st.info("No explicit `Authentication-Results` header block found, scanned raw text directly.")
