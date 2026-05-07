from flask import Flask, render_template_string, jsonify, request
import requests
import secrets
import string
import re
from datetime import datetime, timedelta
import time
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import os

app = Flask(__name__)

# Email sending configuration (using Gmail SMTP as example)
# NOTE: For production, use environment variables
SMTP_CONFIG = {
    'host': 'smtp.gmail.com',
    'port': 587,
    'user': os.environ.get('SMTP_USER', ''),  # Set your email
    'password': os.environ.get('SMTP_PASS', '')  # Set your app password
}

# Spam detection keywords and patterns
SPAM_KEYWORDS = [
    'winner', 'congratulations', 'prize', 'lottery', 'free money', 'click here',
    'urgent', 'limited time', 'act now', 'earn money', 'work from home',
    'million dollars', 'nigerian prince', 'wire transfer', 'bank account',
    'verify your account', 'suspended', 'unusual activity', 'confirm identity',
    'crypto', 'bitcoin investment', 'double your money', 'guaranteed',
    'unsubscribe', 'bulk email', 'mass mailing', 
    'deal of the day', 'special offer', 'exclusive deal', 'cash prize',
    'you have been selected', 'claim your reward', 'free gift', 'buy now',
    'discount', '50% off', '100% free', 'risk free', 'order now',
    'make money fast', 'easy money', 'passive income', 'mlm', 'pyramid'
]

SUSPICIOUS_DOMAINS = [
    'tempmail.com', 'guerrillamail', 'mailinator', 'throwam.com',
    'yopmail.com', 'trashmail.com', 'sharklasers.com', 'guerrillamailblock.com'
]

PHISHING_PATTERNS = [
    r'paypal.*verify', r'amazon.*account.*suspended', r'bank.*confirm',
    r'password.*reset.*urgent', r'account.*locked', r'security.*alert.*click',
    r'apple.*id.*verify', r'google.*account.*compromised', r'microsoft.*unusual'
]

def analyze_spam(subject, from_address, text_content):
    score = 0
    flags = []

    subject_lower = (subject or '').lower()
    text_lower = (text_content or '').lower()
    combined = subject_lower + ' ' + text_lower

    keyword_hits = [kw for kw in SPAM_KEYWORDS if kw in combined]
    if keyword_hits:
        score += min(len(keyword_hits) * 15, 60)
        flags.append(f"Spam keywords detected: {', '.join(keyword_hits[:3])}")

    if from_address:
        domain = from_address.split('@')[-1].lower() if '@' in from_address else ''

    trusted_domains = [
        'guerrillamail.com',
        'guerrillamailblock.com'
    ]

    if domain not in trusted_domains:
        if any(sd in domain for sd in SUSPICIOUS_DOMAINS):
            score += 30
            flags.append("Suspicious sender domain")

        if 'noreply' in from_address.lower() or 'no-reply' in from_address.lower():
            score += 5
            flags.append("Automated sender")

    for pattern in PHISHING_PATTERNS:
        if re.search(pattern, combined, re.IGNORECASE):
            score += 40
            flags.append("Potential phishing attempt")
            break

    if subject and len(subject) > 5:
        caps_ratio = sum(1 for c in subject if c.isupper()) / len(subject)
        if caps_ratio > 0.5:
            score += 15
            flags.append("Excessive capitals in subject")

    link_count = text_lower.count('http')
    if link_count > 5:
        score += 20
        flags.append(f"Excessive links ({link_count} found)")

    if score >= 60:
        level = "HIGH"
    elif score >= 30:
        level = "MEDIUM"
    elif score >= 10:
        level = "LOW"
    else:
        level = "CLEAN"

    return {
        "score": min(score, 100),
        "level": level,
        "flags": flags[:4]
    }

def send_email_via_smtp(to_email, subject, body, from_email):
    """Send email using SMTP"""
    if not SMTP_CONFIG['user'] or not SMTP_CONFIG['password']:
        return False, "SMTP not configured. Please set SMTP_USER and SMTP_PASS environment variables."
    
    try:
        msg = MIMEMultipart()
        msg['From'] = from_email
        msg['To'] = to_email
        msg['Subject'] = subject
        
        msg.attach(MIMEText(body, 'plain'))
        
        server = smtplib.SMTP(SMTP_CONFIG['host'], SMTP_CONFIG['port'])
        server.starttls()
        server.login(SMTP_CONFIG['user'], SMTP_CONFIG['password'])
        server.send_message(msg)
        server.quit()
        
        return True, "Email sent successfully"
    except Exception as e:
        return False, str(e)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VoidMail — Smart Email Reply System</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link href="https://fonts.googleapis.com/css2?family=Syne:wght@400;600;700;800&family=JetBrains+Mono:ital,wght@0,300;0,400;0,500;1,300&display=swap" rel="stylesheet">
    <style>
        *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

        :root {
            --bg-deep: #04060e;
            --bg-mid: #080c18;
            --bg-surface: #0e1320;
            --bg-card: #111826;
            --bg-glass: rgba(255,255,255,0.035);
            --bg-glass-hover: rgba(255,255,255,0.065);
            --border: rgba(255,255,255,0.06);
            --border-bright: rgba(0,240,255,0.3);
            --cyan: #00f0ff;
            --cyan-dim: rgba(0,240,255,0.1);
            --cyan-glow: rgba(0,240,255,0.4);
            --violet: #8b5cf6;
            --violet-dim: rgba(139,92,246,0.15);
            --magenta: #ff2d78;
            --magenta-dim: rgba(255,45,120,0.12);
            --green: #00ff88;
            --green-dim: rgba(0,255,136,0.1);
            --amber: #ffaa00;
            --amber-dim: rgba(255,170,0,0.12);
            --red: #ff4455;
            --red-dim: rgba(255,68,85,0.12);
            --text-primary: #e4ecf7;
            --text-secondary: #6b7a96;
            --text-dim: #2e3a52;
            --radius-sm: 8px;
            --radius: 14px;
            --radius-lg: 18px;
            --radius-xl: 24px;
        }

        html { scroll-behavior: smooth; }

        body {
            font-family: 'Syne', sans-serif;
            background: var(--bg-deep);
            color: var(--text-primary);
            min-height: 100vh;
            overflow-x: hidden;
        }

        .bg-canvas {
            position: fixed;
            inset: 0;
            pointer-events: none;
            z-index: 0;
            overflow: hidden;
        }
        .orb {
            position: absolute;
            border-radius: 50%;
            filter: blur(130px);
        }
        .orb-1 { width: 700px; height: 700px; background: radial-gradient(circle, rgba(0,240,255,0.14) 0%, transparent 70%); top: -300px; left: -200px; animation: drift1 20s ease-in-out infinite; }
        .orb-2 { width: 600px; height: 600px; background: radial-gradient(circle, rgba(255,45,120,0.1) 0%, transparent 70%); bottom: -250px; right: -200px; animation: drift2 25s ease-in-out infinite; }
        .orb-3 { width: 450px; height: 450px; background: radial-gradient(circle, rgba(139,92,246,0.12) 0%, transparent 70%); top: 45%; left: 45%; transform: translate(-50%,-50%); animation: drift3 18s ease-in-out infinite; }
        .orb-4 { width: 300px; height: 300px; background: radial-gradient(circle, rgba(0,255,136,0.07) 0%, transparent 70%); top: 60%; left: 20%; animation: drift4 22s ease-in-out infinite; }

        @keyframes drift1 { 0%,100%{transform:translate(0,0)} 50%{transform:translate(70px,50px)} }
        @keyframes drift2 { 0%,100%{transform:translate(0,0)} 50%{transform:translate(-60px,-40px)} }
        @keyframes drift3 { 0%,100%{transform:translate(-50%,-50%)} 50%{transform:translate(-42%,-58%)} }
        @keyframes drift4 { 0%,100%{transform:translate(0,0)} 50%{transform:translate(40px,-30px)} }

        body::after {
            content: '';
            position: fixed;
            inset: 0;
            background: repeating-linear-gradient(0deg, transparent, transparent 2px, rgba(0,0,0,0.03) 2px, rgba(0,0,0,0.03) 4px);
            pointer-events: none;
            z-index: 0;
        }

        body::before {
            content: '';
            position: fixed;
            inset: 0;
            background-image:
                linear-gradient(rgba(0,240,255,0.02) 1px, transparent 1px),
                linear-gradient(90deg, rgba(0,240,255,0.02) 1px, transparent 1px);
            background-size: 48px 48px;
            pointer-events: none;
            z-index: 0;
        }

        .wrap { position: relative; z-index: 1; }

        nav {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 0 36px;
            height: 62px;
            border-bottom: 1px solid var(--border);
            background: rgba(4,6,14,0.9);
            backdrop-filter: blur(28px);
            position: sticky;
            top: 0;
            z-index: 200;
        }
        .logo {
            display: flex;
            align-items: center;
            gap: 11px;
            font-size: 20px;
            font-weight: 800;
            letter-spacing: -0.5px;
            text-decoration: none;
        }
        .logo-icon {
            width: 34px;
            height: 34px;
            background: linear-gradient(135deg, var(--cyan), var(--violet));
            border-radius: 9px;
            display: flex;
            align-items: center;
            justify-content: center;
            font-size: 16px;
            box-shadow: 0 0 24px var(--cyan-glow);
            animation: logo-pulse 4s ease-in-out infinite;
        }
        @keyframes logo-pulse {
            0%,100% { box-shadow: 0 0 24px var(--cyan-glow); }
            50% { box-shadow: 0 0 40px var(--cyan-glow), 0 0 60px rgba(139,92,246,0.3); }
        }
        .logo-text { color: var(--text-primary); }
        .logo-text em { color: var(--cyan); font-style: normal; }

        .nav-right { display: flex; align-items: center; gap: 10px; }

        .nav-pill {
            background: var(--bg-glass);
            border: 1px solid var(--border);
            border-radius: 20px;
            padding: 5px 13px;
            font-size: 11px;
            font-weight: 600;
            color: var(--text-secondary);
            letter-spacing: 0.5px;
            font-family: 'JetBrains Mono', monospace;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .status-dot {
            width: 6px;
            height: 6px;
            background: var(--green);
            border-radius: 50%;
            box-shadow: 0 0 8px var(--green);
            animation: blink 2s ease-in-out infinite;
        }
        @keyframes blink { 0%,100%{opacity:1} 50%{opacity:0.3} }

        .ticker {
            background: linear-gradient(90deg, transparent, rgba(0,240,255,0.05), transparent);
            border-bottom: 1px solid rgba(0,240,255,0.08);
            padding: 8px 0;
            overflow: hidden;
        }
        .ticker-track {
            display: flex;
            gap: 64px;
            animation: scroll-ticker 22s linear infinite;
            width: max-content;
        }
        .t-item {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: rgba(0,240,255,0.5);
            white-space: nowrap;
            letter-spacing: 2px;
            display: flex;
            align-items: center;
            gap: 10px;
        }
        .t-item::before { content: '▸'; opacity: 0.5; }
        @keyframes scroll-ticker { from{transform:translateX(0)} to{transform:translateX(-50%)} }

        .hero {
            text-align: center;
            padding: 64px 20px 52px;
        }
        .hero-tag {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            letter-spacing: 4px;
            text-transform: uppercase;
            color: var(--cyan);
            margin-bottom: 18px;
            opacity: 0;
            animation: rise 0.7s ease forwards 0.1s;
            display: inline-flex;
            align-items: center;
            gap: 8px;
        }
        .hero-tag::before, .hero-tag::after { content: '//'; opacity: 0.4; }

        .hero h1 {
            font-size: clamp(38px, 6.5vw, 68px);
            font-weight: 800;
            line-height: 1.03;
            letter-spacing: -2.5px;
            margin-bottom: 16px;
            opacity: 0;
            animation: rise 0.7s ease forwards 0.2s;
        }
        .g-text {
            background: linear-gradient(135deg, var(--cyan) 0%, var(--violet) 50%, var(--magenta) 100%);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            background-clip: text;
        }
        .hero-sub {
            font-size: 15px;
            color: var(--text-secondary);
            max-width: 460px;
            margin: 0 auto 36px;
            line-height: 1.75;
            font-weight: 400;
            opacity: 0;
            animation: rise 0.7s ease forwards 0.35s;
        }

        @keyframes rise { from{opacity:0;transform:translateY(22px)} to{opacity:1;transform:translateY(0)} }

        .ebar-wrap {
            max-width: 760px;
            margin: 0 auto;
            opacity: 0;
            animation: rise 0.7s ease forwards 0.5s;
        }
        .ebar {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius-xl);
            padding: 7px 7px 7px 22px;
            display: flex;
            align-items: center;
            gap: 10px;
            transition: border-color 0.35s, box-shadow 0.35s;
        }
        .ebar.live {
            border-color: rgba(0,240,255,0.28);
            box-shadow: 0 0 0 1px rgba(0,240,255,0.1), 0 0 50px rgba(0,240,255,0.08);
        }
        .ebar-info { flex: 1; min-width: 0; }
        .ebar-lbl {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            letter-spacing: 2.5px;
            text-transform: uppercase;
            color: var(--text-dim);
            margin-bottom: 4px;
        }
        #email-addr {
            font-family: 'JetBrains Mono', monospace;
            font-size: 14px;
            color: var(--cyan);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            transition: color 0.3s;
        }
        #email-addr.empty { color: var(--text-dim); font-style: italic; }

        .expiry-row {
            display: flex;
            align-items: center;
            gap: 8px;
            margin-top: 6px;
            opacity: 0;
            transition: opacity 0.4s;
        }
        .expiry-row.visible { opacity: 1; }
        .expiry-bar-bg {
            flex: 1;
            height: 3px;
            background: var(--bg-glass);
            border-radius: 2px;
            overflow: hidden;
        }
        .expiry-bar-fill {
            height: 100%;
            border-radius: 2px;
            background: linear-gradient(90deg, var(--cyan), var(--violet));
            transition: width 1s linear, background 1s;
            width: 100%;
        }
        .expiry-bar-fill.warn { background: linear-gradient(90deg, var(--amber), var(--magenta)); }
        .expiry-bar-fill.danger { background: var(--red); }
        .expiry-time {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-secondary);
            white-space: nowrap;
            min-width: 44px;
            text-align: right;
            transition: color 0.3s;
        }
        .expiry-time.warn { color: var(--amber); }
        .expiry-time.danger { color: var(--red); }

        .ebar-btns {
            display: flex;
            align-items: center;
            gap: 5px;
            flex-shrink: 0;
        }
        .ic-btn {
            width: 36px;
            height: 36px;
            border: 1px solid var(--border);
            background: var(--bg-glass);
            border-radius: var(--radius-sm);
            display: flex;
            align-items: center;
            justify-content: center;
            cursor: pointer;
            color: var(--text-secondary);
            transition: all 0.2s;
            font-size: 15px;
        }
        .ic-btn:hover:not(:disabled) { border-color: var(--border-bright); color: var(--cyan); background: var(--cyan-dim); }
        .ic-btn:disabled { opacity: 0.25; cursor: default; }
        .div-line { width: 1px; height: 26px; background: var(--border); flex-shrink: 0; }
        .btn-gen {
            background: linear-gradient(135deg, var(--cyan) 0%, var(--violet) 100%);
            color: #fff;
            border: none;
            border-radius: var(--radius-sm);
            padding: 0 18px;
            height: 38px;
            font-family: 'Syne', sans-serif;
            font-size: 12px;
            font-weight: 700;
            letter-spacing: 0.3px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 6px;
            transition: all 0.2s;
            white-space: nowrap;
            box-shadow: 0 4px 24px rgba(0,240,255,0.2);
        }
        .btn-gen:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 8px 32px rgba(0,240,255,0.35); }
        .btn-gen:disabled { opacity: 0.55; cursor: default; transform: none; }
        .btn-fresh {
            background: var(--violet-dim);
            color: var(--violet);
            border: 1px solid rgba(139,92,246,0.3);
            border-radius: var(--radius-sm);
            padding: 0 14px;
            height: 38px;
            font-family: 'Syne', sans-serif;
            font-size: 12px;
            font-weight: 700;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 6px;
            transition: all 0.2s;
            white-space: nowrap;
        }
        .btn-fresh:hover:not(:disabled) { background: var(--violet); color: white; }

        .main-grid {
            display: grid;
            grid-template-columns: 340px 1fr;
            gap: 14px;
            max-width: 1220px;
            margin: 0 auto;
            padding: 24px 22px 60px;
        }
        @media(max-width: 860px) { .main-grid { grid-template-columns: 1fr; } }

        .panel {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius-lg);
            overflow: hidden;
            display: flex;
            flex-direction: column;
        }
        .panel-hd {
            padding: 14px 18px;
            border-bottom: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-shrink: 0;
        }
        .panel-ttl {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            letter-spacing: 3px;
            text-transform: uppercase;
            color: var(--text-dim);
            display: flex;
            align-items: center;
            gap: 7px;
        }
        .ttl-dot {
            width: 5px;
            height: 5px;
            border-radius: 50%;
            background: var(--cyan);
            box-shadow: 0 0 6px var(--cyan);
        }
        .badge {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            background: var(--cyan-dim);
            color: var(--cyan);
            border: 1px solid rgba(0,240,255,0.18);
            padding: 3px 10px;
            border-radius: 20px;
        }

        .bulk-controls {
            padding: 12px 18px;
            border-bottom: 1px solid var(--border);
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            background: var(--bg-glass);
        }
        .select-controls {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        .checkbox-label {
            display: flex;
            align-items: center;
            gap: 8px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            cursor: pointer;
            color: var(--text-secondary);
        }
        .checkbox-label input {
            cursor: pointer;
            width: 16px;
            height: 16px;
            accent-color: var(--cyan);
        }
        .delete-selected-btn {
            background: var(--red-dim);
            color: var(--red);
            border: 1px solid rgba(255,68,85,0.3);
            border-radius: var(--radius-sm);
            padding: 6px 14px;
            font-family: 'Syne', sans-serif;
            font-size: 11px;
            font-weight: 700;
            cursor: pointer;
            transition: all 0.2s;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .delete-selected-btn:hover:not(:disabled) {
            background: var(--red);
            color: white;
            border-color: var(--red);
        }
        .delete-selected-btn:disabled {
            opacity: 0.4;
            cursor: not-allowed;
        }
        .select-all-btn {
            background: var(--violet-dim);
            color: var(--violet);
            border: 1px solid rgba(139,92,246,0.3);
            border-radius: var(--radius-sm);
            padding: 6px 12px;
            font-size: 10px;
            font-family: 'JetBrains Mono', monospace;
            cursor: pointer;
            transition: all 0.2s;
        }
        .select-all-btn:hover {
            background: var(--violet);
            color: white;
        }

        .mail-list {
            flex: 1;
            overflow-y: auto;
            min-height: 400px;
            max-height: 600px;
            scrollbar-width: thin;
            scrollbar-color: var(--border) transparent;
        }
        .mail-list::-webkit-scrollbar { width: 3px; }
        .mail-list::-webkit-scrollbar-thumb { background: var(--border); border-radius: 3px; }

        .empty-state {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            height: 100%;
            min-height: 300px;
            gap: 12px;
            padding: 36px 20px;
        }
        .empty-ico { font-size: 44px; opacity: 0.25; filter: grayscale(1); }
        .empty-ttl { font-size: 13px; font-weight: 700; color: var(--text-dim); }
        .empty-sub {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-dim);
            text-align: center;
            line-height: 2;
        }

        .mail-item {
            padding: 13px 18px;
            border-bottom: 1px solid var(--border);
            cursor: pointer;
            transition: all 0.15s;
            position: relative;
            display: flex;
            align-items: flex-start;
            gap: 12px;
        }
        .mail-item:hover { background: var(--bg-glass-hover); }
        .mail-item.active { background: var(--cyan-dim); }
        
        .mail-checkbox {
            flex-shrink: 0;
            margin-top: 2px;
        }
        .mail-checkbox input {
            width: 16px;
            height: 16px;
            cursor: pointer;
            accent-color: var(--cyan);
        }
        .mail-content {
            flex: 1;
            cursor: pointer;
        }
        .mail-item-top {
            display: flex;
            align-items: flex-start;
            justify-content: space-between;
            gap: 8px;
            margin-bottom: 5px;
        }
        .mail-from {
            font-size: 12px;
            font-weight: 700;
            color: var(--text-primary);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
            flex: 1;
        }
        .delete-single {
            flex-shrink: 0;
            background: transparent;
            border: none;
            color: var(--text-dim);
            cursor: pointer;
            font-size: 14px;
            padding: 4px;
            border-radius: 4px;
            transition: all 0.2s;
            opacity: 0;
        }
        .mail-item:hover .delete-single {
            opacity: 1;
        }
        .delete-single:hover {
            color: var(--red);
            background: var(--red-dim);
        }
        .spam-badge {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            font-weight: 500;
            padding: 2px 7px;
            border-radius: 10px;
            flex-shrink: 0;
            letter-spacing: 0.5px;
        }
        .spam-CLEAN { background: var(--green-dim); color: var(--green); border: 1px solid rgba(0,255,136,0.2); }
        .spam-LOW   { background: var(--amber-dim); color: var(--amber); border: 1px solid rgba(255,170,0,0.2); }
        .spam-MEDIUM{ background: rgba(255,100,0,0.1); color: #ff6400; border: 1px solid rgba(255,100,0,0.2); }
        .spam-HIGH  { background: var(--red-dim); color: var(--red); border: 1px solid rgba(255,68,85,0.2); }

        .mail-subject {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-secondary);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .mail-time {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            color: var(--text-dim);
            margin-top: 5px;
        }

        .viewer-empty {
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            height: 100%;
            min-height: 520px;
            gap: 14px;
        }
        .viewer-empty-ico { font-size: 52px; opacity: 0.18; filter: grayscale(1); }
        .viewer-empty-txt { font-size: 13px; color: var(--text-dim); }

        .viewer-hd {
            padding: 18px 22px;
            border-bottom: 1px solid var(--border);
            flex-shrink: 0;
        }
        .viewer-subject {
            font-size: 17px;
            font-weight: 700;
            letter-spacing: -0.3px;
            color: var(--text-primary);
            margin-bottom: 10px;
        }
        .viewer-meta {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-secondary);
            display: flex;
            flex-wrap: wrap;
            gap: 14px;
            margin-bottom: 12px;
        }
        .meta-chip { display: flex; align-items: center; gap: 5px; }
        .meta-chip .lbl { color: var(--text-dim); }

        .spam-alert {
            margin: 0 22px 12px;
            padding: 12px 16px;
            border-radius: var(--radius-sm);
            border: 1px solid;
            display: none;
        }
        .spam-alert.show { display: block; }
        .spam-alert.level-HIGH { background: var(--red-dim); border-color: rgba(255,68,85,0.3); }
        .spam-alert.level-MEDIUM { background: rgba(255,100,0,0.08); border-color: rgba(255,100,0,0.25); }
        .spam-alert.level-LOW { background: var(--amber-dim); border-color: rgba(255,170,0,0.25); }
        .spam-alert.level-CLEAN { background: var(--green-dim); border-color: rgba(0,255,136,0.25); }

        .spam-alert-ttl {
            font-size: 12px;
            font-weight: 700;
            margin-bottom: 4px;
            display: flex;
            align-items: center;
            gap: 6px;
        }
        .spam-alert.level-HIGH .spam-alert-ttl { color: var(--red); }
        .spam-alert.level-MEDIUM .spam-alert-ttl { color: #ff6400; }
        .spam-alert.level-LOW .spam-alert-ttl { color: var(--amber); }
        .spam-alert.level-CLEAN .spam-alert-ttl { color: var(--green); }

        .spam-flags {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-secondary);
            line-height: 1.8;
        }
        .spam-score-bar {
            height: 4px;
            background: var(--bg-glass);
            border-radius: 3px;
            overflow: hidden;
            margin-top: 10px;
        }
        .spam-score-fill {
            height: 100%;
            border-radius: 3px;
            transition: width 0.6s cubic-bezier(0.4,0,0.2,1);
        }
        .level-HIGH .spam-score-fill { background: var(--red); }
        .level-MEDIUM .spam-score-fill { background: #ff6400; }
        .level-LOW .spam-score-fill { background: var(--amber); }
        .level-CLEAN .spam-score-fill { background: var(--green); }

        .reply-section {
            border-top: 1px solid var(--border);
            padding: 16px 22px;
            flex-shrink: 0;
        }
        .reply-toggle {
            display: flex;
            align-items: center;
            justify-content: space-between;
            cursor: pointer;
            user-select: none;
        }
        .reply-toggle-ttl {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            letter-spacing: 2px;
            text-transform: uppercase;
            color: var(--text-dim);
            display: flex;
            align-items: center;
            gap: 7px;
        }
        .reply-toggle-icon {
            font-size: 15px;
            color: var(--text-dim);
            transition: transform 0.25s;
        }
        .reply-section.open .reply-toggle-icon { transform: rotate(180deg); }

        .reply-body {
            max-height: 0;
            overflow: hidden;
            transition: max-height 0.35s ease;
        }
        .reply-section.open .reply-body { max-height: 450px; }

        .reply-inner { padding-top: 14px; }

        .reply-anon-note {
            background: var(--violet-dim);
            border: 1px solid rgba(139,92,246,0.2);
            border-radius: var(--radius-sm);
            padding: 10px 14px;
            margin-bottom: 12px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: rgba(139,92,246,0.9);
            line-height: 1.8;
        }
        .reply-anon-note strong { color: var(--violet); }

        .reply-field-lbl {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            letter-spacing: 2px;
            text-transform: uppercase;
            color: var(--text-dim);
            margin-bottom: 5px;
        }
        .reply-to-display {
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            color: var(--cyan);
            background: var(--cyan-dim);
            border: 1px solid rgba(0,240,255,0.15);
            border-radius: var(--radius-sm);
            padding: 8px 12px;
            margin-bottom: 12px;
            word-break: break-all;
        }
        .reply-subject-inp {
            width: 100%;
            background: var(--bg-glass);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 9px 13px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            color: var(--text-primary);
            margin-bottom: 10px;
            outline: none;
            transition: border-color 0.2s;
        }
        .reply-subject-inp:focus { border-color: var(--border-bright); }
        .reply-subject-inp::placeholder { color: var(--text-dim); }
        .reply-textarea {
            width: 100%;
            background: var(--bg-glass);
            border: 1px solid var(--border);
            border-radius: var(--radius-sm);
            padding: 10px 13px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 11px;
            color: var(--text-primary);
            resize: vertical;
            min-height: 120px;
            outline: none;
            transition: border-color 0.2s;
        }
        .reply-textarea:focus { border-color: var(--border-bright); }
        .reply-textarea::placeholder { color: var(--text-dim); }
        .reply-footer {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-top: 10px;
            gap: 8px;
            flex-wrap: wrap;
        }
        .reply-note-txt {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            color: var(--text-dim);
            line-height: 1.7;
        }
        .btn-send {
            background: linear-gradient(135deg, var(--cyan) 0%, var(--violet) 100%);
            color: #fff;
            border: none;
            border-radius: var(--radius-sm);
            padding: 0 18px;
            height: 36px;
            font-family: 'Syne', sans-serif;
            font-size: 12px;
            font-weight: 700;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 6px;
            transition: all 0.2s;
            white-space: nowrap;
            flex-shrink: 0;
            box-shadow: 0 4px 20px rgba(0,240,255,0.3);
        }
        .btn-send:hover:not(:disabled) { transform: translateY(-1px); box-shadow: 0 8px 28px rgba(0,240,255,0.45); }
        .btn-send:disabled { opacity: 0.5; cursor: default; transform: none; }

        .viewer-body iframe {
            width: 100%;
            height: 420px;
            border: none;
            background: #fff;
        }

        .spin {
            width: 16px; height: 16px;
            border: 2px solid rgba(255,255,255,0.2);
            border-top-color: #fff;
            border-radius: 50%;
            animation: rotate 0.7s linear infinite;
            display: inline-block;
        }
        .spin-c { border-color: var(--cyan-dim); border-top-color: var(--cyan); }
        @keyframes rotate { to { transform: rotate(360deg); } }

        .toasts {
            position: fixed;
            bottom: 24px;
            right: 24px;
            z-index: 9999;
            display: flex;
            flex-direction: column;
            gap: 7px;
            pointer-events: none;
        }
        .toast {
            background: var(--bg-card);
            border: 1px solid var(--border);
            color: var(--text-primary);
            padding: 11px 16px;
            border-radius: var(--radius-sm);
            font-size: 12px;
            font-weight: 600;
            box-shadow: 0 8px 40px rgba(0,0,0,0.6);
            animation: pop-in 0.3s cubic-bezier(0.2,0.8,0.3,1.1) forwards;
            display: flex;
            align-items: center;
            gap: 8px;
            backdrop-filter: blur(16px);
        }
        .toast.ok { border-color: rgba(0,240,255,0.28); }
        .toast.err { border-color: rgba(255,45,120,0.28); }
        .toast.warn { border-color: rgba(255,170,0,0.28); }
        @keyframes pop-in { from{opacity:0;transform:translateY(10px) scale(0.94)} to{opacity:1;transform:none} }

        .features {
            max-width: 1220px;
            margin: 0 auto;
            padding: 0 22px 80px;
        }
        .sec-lbl {
            font-family: 'JetBrains Mono', monospace;
            font-size: 9px;
            letter-spacing: 4px;
            text-transform: uppercase;
            color: var(--cyan);
            margin-bottom: 10px;
        }
        .sec-ttl {
            font-size: 26px;
            font-weight: 800;
            letter-spacing: -0.5px;
            margin-bottom: 28px;
        }
        .feat-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 12px;
            margin-bottom: 52px;
        }
        .feat-card {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            padding: 22px;
            transition: border-color 0.25s, transform 0.25s;
            position: relative;
            overflow: hidden;
        }
        .feat-card::before {
            content: '';
            position: absolute;
            inset: 0;
            background: linear-gradient(135deg, var(--cyan-dim), transparent 60%);
            opacity: 0;
            transition: opacity 0.3s;
        }
        .feat-card:hover { border-color: var(--border-bright); transform: translateY(-3px); }
        .feat-card:hover::before { opacity: 1; }
        .feat-ico { font-size: 26px; margin-bottom: 12px; display: block; }
        .feat-ttl { font-size: 14px; font-weight: 700; margin-bottom: 8px; }
        .feat-desc { font-size: 12px; color: var(--text-secondary); line-height: 1.75; font-weight: 400; }

        .faq { display: flex; flex-direction: column; gap: 8px; }
        .faq-item {
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: var(--radius);
            overflow: hidden;
        }
        .faq-q {
            padding: 16px 20px;
            font-size: 13px;
            font-weight: 700;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: center;
            user-select: none;
            transition: color 0.2s;
        }
        .faq-q:hover { color: var(--cyan); }
        .faq-arr { color: var(--text-dim); font-size: 18px; transition: transform 0.25s; }
        .faq-item.open .faq-arr { transform: rotate(45deg); }
        .faq-a { max-height: 0; overflow: hidden; transition: max-height 0.3s ease; }
        .faq-item.open .faq-a { max-height: 200px; }
        .faq-a-in {
            padding: 0 20px 16px;
            font-size: 12px;
            color: var(--text-secondary);
            line-height: 1.85;
            font-weight: 400;
        }

        footer {
            border-top: 1px solid var(--border);
            padding: 24px 36px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 10px;
        }
        .foot-txt {
            font-family: 'JetBrains Mono', monospace;
            font-size: 10px;
            color: var(--text-dim);
        }
        .foot-txt a { color: var(--cyan); text-decoration: none; }
        
        .reply-status {
            font-size: 10px;
            padding: 4px 8px;
            border-radius: 4px;
            margin-top: 5px;
        }
        .reply-status.success {
            background: var(--green-dim);
            color: var(--green);
        }
        .reply-status.error {
            background: var(--red-dim);
            color: var(--red);
        }
    </style>
</head>
<body>

<div class="bg-canvas">
    <div class="orb orb-1"></div>
    <div class="orb orb-2"></div>
    <div class="orb orb-3"></div>
    <div class="orb orb-4"></div>
</div>

<div class="wrap">

<nav>
    <a class="logo" href="#">
        <div class="logo-icon">✉</div>
        <span class="logo-text">Void<em>Mail</em></span>
    </a>
    <div class="nav-right">
        <div class="nav-pill"><span class="status-dot"></span>Reply Enabled | Fully Functional</div>
    </div>
</nav>

<div class="ticker">
    <div class="ticker-track">
        <span class="t-item">✓ Real Email Reply System</span>
        <span class="t-item">✓ Send actual emails</span>
        <span class="t-item">✓ Bulk delete support</span>
        <span class="t-item">✓ Smart selection</span>
        <span class="t-item">✓ Individual delete</span>
        <span class="t-item">✓ 24h retention</span>
        <span class="t-item">✓ Spam detection</span>
        <span class="t-item">✓ Anonymous replies</span>
        <span class="t-item">✓ Real Email Reply System</span>
        <span class="t-item">✓ Send actual emails</span>
    </div>
</div>

<section class="hero">
    <div class="hero-tag">Working Email Reply System</div>
    <h1>Read &amp; Reply.<br><span class="g-text">Real Emails. Real Replies.</span></h1>
    <p class="hero-sub">Not just receiving - you can actually reply to any email! Type your response and send it directly from your temp inbox.</p>

    <div class="ebar-wrap">
        <div class="ebar" id="ebar">
            <div class="ebar-info">
                <div class="ebar-lbl">// email address</div>
                <div id="email-addr" class="empty">click generate to conjure your inbox…</div>
                <div class="expiry-row" id="expiry-row">
                    <div class="expiry-bar-bg">
                        <div class="expiry-bar-fill" id="expiry-fill"></div>
                    </div>
                    <div class="expiry-time" id="expiry-txt">24:00:00</div>
                </div>
            </div>
            <div class="ebar-btns">
                <button class="ic-btn" id="btn-copy" onclick="copyEmail()" title="Copy" disabled>
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                </button>
                <button class="ic-btn" id="btn-refresh" onclick="refreshInbox()" title="Refresh" disabled>↻</button>
                <div class="div-line"></div>
                <button class="btn-gen" id="btn-gen" onclick="generateInbox()">
                    <span>⚡</span> Generate New Inbox
                </button>
                <button class="btn-fresh" id="btn-fresh" onclick="freshStart()">
                    <span>🗑️</span> Fresh Start
                </button>
                <button class="btn-del" id="btn-del" onclick="deleteInbox()" disabled>🗑 Inbox</button>
            </div>
        </div>
    </div>
</section>

<div class="main-grid">

    <div class="panel">
        <div class="panel-hd">
            <div class="panel-ttl"><div class="ttl-dot"></div>Inbox</div>
            <div class="badge" id="msg-count">0 messages</div>
        </div>
        
        <div class="bulk-controls" id="bulk-controls" style="display: none;">
            <div class="select-controls">
                <label class="checkbox-label">
                    <input type="checkbox" id="select-all-checkbox" onchange="toggleSelectAll()">
                    <span>Select All</span>
                </label>
                <button class="select-all-btn" onclick="selectBySpamLevel()">Select Spam</button>
            </div>
            <button class="delete-selected-btn" id="delete-selected-btn" onclick="deleteSelected()" disabled>
                🗑 Delete Selected (<span id="selected-count">0</span>)
            </button>
        </div>
        
        <div class="mail-list" id="mail-list">
            <div class="empty-state">
                <div class="empty-ico">📭</div>
                <div class="empty-ttl">Fresh Session</div>
                <div class="empty-sub">Click "Generate New Inbox" to start fresh.<br>Select any email and click reply to respond.</div>
            </div>
        </div>
    </div>

    <div class="panel" id="viewer-panel">
        <div class="viewer-empty">
            <div class="viewer-empty-ico">📩</div>
            <div class="viewer-empty-txt">Select a message to read and reply.</div>
        </div>
    </div>

</div>

<section class="features">
    <div class="sec-lbl">// Powerful Features</div>
    <div class="sec-ttl">Complete Email Management.</div>
    <div class="feat-grid">
        <div class="feat-card">
            <span class="feat-ico">✉️</span>
            <div class="feat-ttl">Real Email Replies</div>
            <p class="feat-desc">Actually send replies to anyone who emails you. Works with Gmail, Outlook, any email service.</p>
        </div>
        <div class="feat-card">
            <span class="feat-ico">📦</span>
            <div class="feat-ttl">Bulk Delete</div>
            <p class="feat-desc">Select multiple emails at once and delete them with one click.</p>
        </div>
        <div class="feat-card">
            <span class="feat-ico">🎯</span>
            <div class="feat-ttl">Smart Selection</div>
            <p class="feat-desc">One-click select all spam emails or manually choose which ones to keep.</p>
        </div>
        <div class="feat-card">
            <span class="feat-ico">🗑️</span>
            <div class="feat-ttl">Individual Delete</div>
            <p class="feat-desc">Hover over any email and click the delete icon to remove just that message.</p>
        </div>
        <div class="feat-card">
            <span class="feat-ico">🛡️</span>
            <div class="feat-ttl">Spam Detection</div>
            <p class="feat-desc">Every email is analyzed for spam. Use "Select Spam" to quickly identify threats.</p>
        </div>
        <div class="feat-card">
            <span class="feat-ico">🕵️</span>
            <div class="feat-ttl">Anonymous Identity</div>
            <p class="feat-desc">Your temp address protects your real email. Reply without revealing who you are.</p>
        </div>
    </div>

    <div class="sec-lbl">// FAQ</div>
    <div class="sec-ttl">Common questions.</div>
    <div class="faq">
        <div class="faq-item">
            <div class="faq-q" onclick="this.closest('.faq-item').classList.toggle('open')">How do I reply to an email?<span class="faq-arr">+</span></div>
            <div class="faq-a"><div class="faq-a-in">Open any email, scroll down to the reply section, type your message, and click "Send Reply". Your response will be sent from your temporary email address.</div></div>
        </div>
        <div class="faq-item">
            <div class="faq-q" onclick="this.closest('.faq-item').classList.toggle('open')">Will the recipient know it's from a temp email?<span class="faq-arr">+</span></div>
            <div class="faq-a"><div class="faq-a-in">They'll see your temporary VoidMail address as the sender. Your real identity remains completely hidden.</div></div>
        </div>
        <div class="faq-item">
            <div class="faq-q" onclick="this.closest('.faq-item').classList.toggle('open')">How do I delete multiple emails?<span class="faq-arr">+</span></div>
            <div class="faq-a"><div class="faq-a-in">Check the boxes next to emails you want to delete, then click "Delete Selected". You can also click "Select All" or "Select Spam" for quick selection.</div></div>
        </div>
        <div class="faq-item">
            <div class="faq-q" onclick="this.closest('.faq-item').classList.toggle('open')">How long do emails stay?<span class="faq-arr">+</span></div>
            <div class="faq-a"><div class="faq-a-in">Emails stay as long as your inbox is active (up to 24 hours) or until you delete them manually.</div></div>
        </div>
    </div>
</section>

<footer>
    <div class="foot-txt">© 2025 VoidMail · Full Email Reply System · <a href="#">Privacy</a></div>
    <div class="foot-txt">// Read · Reply · Bulk Delete · Select Spam</div>
</footer>

</div>

<div class="toasts" id="toasts"></div>

<script>
// NO LOCALSTORAGE SAVING - COMPLETELY FRESH SESSION
let token = null;
let currentEmail = null;
let messages = [];
let selectedMessages = new Set();
let currentMsgId = null;
let currentMsgFrom = null;
let currentMsgSubject = null;
let expiryEndTime = null;
let expiryTimer = null;
const EXPIRY_HOURS = 24;
const EXPIRY_MS = EXPIRY_HOURS * 60 * 60 * 1000;

// Clear any existing data on page load
window.addEventListener('load', () => {
    localStorage.clear();
    sessionStorage.clear();
    console.log('Cleared all cached data - Fresh session started');
});

function toast(msg, type = '') {
    const el = document.createElement('div');
    el.className = 'toast ' + type;
    const icons = { ok: '✦', err: '✕', warn: '⚠' };
    el.innerHTML = `<span style="color:${type === 'ok' ? 'var(--cyan)' : type === 'err' ? 'var(--magenta)' : 'var(--amber)'}">${icons[type] || 'ℹ'}</span> ${escapeHtml(msg)}`;
    document.getElementById('toasts').appendChild(el);
    setTimeout(() => {
        el.style.opacity = '0';
        el.style.transform = 'translateY(8px)';
        el.style.transition = 'all 0.25s';
        setTimeout(() => el.remove(), 260);
    }, 2800);
}

function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

function freshStart() {
    if (confirm('Start completely fresh? This will clear all current emails and generate a new inbox.')) {
        if (expiryTimer) clearInterval(expiryTimer);
        localStorage.clear();
        sessionStorage.clear();
        location.reload();
    }
}

async function generateInbox() {
    const btn = document.getElementById('btn-gen');
    btn.disabled = true;
    btn.innerHTML = '<div class="spin"></div> Conjuring…';
    try {
        const res = await fetch('/api/create_account', { method: 'POST' });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error);
        token = data.token;
        currentEmail = data.address;
        expiryEndTime = Date.now() + EXPIRY_MS;
        
        const addrEl = document.getElementById('email-addr');
        addrEl.textContent = currentEmail;
        addrEl.classList.remove('empty');
        document.getElementById('ebar').classList.add('live');
        document.getElementById('btn-copy').disabled = false;
        document.getElementById('btn-refresh').disabled = false;
        document.getElementById('btn-del').disabled = false;
        
        messages = [];
        selectedMessages.clear();
        
        startExpiryTimer();
        toast('Fresh inbox created! Now you can reply to emails.', 'ok');
        refreshInbox();
    } catch (e) {
        toast(e.message, 'err');
    } finally {
        btn.disabled = false;
        btn.innerHTML = '<span>⚡</span> Generate New Inbox';
    }
}

function startExpiryTimer() {
    if (expiryTimer) clearInterval(expiryTimer);
    document.getElementById('expiry-row').classList.add('visible');
    updateExpiryDisplay();
    expiryTimer = setInterval(updateExpiryDisplay, 1000);
}

function updateExpiryDisplay() {
    if (!expiryEndTime) return;
    const remaining = Math.max(0, expiryEndTime - Date.now());
    const pct = (remaining / EXPIRY_MS) * 100;
    
    const hours = Math.floor(remaining / 3600000);
    const mins = Math.floor((remaining % 3600000) / 60000);
    const secs = Math.floor((remaining % 60000) / 1000);
    const timeStr = `${String(hours).padStart(2,'0')}:${String(mins).padStart(2,'0')}:${String(secs).padStart(2,'0')}`;
    
    const fill = document.getElementById('expiry-fill');
    const txt = document.getElementById('expiry-txt');
    
    fill.style.width = pct + '%';
    txt.textContent = timeStr;
    
    fill.classList.remove('warn', 'danger');
    txt.classList.remove('warn', 'danger');
    if (pct <= 10) {
        fill.classList.add('danger');
        txt.classList.add('danger');
    } else if (pct <= 33) {
        fill.classList.add('warn');
        txt.classList.add('warn');
    }
    
    if (remaining === 0) {
        clearInterval(expiryTimer);
        toast('Inbox expired — generate a new one', 'warn');
        freshStart();
    }
}

async function refreshInbox() {
    if (!token) return;
    try {
        const res = await fetch('/api/get_messages', { 
            headers: { 'Authorization': token, 'X-Seq': '0' } 
        });
        if (res.status === 401) { 
            toast('Session expired, generate new inbox', 'err'); 
            return; 
        }
        const newMessages = await res.json();
        
        const existingIds = new Set(messages.map(m => m.id));
        for (const msg of newMessages) {
            if (!existingIds.has(msg.id)) {
                messages.unshift(msg);
            }
        }
        
        renderList();
    } catch (e) { 
        console.error(e); 
    }
}

function renderList() {
    const list = document.getElementById('mail-list');
    const countEl = document.getElementById('msg-count');
    countEl.textContent = messages.length + ' message' + (messages.length !== 1 ? 's' : '');
    
    const bulkControls = document.getElementById('bulk-controls');
    if (messages.length > 0) {
        bulkControls.style.display = 'flex';
    } else {
        bulkControls.style.display = 'none';
        selectedMessages.clear();
    }
    
    if (!messages.length) {
        list.innerHTML = `
            <div class="empty-state">
                <div class="empty-ico">📭</div>
                <div class="empty-ttl">No messages yet</div>
                <div class="empty-sub">Auto-refreshes every 10s.<br>Select any email and click reply to respond.</div>
            </div>`;
        updateSelectedCount();
        return;
    }
    
    list.innerHTML = messages.map((m, index) => {
        const spam = m._spam || { level: 'CLEAN' };
        const spamLabel = { CLEAN: '✓ CLEAN', LOW: '⚠ LOW', MEDIUM: '⚠ MEDIUM', HIGH: '✕ HIGH' };
        const timeAgo = new Date(m.createdAt).toLocaleString();
        const isChecked = selectedMessages.has(m.id);
        return `
        <div class="mail-item" data-id="${escapeHtml(m.id)}" data-index="${index}">
            <div class="mail-checkbox">
                <input type="checkbox" class="mail-checkbox-input" data-id="${escapeHtml(m.id)}" ${isChecked ? 'checked' : ''} onchange="toggleSelect('${escapeHtml(m.id)}', this.checked)">
            </div>
            <div class="mail-content" onclick="openMessage('${escapeHtml(m.id)}', this.closest('.mail-item'))">
                <div class="mail-item-top">
                    <div class="mail-from">${escapeHtml(m.from?.address || 'unknown')}</div>
                    <span class="spam-badge spam-${spam.level}">${spamLabel[spam.level] || spam.level}</span>
                </div>
                <div class="mail-subject">${escapeHtml(m.subject || '(no subject)')}</div>
                <div class="mail-time">${escapeHtml(timeAgo)}</div>
            </div>
            <button class="delete-single" onclick="deleteSingle('${escapeHtml(m.id)}', event)" title="Delete this email">🗑️</button>
        </div>`;
    }).join('');
    
    updateSelectedCount();
}

function toggleSelect(id, checked) {
    if (checked) {
        selectedMessages.add(id);
    } else {
        selectedMessages.delete(id);
    }
    updateSelectedCount();
    
    const selectAllCheckbox = document.getElementById('select-all-checkbox');
    if (selectAllCheckbox) {
        selectAllCheckbox.checked = selectedMessages.size === messages.length && messages.length > 0;
    }
}

function toggleSelectAll() {
    const selectAllCheckbox = document.getElementById('select-all-checkbox');
    if (selectAllCheckbox.checked) {
        messages.forEach(m => selectedMessages.add(m.id));
    } else {
        selectedMessages.clear();
    }
    renderList();
}

function selectBySpamLevel() {
    selectedMessages.clear();
    messages.forEach(m => {
        const spam = m._spam || { level: 'CLEAN' };
        if (spam.level === 'HIGH' || spam.level === 'MEDIUM') {
            selectedMessages.add(m.id);
        }
    });
    renderList();
    toast(`Selected ${selectedMessages.size} spam emails`, 'ok');
}

function updateSelectedCount() {
    const countSpan = document.getElementById('selected-count');
    const deleteBtn = document.getElementById('delete-selected-btn');
    if (countSpan) {
        countSpan.textContent = selectedMessages.size;
    }
    if (deleteBtn) {
        deleteBtn.disabled = selectedMessages.size === 0;
    }
    
    const selectAllCheckbox = document.getElementById('select-all-checkbox');
    if (selectAllCheckbox && messages.length > 0) {
        selectAllCheckbox.checked = selectedMessages.size === messages.length;
    }
}

function deleteSelected() {
    if (selectedMessages.size === 0) {
        toast('No messages selected', 'warn');
        return;
    }
    
    if (confirm(`Are you sure you want to delete ${selectedMessages.size} selected message(s)? This action cannot be undone.`)) {
        messages = messages.filter(m => !selectedMessages.has(m.id));
        selectedMessages.clear();
        renderList();
        
        if (currentMsgId && !messages.find(m => m.id === currentMsgId)) {
            document.getElementById('viewer-panel').innerHTML = `
                <div class="viewer-empty">
                    <div class="viewer-empty-ico">📩</div>
                    <div class="viewer-empty-txt">Message deleted. Select another message.</div>
                </div>`;
            currentMsgId = null;
        }
        
        toast(`Message(s) deleted successfully`, 'ok');
        updateSelectedCount();
    }
}

function deleteSingle(id, event) {
    event.stopPropagation();
    
    if (confirm('Delete this message? This action cannot be undone.')) {
        messages = messages.filter(m => m.id !== id);
        selectedMessages.delete(id);
        renderList();
        
        if (currentMsgId === id) {
            document.getElementById('viewer-panel').innerHTML = `
                <div class="viewer-empty">
                    <div class="viewer-empty-ico">📩</div>
                    <div class="viewer-empty-txt">Message deleted. Select another message.</div>
                </div>`;
            currentMsgId = null;
        }
        
        toast('Message deleted', 'ok');
    }
}

async function openMessage(id, el) {
    document.querySelectorAll('.mail-item').forEach(i => i.classList.remove('active'));
    if (el) {
        el.classList.add('active');
    }
    
    const panel = document.getElementById('viewer-panel');
    panel.innerHTML = `<div class="viewer-empty"><div class="spin spin-c" style="width:28px;height:28px;border-width:3px;"></div></div>`;
    
    try {
        const res = await fetch('/api/get_message/' + id, { 
            headers: { 'Authorization': token } 
        });
        if (!res.ok) throw new Error('Server returned ' + res.status);
        const msg = await res.json();
        currentMsgId = id;
        currentMsgFrom = msg.from ? msg.from.address : '';
        currentMsgSubject = msg.subject || '';
        
        const spam = msg._spam || { level: 'CLEAN', score: 0, flags: [] };
        const spamIcons = { CLEAN: '✓', LOW: '⚠', MEDIUM: '⚠', HIGH: '✕' };
        const spamTitles = { 
            CLEAN: 'No threats detected', 
            LOW: 'Low spam probability', 
            MEDIUM: 'Suspicious content detected', 
            HIGH: '⚠ High-risk — likely spam or phishing' 
        };
        const showAlert = spam.level !== 'CLEAN';
        
        let bodyHtml;
        if (msg.html && msg.html.length > 0) {
            bodyHtml = Array.isArray(msg.html) ? msg.html.join('') : msg.html;
        } else {
            bodyHtml = '<html><body style="font-family:monospace;padding:24px;color:#2d3748;background:#fff;white-space:pre-wrap;">'
                + escapeHtml(msg.text || '(No content)') + '</body></html>';
        }
        
        const blob = new Blob([bodyHtml], { type: 'text/html' });
        const blobUrl = URL.createObjectURL(blob);
        
        const reSubject = msg.subject ? 'Re: ' + msg.subject : 'Re: (no subject)';
        
        panel.innerHTML = `
            <div class="viewer-hd">
                <div class="viewer-subject">${escapeHtml(msg.subject || '(no subject)')}</div>
                <div class="viewer-meta">
                    <div class="meta-chip"><span class="lbl">From</span><span>${escapeHtml(currentMsgFrom)}</span></div>
                    <div class="meta-chip"><span class="lbl">Received</span><span>${new Date(msg.createdAt).toLocaleString()}</span></div>
                </div>
            </div>
            <div class="spam-alert level-${spam.level} ${showAlert ? 'show' : ''}" id="spam-alert">
                <div class="spam-alert-ttl">
                    <span>${spamIcons[spam.level]}</span>
                    ${spamTitles[spam.level]} &nbsp;<span style="opacity:0.6;font-size:10px;font-family:'JetBrains Mono',monospace">Score: ${spam.score}/100</span>
                </div>
                ${spam.flags.length ? '<div class="spam-flags">' + spam.flags.map(f => '▸ ' + escapeHtml(f)).join('<br>') + '</div>' : ''}
                <div class="spam-score-bar"><div class="spam-score-fill" style="width:0%"></div></div>
            </div>
            <div class="viewer-body">
                <iframe id="msg-iframe" sandbox="allow-popups allow-same-origin" style="width:100%;height:420px;border:none;"></iframe>
            </div>
            <div class="reply-section" id="reply-section">
                <div class="reply-toggle" onclick="toggleReply()">
                    <div class="reply-toggle-ttl">
                        <span>✉️</span> Reply to this Email
                    </div>
                    <span class="reply-toggle-icon">▼</span>
                </div>
                <div class="reply-body">
                    <div class="reply-inner">
                        <div class="reply-anon-note">
                            <strong>✉️ Working Reply System</strong> Your response will be sent from <strong>${escapeHtml(currentEmail)}</strong> to <strong>${escapeHtml(currentMsgFrom)}</strong>
                        </div>
                        <div class="reply-field-lbl">// to</div>
                        <div class="reply-to-display">${escapeHtml(currentMsgFrom)}</div>
                        <div class="reply-field-lbl">// subject</div>
                        <input class="reply-subject-inp" id="reply-subject" value="${escapeHtml(reSubject)}" />
                        <div class="reply-field-lbl">// your message</div>
                        <textarea class="reply-textarea" id="reply-body" placeholder="Type your reply here..."></textarea>
                        <div class="reply-footer">
                            <div class="reply-note-txt">✓ Real email being sent<br>✓ Your temp address as sender</div>
                            <button class="btn-send" id="btn-send" onclick="sendReply()">
                                <span>✉️</span> Send Reply
                            </button>
                        </div>
                    </div>
                </div>
            </div>`;
        
        const iframe = document.getElementById('msg-iframe');
        iframe.src = blobUrl;
        iframe.onload = () => URL.revokeObjectURL(blobUrl);
        
        setTimeout(() => {
            const fill = panel.querySelector('.spam-score-fill');
            if (fill) fill.style.width = spam.score + '%';
        }, 100);
        
    } catch (e) {
        panel.innerHTML = `
            <div class="viewer-empty">
                <div style="font-size:36px;opacity:0.25">⚠️</div>
                <div style="color:var(--magenta);font-size:12px;text-align:center;">Failed to load message<br><span style="color:var(--text-dim)">${escapeHtml(e.message)}</span></div>
            </div>`;
        toast('Failed to load message', 'err');
    }
}

function toggleReply() {
    const sec = document.getElementById('reply-section');
    if (sec) sec.classList.toggle('open');
}

async function sendReply() {
    if (!token || !currentMsgFrom) {
        toast('No message selected to reply to', 'warn');
        return;
    }
    
    const subject = document.getElementById('reply-subject').value.trim();
    const body = document.getElementById('reply-body').value.trim();
    
    if (!body) { 
        toast('Please write a message before sending', 'warn'); 
        return; 
    }
    
    const btn = document.getElementById('btn-send');
    const originalText = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<div class="spin"></div> Sending...';
    
    try {
        const res = await fetch('/api/send_reply', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'Authorization': token },
            body: JSON.stringify({ 
                to: currentMsgFrom, 
                subject: subject || 'Re: ' + currentMsgSubject, 
                text: body, 
                from: currentEmail 
            })
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Send failed');
        
        toast('✓ Reply sent successfully!', 'ok');
        document.getElementById('reply-body').value = '';
        
        // Close reply section after sending
        const sec = document.getElementById('reply-section');
        if (sec) sec.classList.remove('open');
        
    } catch (e) {
        toast('Failed to send: ' + e.message, 'err');
    } finally {
        btn.disabled = false;
        btn.innerHTML = originalText;
    }
}

function copyEmail() {
    if (!currentEmail) return;
    navigator.clipboard.writeText(currentEmail).then(() => {
        toast('Address copied to clipboard', 'ok');
    });
}

function deleteInbox() {
    if (!confirm('⚠️ WARNING: This will permanently delete ALL messages and your inbox. This action cannot be undone. Continue?')) return;
    freshStart();
}

setInterval(() => { 
    if (token) refreshInbox(); 
}, 10000);
</script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

GUERRILLA_API = "https://api.guerrillamail.com/ajax.php"

@app.route('/api/create_account', methods=['POST'])
def create_account():
    try:
        user = ''.join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(10))
        r1 = requests.get(GUERRILLA_API, params={'f': 'get_email_address', 'lang': 'en'}, timeout=10)
        if r1.status_code != 200:
            return jsonify({"error": "Mail server unavailable"}), 503
        init = r1.json()
        sid_token = init.get('sid_token', '')
        r2 = requests.get(GUERRILLA_API, params={
            'f': 'set_email_user',
            'email_user': user,
            'lang': 'en',
            'sid_token': sid_token
        }, timeout=10)
        set_data = r2.json()
        address = set_data.get('email_addr', '')
        sid_token = set_data.get('sid_token', sid_token)
        if not address:
            return jsonify({"error": "Could not generate address"}), 500
        local = address.split('@')[0]
        if not address.split('@')[-1].endswith('.com'):
            address = f"{local}@guerrillamailblock.com"
        return jsonify({"address": address, "token": sid_token, "seq": "0"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/get_messages')
def get_messages():
    sid_token = request.headers.get('Authorization')
    seq = request.headers.get('X-Seq', '0')
    if not sid_token:
        return jsonify([]), 401
    try:
        r = requests.get(GUERRILLA_API, params={
            'f': 'check_email',
            'seq': seq,
            'sid_token': sid_token
        }, timeout=10)
        if r.status_code != 200:
            return jsonify([]), r.status_code
        raw_list = r.json().get('list', [])
        msgs = []
        for m in raw_list:
            if str(m.get('mail_id', '0')) == '0':
                continue
            normalized = {
                'id': str(m.get('mail_id', '')),
                'subject': m.get('mail_subject', '(no subject)'),
                'from': {'address': m.get('mail_from', 'unknown@unknown.com')},
                'createdAt': m.get('mail_date', ''),
                'intro': m.get('mail_excerpt', ''),
            }
            normalized['_spam'] = analyze_spam(
                subject=normalized['subject'],
                from_address=normalized['from']['address'],
                text_content=normalized['intro']
            )
            msgs.append(normalized)
        return jsonify(msgs)
    except Exception as e:
        return jsonify([]), 500

@app.route('/api/get_message/<path:msg_id>')
def get_message(msg_id):
    sid_token = request.headers.get('Authorization')
    if not sid_token:
        return jsonify({"error": "Unauthorized"}), 401
    try:
        r = requests.get(GUERRILLA_API, params={
            'f': 'fetch_email',
            'email_id': msg_id,
            'sid_token': sid_token
        }, timeout=10)
        raw = r.json()
        body = raw.get('mail_body', '')
        is_html = bool(re.search(r'<[a-zA-Z]', body))
        msg = {
            'id': str(raw.get('mail_id', msg_id)),
            'subject': raw.get('mail_subject', '(no subject)'),
            'from': {'address': raw.get('mail_from', 'unknown@unknown.com')},
            'createdAt': raw.get('mail_date', ''),
            'html': [body] if is_html else [],
            'text': body if not is_html else '',
        }
        msg['_spam'] = analyze_spam(
            subject=msg['subject'],
            from_address=msg['from']['address'],
            text_content=body + ' ' + msg['subject']
        )
        return jsonify(msg)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/send_reply', methods=['POST'])
def send_reply():
    """Working email reply system using SMTP"""
    data = request.json
    to_email = data.get('to')
    subject = data.get('subject')
    body = data.get('text')
    from_email = data.get('from')
    
    if not to_email or not body:
        return jsonify({"error": "Missing required fields"}), 400
    
    # Use the temporary email as from address (your temp inbox)
    # Note: For production, you might want to use your SMTP credentials
    success, message = send_email_via_smtp(to_email, subject, body, from_email)
    
    if success:
        return jsonify({"success": True, "message": "Reply sent successfully"})
    else:
        return jsonify({"error": message}), 500

if __name__ == '__main__':
    app.run(debug=True, port=5000)