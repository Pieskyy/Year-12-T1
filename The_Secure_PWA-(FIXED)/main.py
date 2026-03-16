import os
import secrets
from datetime import timedelta
from io import BytesIO
import base64
import threading

from flask import Flask, request, session, render_template, redirect
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import pyotp
from qrcode import QRCode

import user_management as dbHandler


app = Flask(__name__)
csrf = CSRFProtect(app) # CSRF protection

# SECRET KEY (not really secure but whatever)
SECRET_KEY = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
app.secret_key = SECRET_KEY

# RATE LIMITING
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://"
)

# SESSION MANAGEMENT - Set session to expire after 30 minutes of inactivity
app.permanent_session_lifetime = timedelta(minutes=30)

@app.before_request
def make_session_permanent():
    session.permanent = True

# SECURITY HEADERS - Set security headers to mitigate common web vulnerabilities
@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY' # Prevent clickjacking
    response.headers['Content-Security-Policy'] = ( # CSP to prevent XSS and other injection attacks
        "default-src 'self'; "
        "script-src 'self'; "
        "style-src 'self'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none'; "
        "form-action 'self';"
    )
    return response

# INPUT SANITIZATION FUNCTION
def sanitize_input(input_str, max_length=255, allow_html=False):
    if not input_str:
        return ""
    
    # Convert to string if not already
    input_str = str(input_str)
    
    # Remove null bytes and other dangerous characters
    input_str = input_str.replace('\x00', '').replace('\r', '').replace('\n', '')
    
    # Limit length to prevent buffer overflow
    input_str = input_str[:max_length]
    
    # Trim whitespace
    input_str = input_str.strip()
    
    if not allow_html:
        # Use HTML escaping for XSS prevention (same as make_web_safe)
        from hash import make_web_safe
        input_str = make_web_safe(input_str)
    
    return input_str

# URL WHITELIST FOR REDIRECTS
ALLOWED_REDIRECTS = ["/", "/signup.html", "/success.html"]

# ROUTES 
@app.route("/success.html", methods=["POST", "GET"])
def addFeedback():
    url = request.args.get("url", "")
    if url not in ALLOWED_REDIRECTS: # Open redirect prevention
        url = None

    if request.method == "POST":
        feedback = request.form.get("feedback", "")
        # Sanitize input to prevent XSS and other injection attacks
        feedback = sanitize_input(feedback, max_length=1000)
        dbHandler.insertFeedback(feedback)  # XSS safe
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")
    else:
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")


@app.route("/signup.html", methods=["POST", "GET"])
def signup():
    url = request.args.get("url", "")
    if url not in ALLOWED_REDIRECTS:
        url = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        dob = request.form.get("dob", "")
        
        # Sanitize inputs to prevent XSS and injection attacks
        username = sanitize_input(username, max_length=50)
        dob = sanitize_input(dob, max_length=20)
        
        try:
            dbHandler.validate_password(password)  # Password validation
        except Exception as err:
            return render_template("/weak_password.html", error=str(err), username=username, dob=dob)

        dbHandler.insertUser(username, password, dob)  # HASHING
        return render_template("/index.html")
    else:
        return render_template("/signup.html")


@app.route("/", methods=["POST", "GET"])
@app.route("/index.html", methods=["POST", "GET"])
@limiter.limit("10 per minute")
def home():
    url = request.args.get("url", "")
    if url not in ALLOWED_REDIRECTS:
        url = None

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        
        # Sanitize inputs to prevent XSS and injection attacks
        username = sanitize_input(username, max_length=50)

        if dbHandler.retrieveUsers(username, password):
            session['username'] = username

            existing_secret = dbHandler.getUserTwoFASecret(username)
            if existing_secret:
                # User has 2FA enabled, require verification
                user_secret = existing_secret
                session['user_secret'] = user_secret
                dbHandler.listFeedback()
                return render_template("/enable_2fa.html")  # No QR, just verify
            else:
                # No 2FA, login directly
                dbHandler.listFeedback()
                return render_template("/success.html", state=True, value="Welcome")
        else:
            return render_template("/index.html")
    else:
        return render_template("/index.html")


@app.route("/enable_2fa.html", methods=["POST", "GET"])
@csrf.exempt
def enable_2fa():
    if request.method == "POST":
        otp_input = request.form.get("otp", "")
        user_secret = session.get("user_secret")
        username = session.get("username")

        if user_secret and username:
            totp = pyotp.TOTP(user_secret)
            if totp.verify(otp_input):
                dbHandler.setUserTwoFASecret(username, user_secret)
                return render_template("/success.html")
            else:
                return "Invalid OTP. Please try again.", 401
        else:
            return "Invalid OTP. Please try again.", 401

    return render_template("/enable_2fa.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


@app.route("/setup_2fa")
def setup_2fa():
    if 'username' not in session:
        return redirect("/")
    username = session['username']
    existing_secret = dbHandler.getUserTwoFASecret(username)
    if existing_secret:
        return "2FA already enabled"
    user_secret = pyotp.random_base32()
    session['user_secret'] = user_secret
    totp = pyotp.TOTP(user_secret)
    otp_uri = totp.provisioning_uri(name=username, issuer_name="AdamsecurePWA")
    qr = QRCode()
    qr.add_data(otp_uri)
    qr.make(fit=True)
    stream = BytesIO()
    qr.make_image(fill='black', back_color='white').save(stream)
    qr_code_b64 = base64.b64encode(stream.getvalue()).decode('utf-8')
    return render_template("/enable_2fa.html", qr_code=qr_code_b64)


if __name__ == "__main__":
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    print("http://0.0.0.0:5001")
    app.run(debug=False, host="0.0.0.0", port=5001)