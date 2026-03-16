from flask import Flask, request, redirect, session, render_template
import user_management as dbHandler
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from hash import *
from data_handler import *
import pyotp
from qrcode import QRCode
import os
import base64
from io import BytesIO
from urllib.parse import urlparse, urljoin

app = Flask(__name__)

# ----------------------------
# Security / Session Config
# ----------------------------
app.config['SESSION_TYPE'] = 'filesystem'
app.config['SESSION_PERMANENT'] = True
app.config['PERMANENT_SESSION_LIFETIME'] = 3600  # 1 hour
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

csrf = CSRFProtect(app)

# Rate limiter
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

# Secret key for sessions
app.secret_key = os.environ.get('SECRET_KEY', 'my_secret_key')

# Clickjacking / MIME headers
@app.after_request
def add_security_headers(response):
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-XSS-Protection'] = '1; mode=block'
    return response

# ----------------------------
# Helper: safe redirect
# ----------------------------
def is_safe_url(target):
    """
    Check if a URL is safe for redirect: either relative or same host
    """
    host_url = request.host_url  # e.g., http://127.0.0.1:5001/
    test_url = urljoin(host_url, target)  # converts relative URLs to absolute
    parsed_url = urlparse(test_url)
    ref_url = urlparse(host_url)
    return parsed_url.scheme in ("http", "https") and parsed_url.netloc == ref_url.netloc

def safe_redirect(target, default="/"):
    host_url = request.host_url
    full_url = urljoin(host_url, target)  # convert relative to absolute
    parsed_url = urlparse(full_url)
    ref_url = urlparse(host_url)
    if parsed_url.scheme in ("http", "https") and parsed_url.netloc == ref_url.netloc:
        return redirect(full_url)  # use the resolved absolute URL
    return redirect(default)

# ----------------------------
# Routes
# ----------------------------
@app.route("/success.html", methods=["POST", "GET"])
def addFeedback():
    if request.method == "GET" and request.args.get("url"):
        return safe_redirect(request.args.get("url"))

    if request.method == "POST":
        feedback = request.form.get("feedback", "")
        dbHandler.insertFeedback(feedback)
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")

    dbHandler.listFeedback()
    return render_template("/success.html", state=True, value="Back")

@app.route("/signup.html", methods=["POST", "GET"])
def signup():
    if request.method == "GET" and request.args.get("url"):
        return safe_redirect(request.args.get("url"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        DoB = request.form.get("dob", "")

        try:
            _ = check_password(password)
        except (TypeError, ValueError) as err:
            return render_template(
                "/weak_password.html",
                error=str(err),
                username=username,
                dob=DoB,
            )

        dbHandler.insertUser(username, password, DoB)
        return render_template("/index.html")

    return render_template("/signup.html")

@app.route("/index.html", methods=["POST", "GET"])
@app.route("/", methods=["POST", "GET"])
@limiter.limit("5 per minute")
def home():
    user_secret = pyotp.random_base32()
    session['user_secret'] = user_secret

    if request.method == "GET" and request.args.get("url"):
        return safe_redirect(request.args.get("url"))

    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        isLoggedIn = dbHandler.retrieveUsers(username, password)

        if isLoggedIn:
            totp = pyotp.TOTP(user_secret)
            otp_uri = totp.provisioning_uri(name=username, issuer_name="AdamsecurePWA")
            qr = QRCode()
            qr.add_data(otp_uri)
            qr.make(fit=True)
            stream = BytesIO()
            qr.make_image(fill='black', back_color='white').save(stream)
            qr_code_b64 = base64.b64encode(stream.getvalue()).decode('utf-8')
            dbHandler.listFeedback()
            return render_template("/enable_2fa.html", qr_code=qr_code_b64)
        else:
            return render_template("/index.html")

    return render_template("/index.html")

@app.route('/enable_2fa.html', methods=['POST', 'GET'])
@csrf.exempt
def enable_2fa():
    if request.method == 'POST':
        otp_input = request.form.get('otp', '')
        user_secret = session.get('user_secret')
        if user_secret:
            totp = pyotp.TOTP(user_secret)
            if totp.verify(otp_input):
                return render_template('success.html')
            return "Invalid OTP. Please try again.", 401
        return "Invalid OTP. Please try again.", 401

    return render_template('enable_2fa.html')

# ----------------------------
# Main
# ----------------------------
if __name__ == "__main__":
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.run(debug=False, host="0.0.0.0", port=5001)