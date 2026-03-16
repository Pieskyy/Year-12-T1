from flask import Flask
from flask import request
from flask import redirect
from flask import session
import user_management as dbHandler

#CSRF Protection
from flask_wtf.csrf import CSRFProtect

#rate limits
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

#encryption
from hash import *
from data_handler import *

#2fa
import pyotp
from qrcode import QRCode
import os
import base64
from io import BytesIO
from flask import render_template


# Code snippet for logging a message
# app.logger.critical("message")

app = Flask(__name__)

#CSRF Protection
csrf = CSRFProtect(app)


#limit requests
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["200 per day", "50 per hour"],
    storage_uri="memory://",
)

#2fa
#code needs inital secret key setup
app.secret_key = 'my_secret_key'



@app.route("/success.html", methods=["POST", "GET", "PUT", "PATCH", "DELETE"])
def addFeedback():
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        return redirect(url, code=302)
    if request.method == "POST":
        feedback = request.form["feedback"]
        dbHandler.insertFeedback(feedback)
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")
    else:
        dbHandler.listFeedback()
        return render_template("/success.html", state=True, value="Back")


@app.route("/signup.html", methods=["POST", "GET", "PUT", "PATCH", "DELETE"])
def signup():
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        return redirect(url, code=302)
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        DoB = request.form.get("dob", "")

        try:
            # Validate password requirements and get an encoded bytes value (not a hash).
            # We do NOT hash the password here; hashing is handled in user_management.insertUser().
            _ = check_password(password)
        except (TypeError, ValueError) as err:
            # Render the form again with a helpful message.
            return render_template(
                "/weak_password.html",
                error=str(err),
                username=username,
                dob=DoB,
            )

        # Password is strong enough; store the user.
        dbHandler.insertUser(username, password, DoB)
        return render_template("/index.html")
    else:
        return render_template("/signup.html")


@app.route("/index.html", methods=["POST", "GET", "PUT", "PATCH", "DELETE"])
@app.route("/", methods=["POST", "GET"])
@limiter.limit("5 per minute")  # Add this line to limit login attempts
def home():
    user_secret = pyotp.random_base32() #generate the one-time passcode
    session['user_secret'] = user_secret 
    if request.method == "GET" and request.args.get("url"):
        url = request.args.get("url", "")
        return redirect(url, code=302)
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        isLoggedIn = dbHandler.retrieveUsers(username, password)
        if isLoggedIn:
            totp = pyotp.TOTP(user_secret)
            otp_uri = totp.provisioning_uri(name=username,issuer_name="AdamsecurePWA")
            qr = QRCode()
            qr.add_data(otp_uri)
            qr.make(fit=True)
            stream = BytesIO()
            qr.make_image(fill='black', back_color='white').save(stream)
            qr_code_b64 = base64.b64encode(stream.getvalue()).decode('utf-8')
            dbHandler.listFeedback()
            return render_template("/enable_2fa.html", qr_code=qr_code_b64)
            
            #return render_template("/success.html", value=username, state=isLoggedIn)
        else:
            return render_template("/index.html")
    else:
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
            else:
                return "Invalid OTP. Please try again.", 401
        else:
            return "Invalid OTP. Please try again.", 401

    # For GET requests, just show the 2FA page.
    return render_template('enable_2fa.html')


if __name__ == "__main__":
    app.config["TEMPLATES_AUTO_RELOAD"] = True
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.run(debug=False, host="0.0.0.0", port=5001) # set to true originally. MAKE FALSE
