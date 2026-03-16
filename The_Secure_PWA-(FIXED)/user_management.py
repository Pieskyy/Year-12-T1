import sqlite3 as sql
import time
import random
import threading
from hash import encode, check_password, make_web_safe, password_bytes

# THREAD LOCKS FOR RACE CONDITION PREVENTION
feedback_lock = threading.Lock()
visitor_lock = threading.Lock()

# USER MANAGEMENT
def insertUser(username, password, DoB): # Insert user with hashed password, SQL injection safe
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    hashed_password = encode(password)  # HASHING
    cur.execute( # SQL injection safe with parameterized query
        (username, hashed_password, DoB),  # SQL injection safe
    )
    con.commit()
    con.close()

def retrieveUsers(username, password): # Retrieve user and check password, SQL injection safe
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute("SELECT password FROM users WHERE username = ?", (username,))
    result = cur.fetchone()
    if result is None:
        con.close()
        return False
    storedHash = result[0]
    if isinstance(storedHash, (bytes, bytearray)):
        storedHash = storedHash.decode("utf-8", errors="ignore")
    match = check_password(storedHash, password)  # HASHING check
    con.close()
    return match

def getUserTwoFASecret(username): # 2Fa
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute("SELECT twofa_secret FROM users WHERE username = ?", (username,))
    result = cur.fetchone()
    con.close()
    if result and result[0]:
        return result[0]
    return None

def setUserTwoFASecret(username, secret): # 2FA
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    cur.execute("UPDATE users SET twofa_secret = ? WHERE username = ?", (secret, username))
    con.commit()
    con.close()

def validate_password(password): # Password validation with exceptions
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain at least one uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError("Password must contain at least one lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one number")
    if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
        raise ValueError("Password must contain at least one special character")

# FEEDBACK MANAGEMENT
def insertFeedback(feedback): # Insert feedback safely with sanitization, SQL injection safe
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    safe_feedback = make_web_safe(feedback)  # XSS prevention
    cur.execute("INSERT INTO feedback (feedback) VALUES (?)", (safe_feedback,))
    con.commit()
    con.close()

def listFeedback(): # List feedback with sanitization, SQL injection safe, race condition protected
    con = sql.connect("database_files/database.db")
    cur = con.cursor()
    data = cur.execute("SELECT * FROM feedback").fetchall()
    con.close()
    
    # Use thread lock to prevent race conditions when writing to file
    with feedback_lock:
        with open("templates/partials/success_feedback.html", "w") as f:
            f.write('<html lang="en">')
            for row in data:
                safe_feedback = make_web_safe(row[1])  # XSS prevention
                f.write(f"<p>{safe_feedback}</p>\n")
            f.write("</html>")
        

def increment_visitor_count(): 
    # Race condition protected visitor counting
    # Use thread lock to prevent race conditions in visitor count updates
    with visitor_lock:
        con = sql.connect("database_files/database.db")
        cur = con.cursor()
        cur.execute("CREATE TABLE IF NOT EXISTS visitor_log(count INTEGER)")
        cur.execute(
            "INSERT INTO visitor_log(count) SELECT 0 WHERE NOT EXISTS(SELECT 1 FROM visitor_log)"
        )
        cur.execute("UPDATE visitor_log SET count = count + 1")
        con.commit()
        con.close()