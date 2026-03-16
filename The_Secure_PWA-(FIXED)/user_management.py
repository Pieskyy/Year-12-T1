import sqlite3 as sql
import time
import random
from hash import encode, check_password


def insertUser(username, password, DoB):
    # Security: Race Conditions - Database inserts can have race conditions in concurrent environments.
    # Use transactions and unique constraints to prevent duplicate users or data corruption.
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    hashed_password = encode(password)   # hash password before storing

    cur.execute(
        "INSERT INTO users (username,password,dateOfBirth) VALUES (?,?,?)",
        (username, hashed_password, DoB),
    )

    con.commit()
    con.close()


def retrieveUsers(username, password):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    cur.execute("SELECT password FROM users WHERE username = ?", (username,))
    result = cur.fetchone()

    if result is None:
        con.close()
        return False

    storedHash = result[0]
    if isinstance(storedHash, (bytes, bytearray)):
        # Some older records may be stored as bytes; normalize to str for bcrypt.
        storedHash = storedHash.decode("utf-8", errors="ignore")

    # Plain text visitor log (as requested by project)
    # Security: Race Conditions - File operations can have race conditions in multi-threaded apps.
    # Use file locking or atomic operations to prevent concurrent access issues.
    with open("visitor_log.txt", "r") as file:
        number = int(file.read().strip())
        number += 1

    with open("visitor_log.txt", "w") as file:
        file.write(str(number))

    # Simulate response delay
    time.sleep(random.randint(80, 90) / 1000)

    match = check_password(storedHash, password)

    con.close()

    if match:
        return True
    else:
        return False


def insertFeedback(feedback):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    cur.execute("INSERT INTO feedback (feedback) VALUES (?)", (feedback,))
    con.commit()
    con.close()


def listFeedback():
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    data = cur.execute("SELECT * FROM feedback").fetchall()

    con.close()

    f = open("templates/partials/success_feedback.html", "w")

    f.write('<html lang="en">')

    for row in data:
        if "<" not in row[1]:      # basic XSS check used in your original code
            f.write("<p>\n")
            f.write(f"{row[1]}\n")
            f.write("</p>\n")

    f.write("</html>")
    f.close()