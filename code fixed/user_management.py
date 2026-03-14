import sqlite3 as sql
import time
import random
import bcrypt  # Import bcrypt library for secure password hashing


def insertUser(username, password, DoB):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    # HASHING CODE
    # This converts the plain password into bytes (bcrypt requires bytes not strings)
    password_bytes = password.encode()

    # This generates a random salt and hashes the password
    # bcrypt.gensalt() creates the salt
    # bcrypt.hashpw() combines the password and salt to create a secure hash
    hashed_password = bcrypt.hashpw(password_bytes, bcrypt.gensalt())

    # Store the hashed password instead of the plain text password
    cur.execute(
        "INSERT INTO users (username,password,dateOfBirth) VALUES (?,?,?)",
        (username, hashed_password, DoB),
    )

    con.commit()
    con.close()


def retrieveUsers(username, password):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    # Secure query using parameterized SQL to prevent SQL injection
    cur.execute("SELECT password FROM users WHERE username = ?", (username,))
    result = cur.fetchone()

    # If username does not exist
    if result is None:
        con.close()
        return False

    # Retrieve stored hashed password from database
    stored_hash = result[0]

    # HASH VERIFICATION CODE
    # Convert entered password to bytes
    password_bytes = password.encode()

    # bcrypt.checkpw compares the entered password with the stored hashed password
    # It hashes the entered password again and checks if the hashes match
    if bcrypt.checkpw(password_bytes, stored_hash):

        # Plain text log of visitor count as requested by Unsecure PWA management
        with open("visitor_log.txt", "r") as file:
            number = int(file.read().strip())
            number += 1

        with open("visitor_log.txt", "w") as file:
            file.write(str(number))

        # Simulate response time of heavy app for testing purposes
        time.sleep(random.randint(80, 90) / 1000)

        con.close()
        return True
    else:
        con.close()
        return False


def insertFeedback(feedback):
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    # Parameterized query prevents SQL injection attacks
    cur.execute("INSERT INTO feedback (feedback) VALUES (?)", (feedback,))

    con.commit()
    con.close()


def listFeedback():
    con = sql.connect("database_files/database.db")
    cur = con.cursor()

    data = cur.execute("SELECT * FROM feedback").fetchall()

    con.close()

    f = open("templates/partials/success_feedback.html", "w")

    for row in data:
        f.write("<p>\n")
        f.write(f"{row[1]}\n")
        f.write("</p>\n")

    f.close()