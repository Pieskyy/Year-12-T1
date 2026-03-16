import bcrypt # HASHING

def encode(password):
    password = password.encode("utf-8")
    hashed = bcrypt.hashpw(password, bcrypt.gensalt())
    return hashed.decode("utf-8")


def check_password(hashed, entered):
    try:
        # bcrypt expects bytes. Convert strings to bytes, but accept bytes too.
        if isinstance(entered, str):
            entered = entered.encode("utf-8")
        if isinstance(hashed, str):
            hashed = hashed.encode("utf-8")

        return bcrypt.checkpw(entered, hashed)

    except (ValueError, TypeError, AttributeError):
        # Happens if database contains invalid/old hashes or wrong types
        return False
    
# encode(password)-> takes a plain-text password, adds a random salt, hashes it,
#   and returns the hash as a string for safe database storage.
    
# check_password(hashed, entered) -> takes a stored hash and a password entered by the user,
#   re-hashes the entered password with the salt from the stored hash,
#   and returns True if they match, False otherwise.

# Using bcrypt ensures passwords are salted, slow to brute-force, and never stored in plain text