import json
import os
import hashlib
import hmac
import threading

USERS_FILE = "users.json"
LOCK = threading.Lock()          # Lock to ensure thread-safe access to the users file

def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r") as f:
        return json.load(f)


def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2)


def hash_password(password, salt):
    return hashlib.sha256(salt + password.encode('utf-8')).hexdigest()


def register_user(username, password):
    with LOCK:
        users = load_users()
        if username in users:
            return False
        salt = os.urandom(16)
        users[username] = {"salt": salt.hex(), "hash": hash_password(password, salt)}
        save_users(users)
        return True


def verify_user(username, password):
    users = load_users()
    if username not in users:
        return False
    salt = bytes.fromhex(users[username]["salt"])
    return hmac.compare_digest(hash_password(password, salt), users[username]["hash"])