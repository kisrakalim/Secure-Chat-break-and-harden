import json
import os
import hmac
import threading
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256

USERS_FILE = "users.json"
PBKDF2_ITERATIONS = 200_000
LOCK = threading.Lock()


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, "r") as f:
        return json.load(f)


def save_users(users):
    with open(USERS_FILE, "w") as f:
        json.dump(users, f, indent=2)
    try:
        os.chmod(USERS_FILE, 0o600)
    except Exception:
        pass


def hash_password(password, salt):
    dk = PBKDF2(
        password.encode("utf-8"),
        salt,
        dkLen=32,
        count=PBKDF2_ITERATIONS,
        hmac_hash_module=SHA256,
    )
    return dk.hex()


def register_user(username, password):
    if len(password) < 8:
        return False
    with LOCK:
        users = load_users()
        if username in users:
            return False
        salt = os.urandom(16)
        users[username] = {
            "salt": salt.hex(),
            "hash": hash_password(password, salt),
        }
        save_users(users)
        return True


def verify_user(username, password):
    users = load_users()
    if username not in users:
        return False
    salt = bytes.fromhex(users[username]["salt"])
    return hmac.compare_digest(hash_password(password, salt), users[username]["hash"])
