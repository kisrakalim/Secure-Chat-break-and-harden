#!/usr/bin/env python3
"""
Offline password-RECOVERY re-test (not just verification).

Attempts to recover a BASELINE (single-round salted SHA-256) password and
a HARDENED (PBKDF2-HMAC-SHA256, 200,000 rounds) password from the SAME
wordlist, under the same conditions, and reports:
  - whether each password was actually recovered or not
  - total number of candidates tried
  - total execution duration

Edit the four values below to match your actual credentials.txt /
credentials_hardened.txt entries, and set WORDLIST_PATH to a wordlist
file (e.g. a slice of rockyou.txt) that contains the real test password
somewhere inside it (not necessarily at the very top).
"""
import hashlib
import time

# --- EDIT THESE to match your actual credential files ---
BASELINE_SALT_HEX = "6c5a7af9b4edf73f441137b53241a7ec"
BASELINE_TARGET   = "718b12d608930aece4b371783953ddecabc7fd122584b2d47029f314c3570c08"

HARDENED_SALT_HEX = "73dca4cf80c746355c7ef8ffb3986f2d"
HARDENED_TARGET   = "143f97a7399e86e642800b731ca8dcea2b6ea53c2f6151f8c4d0c3b69ed866de"

WORDLIST_PATH = "test_wordlist.txt"
PBKDF2_ROUNDS = 200_000


def crack_baseline(wordlist_path, salt_hex, target):
    salt = bytes.fromhex(salt_hex)
    start = time.time()
    tried = 0
    with open(wordlist_path, "r", errors="ignore") as f:
        for line in f:
            pwd = line.strip()
            if not pwd:
                continue
            tried += 1
            h = hashlib.sha256(salt + pwd.encode()).hexdigest()
            if h == target:
                return pwd, tried, time.time() - start
    return None, tried, time.time() - start


def crack_hardened(wordlist_path, salt_hex, target):
    salt = bytes.fromhex(salt_hex)
    start = time.time()
    tried = 0
    with open(wordlist_path, "r", errors="ignore") as f:
        for line in f:
            pwd = line.strip()
            if not pwd:
                continue
            tried += 1
            dk = hashlib.pbkdf2_hmac("sha256", pwd.encode(), salt, PBKDF2_ROUNDS, dklen=32)
            if dk.hex() == target:
                return pwd, tried, time.time() - start
    return None, tried, time.time() - start


print("=== BASELINE (single-round salted SHA-256) recovery attempt ===")
pwd, tried, dur = crack_baseline(WORDLIST_PATH, BASELINE_SALT_HEX, BASELINE_TARGET)
print(f"Result:   {'RECOVERED -> ' + pwd if pwd else 'NOT RECOVERED'}")
print(f"Attempts: {tried}")
print(f"Duration: {dur:.3f} seconds\n")

print("=== HARDENED (PBKDF2-HMAC-SHA256, 200,000 rounds) recovery attempt ===")
pwd2, tried2, dur2 = crack_hardened(WORDLIST_PATH, HARDENED_SALT_HEX, HARDENED_TARGET)
print(f"Result:   {'RECOVERED -> ' + pwd2 if pwd2 else 'NOT RECOVERED'}")
print(f"Attempts: {tried2}")
print(f"Duration: {dur2:.3f} seconds")

if pwd and pwd2:
    print(f"\nSame wordlist, same number of attempts ({tried}) -- "
          f"hardened took {dur2 / dur:.1f}x longer to recover the same password.")
