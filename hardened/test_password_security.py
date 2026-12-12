import hashlib
import os
import time
from user_store_hardened import hash_password, PBKDF2_ITERATIONS

password = "LabTest2026"
salt = os.urandom(16)
rounds = 20

print("=== PHASE D: PASSWORD SECURITY COMPARISON ===")

start = time.perf_counter()

for _ in range(rounds):
    hashlib.sha256(salt + password.encode()).hexdigest()

baseline = (time.perf_counter() - start) / rounds

start = time.perf_counter()

for _ in range(rounds):
    hash_password(password, salt)

hardened = (time.perf_counter() - start) / rounds

print("\nBaseline: Salted SHA-256")
print(f"Average time: {baseline:.9f} seconds")

print("\nHardened: PBKDF2-HMAC-SHA256")
print("Iterations:", PBKDF2_ITERATIONS)
print(f"Average time: {hardened:.9f} seconds")

print(f"\nCost increase: {hardened / baseline:.2f}x")
print("PASS: Password security comparison completed")
