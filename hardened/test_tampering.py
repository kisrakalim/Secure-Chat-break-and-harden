
from crypto_utils_hardened import encrypt, decrypt
import os

key = os.urandom(32)
message = b"Secure Chat Test Message"

encrypted = encrypt(key, message)

print("=== PHASE D: AES-GCM INTEGRITY TEST ===")
print("Original message:", message.decode())

print("\nTEST 1: Normal ciphertext")

result = decrypt(key, encrypted)
assert result == message

print("Decrypted message:", result.decode())
print("PASS: Valid ciphertext accepted")

print("\nTEST 2: Modified ciphertext")

tampered = bytearray(encrypted)
tampered[-1] ^= 1

try:
    decrypt(key, bytes(tampered))
    print("FAIL: Modified ciphertext accepted")
except ValueError as e:
    print("Error:", e)
    print("PASS: Tampered ciphertext rejected")

print("\nTEST 3: Modified authentication tag")

tampered = bytearray(encrypted)
tampered[16] ^= 1

try:
    decrypt(key, bytes(tampered))
    print("FAIL: Modified tag accepted")
except ValueError as e:
    print("Error:", e)
    print("PASS: Modified authentication tag rejected")

