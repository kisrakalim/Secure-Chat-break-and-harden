from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from dh_params import P, G
import secrets

private_key = RSA.generate(2048)
public_key = private_key.publickey()

dh_private = secrets.randbelow(P - 3) + 2
dh_public = pow(G, dh_private, P)

data = (
    P.to_bytes(256, "big")
    + G.to_bytes(4, "big")
    + dh_public.to_bytes(256, "big")
)

signature = pkcs1_15.new(private_key).sign(
    SHA256.new(data)
)

print("=== PHASE D: RSA SIGNATURE TEST ===")
print("RSA key size:", private_key.size_in_bits())

print("\nTEST 1: Original signed DH data")

pkcs1_15.new(public_key).verify(
    SHA256.new(data), signature
)

print("PASS: Signature verified")

print("\nTEST 2: Modified signed DH data")

modified = bytearray(data)
modified[-1] ^= 1

try:
    pkcs1_15.new(public_key).verify(
        SHA256.new(bytes(modified)), signature
    )
    print("FAIL: Modified data accepted")
except (ValueError, TypeError):
    print("PASS: Signature verification failed")
    print("Modified DH data rejected")

