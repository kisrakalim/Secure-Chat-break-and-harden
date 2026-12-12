from Crypto.Cipher import AES


def encrypt(key, plaintext):
    """AES-256-GCM authenticated encryption: returns 16-byte nonce + 16-byte tag + ciphertext."""
    cipher = AES.new(key, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce + tag + ct


def decrypt(key, data):
    """Verify GCM authentication tag and decrypt. Raises ValueError if tampered."""
    if len(data) < 32:
        raise ValueError("Ciphertext too short")
    nonce, tag, ct = data[:16], data[16:32], data[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ct, tag)
