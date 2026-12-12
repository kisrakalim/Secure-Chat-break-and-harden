import socket
import threading
import base64
import secrets
import os
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from dh_params import P, G, derive_key
from crypto_utils_hardened import encrypt, decrypt
from user_store_hardened import register_user, verify_user

KEY_DIR = "keys"


def send_msg(sock, data):
    """Send one framed, base64-encoded message."""
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    """Read one framed message. Returns raw bytes, or None if the peer closed."""
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def load_or_create_server_keys():
    os.makedirs(KEY_DIR, exist_ok=True)
    priv_path = os.path.join(KEY_DIR, "server_rsa.pem")
    pub_path = os.path.join(KEY_DIR, "server_rsa.pub")
    if os.path.exists(priv_path):
        priv = RSA.import_key(open(priv_path, "rb").read())
    else:
        priv = RSA.generate(2048)
        with open(priv_path, "wb") as f:
            f.write(priv.export_key())
        with open(pub_path, "wb") as f:
            f.write(priv.publickey().export_key())
        try:
            os.chmod(priv_path, 0o600)
        except Exception:
            pass
    return priv


def authenticate(client_socket, reader, key):
    for attempt in range(3):
        data = recv_msg(reader)
        if data is None:
            return None
        try:
            parts = decrypt(key, data).decode("utf-8").split("|", 2)
        except ValueError:
            print("[!] Integrity check failed during authentication.")
            return None

        if len(parts) != 3:
            send_msg(client_socket, encrypt(key, b"FAIL"))
            continue

        action, username, password = parts
        if action == "REGISTER" and register_user(username, password):
            send_msg(client_socket, encrypt(key, b"OK"))
            return username
        if action == "LOGIN" and verify_user(username, password):
            send_msg(client_socket, encrypt(key, b"OK"))
            return username
        send_msg(client_socket, encrypt(key, b"FAIL"))
    return None


def handle_client(client_socket, client_address, server_rsa_priv):
    reader = client_socket.makefile("rb")
    try:
        raw_client_pub = recv_msg(reader)
        if raw_client_pub is None:
            return
        client_public = int.from_bytes(raw_client_pub, "big")
        if not (2 <= client_public <= P - 2):
            print(f"[{client_address}] Invalid DH public value rejected.")
            return

        private = secrets.randbelow(P - 3) + 2
        public = pow(G, private, P)
        server_pub_bytes = public.to_bytes(256, "big")

        signed_blob = P.to_bytes(256, "big") + G.to_bytes(4, "big") + server_pub_bytes
        signature = pkcs1_15.new(server_rsa_priv).sign(SHA256.new(signed_blob))

        send_msg(client_socket, server_pub_bytes)
        send_msg(client_socket, signature)

        shared = pow(client_public, private, P)
        key = derive_key(shared)
        print(f"[{client_address}] Authenticated DH key established.")

        username = authenticate(client_socket, reader, key)
        if username is None:
            print(f"Client {client_address} failed authentication.")
            return
        print(f"{username} logged in.")

        while True:
            data = recv_msg(reader)
            if data is None:
                print(f"Client {client_address} disconnected.")
                break

            try:
                message = decrypt(key, data).decode("utf-8")
            except ValueError:
                print(f"[{client_address}] INTEGRITY CHECK FAILED - tampered packet dropped.")
                continue

            if message == "bye":
                print(f"Client {client_address} left the chat.")
                break

            print("Client:", message)
            response = input("You (Server): ")
            out = ("Server: " + response).encode("utf-8")
            send_msg(client_socket, encrypt(key, out))
    finally:
        reader.close()
        client_socket.close()


def main():
    print("\n\t>>>>>>>>>> FAST-NUCES, Islamabad (HARDENED) <<<<<<<<<<\n\n")
    server_rsa_priv = load_or_create_server_keys()
    print("Server RSA public key fingerprint (share keys/server_rsa.pub out-of-band):")
    print(SHA256.new(server_rsa_priv.publickey().export_key()).hexdigest())

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind(("", 8080))
    server_socket.listen(5)
    print("Server listening on port 8080. Waiting for connections...\n")

    try:
        while True:
            client_socket, client_address = server_socket.accept()
            print("Connected:", client_address)
            thread = threading.Thread(
                target=handle_client,
                args=(client_socket, client_address, server_rsa_priv),
                daemon=True,
            )
            thread.start()
    except KeyboardInterrupt:
        print("\nServer shutting down.")
    finally:
        server_socket.close()


if __name__ == "__main__":
    main()
