import socket
import base64
import secrets
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15

from dh_params import P, G, derive_key
from crypto_utils_hardened import encrypt, decrypt


def send_msg(sock, data):
    """Send one framed, base64-encoded message."""
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    """Read one framed message. Returns raw bytes, or None if the peer closed."""
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())


def load_server_pubkey():
    path = input("Path to server's public key file (keys/server_rsa.pub): ").strip()
    if not path:
        path = "keys/server_rsa.pub"
    with open(path, "rb") as f:
        return RSA.import_key(f.read())


def create_socket(server_ip="localhost"):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((server_ip, 8080))
    return sock


def main():
    print("\n\t>>>>>>>>>> FAST-NUCES, Islamabad (HARDENED) <<<<<<<<<<\n\n")
    server_ip = input("Server IP (default localhost): ").strip() or "localhost"
    server_pub_key = load_server_pubkey()

    sock = create_socket(server_ip)
    reader = sock.makefile("rb")

    try:
        private = secrets.randbelow(P - 3) + 2
        public = pow(G, private, P)
        send_msg(sock, public.to_bytes(256, "big"))

        server_pub_bytes = recv_msg(reader)
        signature = recv_msg(reader)
        if server_pub_bytes is None or signature is None:
            print("Server closed the connection.")
            return

        signed_blob = P.to_bytes(256, "big") + G.to_bytes(4, "big") + server_pub_bytes
        try:
            pkcs1_15.new(server_pub_key).verify(SHA256.new(signed_blob), signature)
        except (ValueError, TypeError):
            print("[ABORT] SIGNATURE VERIFICATION FAILED - possible MITM attack!")
            return

        server_public = int.from_bytes(server_pub_bytes, "big")
        if not (2 <= server_public <= P - 2):
            print("[ABORT] Invalid DH public value received from server.")
            return

        shared = pow(server_public, private, P)
        key = derive_key(shared)
        print("Authenticated DH key established - signature verified OK.")

        for attempt in range(3):
            choice = input("1) Register  2) Login: ")
            username = input("Username: ")
            password = input("Password: ")
            action = "REGISTER" if choice == "1" else "LOGIN"
            send_msg(sock, encrypt(key, f"{action}|{username}|{password}".encode("utf-8")))

            reply = recv_msg(reader)
            if reply is None:
                print("Server closed the connection.")
                return
            try:
                reply_text = decrypt(key, reply).decode("utf-8")
            except ValueError:
                print("[ABORT] Integrity check failed on server reply!")
                return

            print(reply_text)
            if reply_text == "OK":
                break
        else:
            print("Too many failed attempts.")
            return

        while True:
            message = input("You (Client): ")
            send_msg(sock, encrypt(key, message.encode("utf-8")))

            if message == "bye":
                print("You disconnected from the chat.")
                break

            reply = recv_msg(reader)
            if reply is None:
                print("Server closed the connection.")
                break

            try:
                reply_text = decrypt(key, reply).decode("utf-8")
            except ValueError:
                print("[!] Integrity check failed on incoming message!")
                continue
            print(reply_text)
    finally:
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()
