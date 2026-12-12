import socket
import threading
import base64
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Hash import SHA256
from dh_params import P, G

LISTEN_PORT = 9090
REAL_SERVER_IP = "127.0.0.1"
REAL_SERVER_PORT = 8080

# Generate Attacker's Rogue RSA-2048 Key
attacker_rsa = RSA.generate(2048)

def send_msg(sock, data):
    sock.sendall(base64.b64encode(data) + b"\n")

def recv_msg(reader):
    line = reader.readline()
    if not line:
        return None
    return base64.b64decode(line.strip())

def handle_connection(client_sock, addr):
    print(f"[+] Victim (hardened) client connected from {addr}")
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.connect((REAL_SERVER_IP, REAL_SERVER_PORT))

    c_reader = client_sock.makefile("rb")
    s_reader = server_sock.makefile("rb")

    try:
        # 1. Forward client's DH public value to real server
        raw_client_pub = recv_msg(c_reader)
        if not raw_client_pub:
            return
        print(f"[+] Intercepted client DH public value ({len(raw_client_pub)} bytes) -> forwarding to server...")
        send_msg(server_sock, raw_client_pub)

        # 2. Capture genuine server DH public value and genuine RSA signature
        real_server_pub = recv_msg(s_reader)
        real_server_sig = recv_msg(s_reader)
        if not real_server_pub or not real_server_sig:
            print("[-] Did not receive complete handshake from server.")
            return
        print(f"[+] Captured REAL server DH pub ({len(real_server_pub)} B) & RSA signature ({len(real_server_sig)} B).")

        # 3. Forge rogue DH public value + sign with Attacker's Rogue RSA Private Key
        forged_dh_int = pow(G, 987654321, P)
        forged_server_pub = forged_dh_int.to_bytes(256, "big")
        signed_blob = P.to_bytes(256, "big") + G.to_bytes(4, "big") + forged_server_pub
        forged_sig = pkcs1_15.new(attacker_rsa).sign(SHA256.new(signed_blob))

        print("[*] Injecting FORGED DH public value + ROGUE RSA signature to victim client...")
        send_msg(client_sock, forged_server_pub)
        send_msg(client_sock, forged_sig)

        # 4. Check if client aborts or continues
        client_sock.settimeout(3.0)
        next_data = c_reader.readline()
        if not next_data:
            print("[+] SUCCESS: Victim client rejected forged signature and ABORTED connection immediately!")
        else:
            print(f"[!] Unexpected data from client: {next_data[:40]}")
    except Exception as e:
        print(f"[+] Handshake terminated (Client rejected forged signature): {e}")
    finally:
        client_sock.close()
        server_sock.close()

def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN_PORT))
    srv.listen(5)
    print(f"[*] Hardened-protocol MITM proxy listening on 0.0.0.0:{LISTEN_PORT}")
    print(f"[*] Forwarding to real server {REAL_SERVER_IP}:{REAL_SERVER_PORT}")
    while True:
        c_sock, addr = srv.accept()
        threading.Thread(target=handle_connection, args=(c_sock, addr), daemon=True).start()

if __name__ == "__main__":
    main()
