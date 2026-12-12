from crypto_utils import encrypt, decrypt
import secrets
from dh_params import P, G, derive_key
import socket
import base64


def send_msg(sock, data):
    """Send one framed, base64-encoded message.

    Base64 + newline framing keeps binary data intact once AES is added:
    raw ciphertext is usually NOT valid UTF-8, and a TCP stream has no
    message boundaries. Base64 output is ASCII and never contains '\\n',
    so one line == one message.
    """
    sock.sendall(base64.b64encode(data) + b"\n")


def recv_msg(reader):
    """Read one framed message. Returns raw bytes, or None if the peer closed."""
    line = reader.readline()
    if not line:                 # empty read => connection closed by peer
        return None
    return base64.b64decode(line.strip())


def create_socket():
    # create the socket
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # setup an address
    server_address = ('localhost', 8080)
    sock.connect(server_address)
    return sock


def main():
    print("\n\t>>>>>>>>>> FAST-NUCES, Islamabad <<<<<<<<<<\n\n")
    # Create socket and connect to the server
    sock = create_socket()
    reader = sock.makefile('rb')     # buffered reader => no fixed-size recv truncation

    private = secrets.randbits(256)
    public = pow(G, private, P)
    send_msg(sock, public.to_bytes(256, 'big'))
    server_public = int.from_bytes(recv_msg(reader), 'big')
    shared = pow(server_public, private, P)
    key = derive_key(shared)

    try:
        for attempt in range(3):
            choice = input("1) Register  2) Login: ")
            username = input("Username: ")
            password = input("Password: ")
            action = "REGISTER" if choice == "1" else "LOGIN"
            send_msg(sock, encrypt(key, f"{action}|{username}|{password}".encode('utf-8')))
            reply = recv_msg(reader)
            if reply is None:
                print("Server closed the connection.")
                return
            reply = decrypt(key, reply).decode('utf-8')
            print(reply)
            if reply == "OK":
                break
        else:
            print("Too many failed attempts.")
            return

        while True:
            # Get user input
            message = input("You (Client): ")
            data = message.encode('utf-8')

            #  AES-encrypt outgoing message 
            send_msg(sock, encrypt(key, data))

            # If the client sends "bye", terminate the chat
            if message == "bye":
                print("You disconnected from the chat.")
                break

            # Receive response from server
            reply = recv_msg(reader)
            if reply is None:
                print("Server closed the connection.")
                break

            #  AES-decrypt incoming message
            reply = decrypt(key, reply)
            print(reply.decode('utf-8'))
            
    finally:
        # Close the socket after communication
        reader.close()
        sock.close()


if __name__ == "__main__":
    main()
