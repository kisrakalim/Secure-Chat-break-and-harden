# Secure Chat: Build It, Break It, Harden It

A client-server chat written in Python, built with Diffie-Hellman key exchange and AES encryption, then attacked and hardened by the same three-person team. It was our semester project for **CY2004 Cyber Security** at FAST-NUCES, Islamabad.

The point of the project was not to ship a chat app. It was to see how a design that "uses encryption" can still fail, and to measure what the fixes actually change.

![Before and after: man-in-the-middle against the baseline and the hardened build](screenshots/mitm_before_after.png)

## What we found

| | Baseline | Hardened |
|---|---|---|
| Key exchange | Diffie-Hellman, RFC 3526 Group 14 (2048-bit), unauthenticated | Same group; the server's DH value is signed with RSA-2048 and the client verifies it, plus a `2 <= y <= p-2` range check |
| Session key | SHA-256 of the shared secret | HKDF-SHA256 with a fixed salt and context string |
| Message protection | AES-256-CBC, no integrity check | AES-256-GCM, tampered ciphertext and tags are rejected |
| Password storage | SHA-256(salt + password) | PBKDF2-HMAC-SHA256, 200,000 iterations, 16-byte salt, minimum 8 characters |
| Credential file | Default permissions | Mode `0600` on Linux |

**Man-in-the-middle.** Against the baseline, a relay that ran its own Diffie-Hellman exchange with each side derived two separate keys and read a registration request and a chat message in plain text. Against the hardened build, the same positioning let the relay capture the genuine signed handshake, but when it substituted a forged DH value with a rogue signature, the client rejected it and aborted before sending any credentials (`hardened/mitm_proxy_hardened.py`).

**Offline password cracking.** In a matched test with the same attempt budget, the baseline password was recovered in 6 attempts (0.002 s) while the hardened credential was not recovered in 10 attempts (0.879 s). In an averaged benchmark PBKDF2 cost about 220 times more per guess than the single SHA-256 round. A 60-second John the Ripper run with `rockyou.txt` against the hardened record recovered nothing. These are short, controlled tests, so they show the direction of the improvement and not resistance to an unlimited attack.

**What encryption alone did not do.** A Wireshark capture of the baseline shows only the two Diffie-Hellman public values followed by ciphertext, so a passive eavesdropper learns nothing. That is exactly why the weakness is easy to miss: the attack that worked was an active one.

![Wireshark Follow TCP Stream of a baseline session](screenshots/wireshark_ciphertext.png)

A separate threat assessment (CVSS v3.1) listed 13 weaknesses in the baseline, ranked below, and a literature study of the Lumma Stealer malware showed why none of these protocol fixes help once an endpoint is infected.

![Thirteen weaknesses in the baseline ranked by CVSS score](screenshots/vulnerability_ranking.png)

## How it works

![Protocol flow](screenshots/protocol_flow.png)

1. The client connects to TCP port 8080 and both sides run a Diffie-Hellman exchange with 256-bit (baseline) or full-size (hardened) private values.
2. Both derive a 32-byte AES key from the shared secret.
3. The client sends `REGISTER|user|password` or `LOGIN|user|password`, encrypted. The server answers `OK` or `FAIL` and allows three attempts per connection.
4. After `OK`, every chat message is encrypted in both directions. Messages are framed as one Base64 line each.

## Repository layout

```
baseline/        Phase A build: DH + AES-256-CBC + salted SHA-256
hardened/        Phase D build: signed DH, HKDF, AES-256-GCM, PBKDF2
                 plus the tests and the MITM relay used against it
attack_tests/    Offline password-recovery comparison (baseline vs hardened)
evidence/        Wireshark captures (.pcapng) from the baseline and hardened runs
screenshots/     Images used in this README
```

## Running it

You need Python 3 and PyCryptodome:

```bash
pip install pycryptodome
```

### Baseline

```bash
cd baseline
python server.py          # listens on port 8080
python client.py          # second terminal, connects to localhost:8080
```

### Hardened

```bash
cd hardened
python server_hardened.py
```

On first run the server creates its own RSA-2048 key pair in `keys/` (`server_rsa.pem` and `server_rsa.pub`). Keys are generated on your machine and are never part of this repository. Start the server at least once before the client, because the client needs `server_rsa.pub` and will stop with a `FileNotFoundError` if it does not exist. Copy `server_rsa.pub` to the client machine over a channel you trust, then:

```bash
python client_hardened.py
```

Enter the server IP (or press Enter for `localhost`) and the path to `server_rsa.pub`. Run both programs from their own folder: `users.json` and `keys/` are created in the current working directory.

### Tests and attack simulations

```bash
cd hardened
python test_signature.py          # RSA signature accepted, modified DH data rejected
python test_tampering.py          # AES-GCM rejects modified ciphertext and tag
python test_password_security.py  # SHA-256 vs PBKDF2 timing

cd ../attack_tests
python password_recovery_test.py  # matched recovery attempt, baseline vs hardened
```

The ratio printed by `test_password_security.py` changes from run to run, because a single SHA-256 call is faster than the timer can measure reliably. The "about 220 times" figure above comes from the averaged benchmark we recorded in our report, not from one run of this script.

To repeat the forged-handshake test, start the hardened server, then run `python mitm_proxy_hardened.py` from the `hardened` folder. The relay listens on port 9090 and forwards to `127.0.0.1:8080`. The client connects to port 8080 by default, so use a copy of `client_hardened.py` with the port changed to 9090 to send it through the relay. You should see the client print `SIGNATURE VERIFICATION FAILED` and the relay report that the connection was aborted.

## Known limitations

These were left on purpose or found and not fixed. They are listed so nobody mistakes this for production code.

- The hardened server still derives one key for both directions, has no replay or sequence-number protection, and does not bind the client's DH value into the signed data.
- A full subgroup check of the received DH value is not implemented, only the range check.
- Login attempts are limited per connection, not per account or address, and registration still reveals whether a username exists.
- The server operator types each reply on the server console, so it serves one conversation at a time. There are no timeouts or connection limits.
- The server binds to all interfaces, and the hardened client's key file and `users.json` are located relative to the working directory.
- Endpoint compromise (keyloggers, infostealers) is outside what these controls can stop.

## Responsible use

This is an educational project. The attack scripts are written for this application only and were run only inside the team's own isolated lab on loopback and virtual machines. Do not point them at systems you do not own or have written permission to test.

## Team

- **Kisra Kalim**: Phase A, secure implementation (baseline)
- **Rabia Basri**: Phases B and C, threat assessment and malware study
- **Fatima tu Zahra**: Phase D, attack simulation and hardening

## A note on AI assistance

Claude (a generative AI assistant) was used as a supplementary resource for guidance, example code and debugging help. Design decisions, integration, testing and review were done by the team.
