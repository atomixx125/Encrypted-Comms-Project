# Encrypted Chat Project

## Author
**Yeshua Zayas**
## Class
**ITEC 312**

## Overview

This project is an educational encrypted chat system built in Python. It demonstrates:
- **Client-server networking** using TCP sockets
- **Concurrent multi-client handling** using threads
- **Client-side encryption** so the server relays ciphertext only
- **Multiple cipher strategies** through the Strategy Pattern
- **Admin controls** for chat moderation
- **Network eavesdropping demonstration** with an attacker client

The system includes three main components:
- `server.py` — the chat server
- `client.py` — the graphical chat client
- `attacker.py` — a network eavesdropper that shows ciphertext interception

It can be changed such that you can communicate between different hosts on the same network, but for demonstration purposes, use on a local host address (127.0.0.1), and use any ephemeral port (ports with a very high "range" like 5555).

---
## Project Motivations

Cryptography plays a highly important role in cybersecurity. I thought that making an application that of 4 parties, A, B, C, and D. Let us say that A and B are two people who wish to communicate with each other, i.e, clients. There are two other parties; C and D. C is the server who serves the communications between A and B, and D is an attacker who wishes to eavesdrop on the communications between A and B. I believe that this would be a good demonstration of the importance of cryptography and cryptographic principles “in action”. 

---

## Project Goals

This project is designed to show how encryption can protect messages between users even when the network is monitored. It also shows how a server can act as a blind relay and why good architecture makes adding new encryption methods easy.

Key learning outcomes:
- How sockets connect clients and servers
- Why TCP is used for ordered, reliable chat messaging
- How encryption and decryption work in practice
- What the Strategy Pattern is and how it is used here
- How an attacker can intercept traffic but still cannot read encrypted content

---

## Architecture

### Client-Server Flow

1. The server listens on port `5555` and waits for incoming connections.
2. A client connects to the server and sends a nickname as the first message.
3. The server registers the client and starts a dedicated thread for that connection.
4. The client encrypts outgoing chat messages locally before sending them.
5. The server receives the encrypted message and broadcasts it to other clients.
6. Receiving clients decrypt the message locally and display plaintext in the GUI.

### Blind Relay Principle

The server acts as a blind relay:
- It receives ciphertext from senders.
- It broadcasts ciphertext to recipients.
- It does not send plaintext to clients.

This means an eavesdropper can intercept traffic but cannot read the actual chat content.

---

## Files and Responsibilities

### `server.py`

The server does these things:
- Accepts client connections on port `5555`
- Stores connected clients and their nicknames
- Assigns the first connected client admin privileges automatically
- Receives encrypted messages from clients
- Logs events and message metadata to `chat.log`
- Broadcasts encrypted messages to all other clients
- Supports admin commands such as `/admin secret`, `/kick`, `/ban`, `/list`, and `/help`

### `client.py`

The client does these things:
- Connects to `127.0.0.1:5555`
- Prompts the user for a nickname
- Displays a Tkinter chat GUI
- Lets the user choose an encryption method
- Encrypts messages before sending them to the server
- Receives encrypted messages and decrypts them locally
- Shows decrypted chat text in the GUI
- Supports admin command entry

### `attacker.py`

The attacker script demonstrates network interception:
- Connects to the same server like a normal client
- Receives all broadcasted traffic
- Prints intercepted payloads
- Shows that intercepted traffic is encrypted and unreadable without keys

---

## Encryption Strategies

Each encryption method implements a common interface so the client and server can treat them uniformly. This is the **Strategy Pattern**.

Supported ciphers:

- `CaesarCipher`
  - Shift-based substitution
  - Format: `caesar:<shift>:<ciphertext>`
  - Example: `caesar:3:KHOOR`

- `VigenereCipher`
  - Polyalphabetic substitution using a repeating key
  - Format: `vigenere:<ciphertext>`
  - Example: `vigenere:RIJVS`

- `ROT13Cipher`
  - Fixed 13-position rotation
  - Self-inverse, decryption is identical to encryption
  - Format: `rot13:<ciphertext>`

- `LittleRSACipher`
  - Simplified RSA public-key encryption
  - Converts each character to a number using modular exponentiation
  - Format: `rsa:<comma-separated-numbers>`
  - Example: `rsa:2215,2641,1836`

---

## Strategy Pattern in This Project

The Strategy Pattern is used to separate the encryption algorithms from the rest of the chat logic.

### How it works here:
1. A base class `Cipher` defines the interface with `encrypt()` and `decrypt()`.
2. Each cipher implementation extends `Cipher` and provides its own algorithms.
3. `server.py` and `client.py` store a dictionary of cipher objects.
4. The active cipher is selected at runtime based on the message format.

### Why this is useful:
- Adding a new cipher does not require changing broadcast logic.
- The client and server code stays simple and generic.
- Each cipher is responsible only for its own algorithm.

---

## Networking Details

### Server Setup

In `server.py`:
- `socket.socket(socket.AF_INET, socket.SOCK_STREAM)` creates a TCP socket.
- `server.bind(('0.0.0.0', 5555))` binds the server to port `5555` on all interfaces.
- `server.listen(5)` allows the server to queue up to 5 waiting connections.
- `server.accept()` blocks until a client connects and returns a new socket and address.

### Client Setup

In `client.py`:
- `socket.socket(socket.AF_INET, socket.SOCK_STREAM)` creates the client socket.
- `client.connect(('127.0.0.1', 5555))` connects to the local server.
- The first message sent is `NICK:<username>` so the server can identify the client.

### Message Exchange

- `client.send(message.encode('utf-8'))` sends bytes over the network.
- `client.recv(4096)` receives up to 4096 bytes from the socket.
- `decode('utf-8', errors='ignore')` converts bytes back to a Python string.
- `encode('utf-8')` converts Python strings into bytes before sending.

### Threading

The server uses Python threads so it can handle multiple connected clients at the same time:
- Each new connection is handled in a separate daemon thread.
- The thread runs `handle_client()` which loops on `recv()`.
- This allows the server to keep accepting new clients while existing clients chat.

---

## Running the Project

Steps to run the full system:

1. Start the server:
   ```bash
   python server.py
   ```
2. Start one or more clients:
   ```bash
   python client.py
   ```
3. Start the attacker if you want to demonstrate interception:
   ```bash
   python attacker.py
   ```

## Demo Example

- User 1 chooses Caesar cipher with shift `3`.
- User 1 sends `HELLO`.
- Client encrypts it to `KHOOR`.
- Client sends `caesar:3:KHOOR` to the server.
- Server broadcasts `User1> caesar:3:KHOOR`.
- User 2 receives it and decrypts back to `HELLO`.
- The attacker receives the same encrypted payload and cannot read it.

---

## Extending the Project

### Add a new cipher
1. Create a new class that inherits from `Cipher`.
2. Implement `encrypt()` and `decrypt()`.
3. Add the class to the cipher dictionary in `server.py`.
4. Add the class to the cipher factory in `client.py`.

### Add a new admin feature
1. Update `handle_command()` in `server.py`.
2. Define the new command format.
3. Add client-side usage instructions in `client.py` and the GUI help text.

---

## Useful Notes

- This project is meant for demonstration and education.
- The Caesar, Vigenère, and ROT13 ciphers are not secure by modern standards.
- The RSA implementation here is simplified and uses small primes.
- In real-world applications, use standard libraries and key exchange protocols like TLS.

---
## Usage of Generative AI
I have used Grok and Claude to help me develop this program. I used them to help me understand my code, help write my code, and help me understand and document how my code works, as I have no prior knowledge of network programming using socket and threading as modules in python. I also used them to help me implement the encryption methods.

--- 

## Further Reading

- [TCP sockets](https://en.wikipedia.org/wiki/Transmission_Control_Protocol)
- [Strategy Pattern](https://en.wikipedia.org/wiki/Strategy_pattern)
- [Caesar cipher](https://en.wikipedia.org/wiki/Caesar_cipher)
- [Vigenère cipher](https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher)
- [ROT13](https://en.wikipedia.org/wiki/ROT13)
- [RSA encryption](https://en.wikipedia.org/wiki/RSA_(cryptosystem))

---

