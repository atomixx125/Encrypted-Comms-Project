# Encrypted-Comms-Project
An encrypted communications platform made using python. 
I used LLMs; specifically Grok and Claude to help in completing this project. 
It uses socket programming for the "network side"; and TCP communication. 
It can be changed such that you can communicate between different hosts on the same network, but for demonstration purposes, use on a local host address (127.0.0.1), and use any ephemeral port (ports with a very high "range" like 5555). 

# Encrypted Chat Platform Architecture

## High-Level Design
- **Pattern**: Client-Server with Strategy Pattern for ciphers.
- **Core Classes**:
  - `Cipher` (abstract) + 4 concrete (Caesar, Vigenère, ROT13, LittleRSA)
  - `ChatServer` (socket listener, client dict, admin/ban logic, logging)
  - `ChatClient` (Tkinter GUI + client-side encryption)
  - `attacker.py` (eavesdropper that receives only ciphertext)

## Data Flow (Real Encryption)
1. **Client** encrypts message locally → sends `cipher_name:ciphertext`.
2. **Server** receives ciphertext only → logs both encrypted + decrypted (for demo) → broadcasts **only** ciphertext.
3. **Legit Client** decrypts on receive → displays cleartext.
4. **Attacker** sees raw encrypted gibberish only.

## Key Features
- Nickname + admin system (first user auto-admin).
- `/kick`, `/ban` (IP-based), `/list`, `/help`.
- Full audit logging to `chat.log`.
- Enter key + local echo for smooth UX.

## Key OOP Demonstrated
- Strategy pattern for ciphers (polymorphism).
- Encapsulation of command handling and logging.
- Concurrency with threading.
