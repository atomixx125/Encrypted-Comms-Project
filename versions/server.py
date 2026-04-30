
"""
Encrypted Chat Server
=====================
A multi-client encrypted messaging server using sockets and the Strategy Pattern
for multiple ciphers (including configurable Caesar and LittleRSA).

This demonstrates:
- Client-server architecture with threading
- Blind relay of ciphertext (server never sends plaintext to clients)
- Admin controls, IP banning, and audit logging
- Real client-side encryption

Author: Yeshua Zayas 
For: ITEC 312
"""

# IMPORTS: Core Python libraries for networking, threading, and design patterns
import socket          # For server/client network communication
import threading       # To handle multiple clients simultaneously
from abc import ABC, abstractmethod  # For Abstract Base Class (interface pattern)
from datetime import datetime  # For timestamp logging

# ╔═══════════════════════════════════════════════════════════════════════════╗
# ║ STRATEGY PATTERN: Cipher Base Class                                       ║
# ║ Design Pattern that allows swapping encryption algorithms at runtime      ║
# ║ Without changing the server code.                                         ║
# ╚═══════════════════════════════════════════════════════════════════════════╝

class Cipher(ABC):
    """
    Abstract base class (interface) for all encryption strategies.
    WHY: Enforces that all concrete ciphers have encrypt() and decrypt() methods.
    BENEFIT: Server can support any cipher without modification.
    
    Example: CaesarCipher, VigenereCipher, ROT13Cipher, LittleRSACipher all inherit from this.
    """
    @abstractmethod
    def encrypt(self, text: str) -> str:
        """Convert plaintext → ciphertext (readable → gibberish)."""
        pass

    @abstractmethod
    def decrypt(self, text: str) -> str:
        """Convert ciphertext → plaintext (gibberish → readable)."""
        pass


# === CONCRETE CIPHER IMPLEMENTATIONS ===
class CaesarCipher(Cipher):
    """
    Classic Caesar cipher: Simple shift-based substitution encryption.
    HOW: Each letter is shifted by a fixed amount (e.g., A→D with shift=3).
    EXAMPLE: "HELLO" with shift=3 becomes "KHOOR"
    SECURITY: Very weak (only 26 possible shifts) - used for education only.
    """
    def __init__(self, shift: int = 3):
        """Initialize with a shift value (1-25). Default is 3."""
        self.shift = shift

    def encrypt(self, text: str) -> str:
        """
        Shift each uppercase letter forward by self.shift positions.
        Non-letters remain unchanged.
        FORMULA: new_position = (old_position + shift) % 26
        """
        return ''.join(chr((ord(c) + self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)

    def decrypt(self, text: str) -> str:
        """
        Shift each uppercase letter backward by self.shift positions.
        FORMULA: new_position = (old_position - shift) % 26
        """
        return ''.join(chr((ord(c) - self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)


class VigenereCipher(Cipher):
    """
    Vigenère cipher: Polyalphabetic substitution (uses a repeating key).
    HOW: Each letter is shifted by a different amount based on the key.
    EXAMPLE: text="HELLO", key="KEY" → shift by 10,4,24,10,4 → "RIJVS"
    SECURITY: Better than Caesar (multiple shift values) but still breakable.
    """
    def __init__(self, key: str = "KEY"):
        """Initialize with a repeating key. Default is 'KEY'."""
        self.key = key.upper()

    def encrypt(self, text: str) -> str:
        """
        Encrypt by shifting each letter using repeated key positions.
        Non-alphabetic chars are preserved without advancing the key.
        """
        result = []
        key_idx = 0  # Position in the repeating key
        for char in text:
            if char.isalpha():
                # Get shift amount from key (e.g., 'K'=10, 'E'=4, 'Y'=24)
                shift = ord(self.key[key_idx % len(self.key)]) - 65
                base = ord('A') if char.isupper() else ord('a')
                result.append(chr((ord(char) - base + shift) % 26 + base))
                key_idx += 1  # Move to next key position
            else:
                result.append(char)  # Keep non-letters unchanged
        return ''.join(result)

    def decrypt(self, text: str) -> str:
        """
        Decrypt by shifting each letter backward using the key.
        Same key and process as encrypt, but shift is subtracted instead.
        """
        result = []
        key_idx = 0
        for char in text:
            if char.isalpha():
                shift = ord(self.key[key_idx % len(self.key)]) - 65
                base = ord('A') if char.isupper() else ord('a')
                result.append(chr((ord(char) - base - shift) % 26 + base))
                key_idx += 1
            else:
                result.append(char)
        return ''.join(result)


class ROT13Cipher(Cipher):
    """
    ROT13: Fixed rotation of 13 positions (halfway through alphabet).
    SPECIAL: Self-inverse - ROT13(ROT13(text)) = original text
    WHY: Because rotating by 13 twice = 26 (full alphabet = back to start)
    EXAMPLE: "HELLO" → "URYYB" → "HELLO" (applying ROT13 twice recovers original)
    USE: Common for hiding mild spoilers in forums.
    """
    def encrypt(self, text: str) -> str:
        """
        Rotate each letter by 13 positions using a character mapping table.
        str.maketrans() creates a translation table: A→N, B→O, ..., N→A, O→B, etc.
        """
        return text.translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
        ))

    def decrypt(self, text: str) -> str:
        """
        Since ROT13 is self-inverse, decryption is identical to encryption.
        Rotating by 13 again reverses the original rotation.
        """
        return self.encrypt(text)


class LittleRSACipher(Cipher):
    """
    Simplified RSA: Asymmetric public-key encryption (simplified for education).
    
    KEY CONCEPT: Uses two different keys:
      - PUBLIC KEY (e, n): Used to encrypt - anyone can do this
      - PRIVATE KEY (d, n): Used to decrypt - only owner knows this
    
    HOW IT WORKS:
      1. Sender takes plaintext character, gets ASCII value (e.g., 'A'=65)
      2. Computes: ciphertext = 65^e mod n (raises to power e, then mod n)
      3. Receiver gets ciphertext, computes: plaintext = ciphertext^d mod n
    
    WHY NUMBERS: RSA is modular arithmetic - everything is integers mod n.
    Each encrypted character becomes a number (0 to n-1).
    Numbers are joined with commas: "65,72,76,76,79"
    
    SECURITY: Hard to crack without knowing p and q (factoring is hard).
    """
    def __init__(self):
        """
        Initialize RSA key pair (simplified).
        p, q: Two prime numbers (secret)
        n = p * q: Part of public key
        e: Encryption exponent (public, common value is 17)
        d: Decryption exponent (private, computed from e, p, q)
        """
        self.p = 61              # First prime (secret)
        self.q = 53              # Second prime (secret)
        self.n = self.p * self.q  # Modulus (public)
        self.e = 17              # Public exponent (public)
        # d is the modular multiplicative inverse of e (private)
        self.d = pow(self.e, -1, (self.p - 1) * (self.q - 1))

    def encrypt(self, text: str) -> str:
        """
        Convert each character to encrypted number.
        FORMULA: encrypted = ord(char)^e mod n
        EXAMPLE: 'A'(65) → 65^17 mod 3233 → some_number
        """
        return ','.join(str(pow(ord(c), self.e, self.n)) for c in text)

    def decrypt(self, text: str) -> str:
        """
        Convert encrypted numbers back to characters.
        FORMULA: plaintext = encrypted^d mod n
        The math ensures: (x^e)^d mod n = x (recovers original)
        """
        nums = [int(x) for x in text.split(',')]  # Parse comma-separated numbers
        result = []
        for c in nums:
            plaintext_num = pow(c, self.d, self.n)  # Decrypt: c^d mod n
            result.append(chr(plaintext_num))       # Convert back to character
        return ''.join(result)


# === MAIN SERVER CLASS ===
class ChatServer:
    """
    Main Server Class: Encrypted Chat Server.
    
    RESPONSIBILITIES:
      1. Accept incoming client connections (on port 5555)
      2. Handle each client in its own thread (concurrent users)
      3. Relay encrypted messages (server doesn't decrypt to clients)
      4. Provide admin controls (/kick, /ban, /list, etc.)
      5. Log all messages to chat.log (audit trail)
      6. Support multiple encryption algorithms (Strategy Pattern)
    
    KEY PRINCIPLE: Server broadcasts ONLY ENCRYPTED messages to other users.
    Attacker can intercept traffic but sees only gibberish.
    """
    def __init__(self):
        """Initialize server socket and data structures."""
        # Create a TCP socket
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Allow reusing the port immediately after restart
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        # Bind to all network interfaces (0.0.0.0) on port 5555
        self.server.bind(('0.0.0.0', 5555))
        # Listen for up to 5 pending connections
        self.server.listen(5)

        # Data structures to track state
        self.clients = {}         # {socket: {'nick': name, 'addr': (ip, port)}}
        self.admins = set()       # Set of admin client sockets
        self.banned_ips = set()   # Set of banned IP addresses
        
        # Cipher factory (Strategy Pattern: can swap algorithms at runtime)
        self.ciphers = {
            "caesar": CaesarCipher(),      # Default shift=3 (sender specifies shift)
            "vigenere": VigenereCipher(),
            "rot13": ROT13Cipher(),
            "rsa": LittleRSACipher()
        }

        print("🚀 Encrypted Chat Server started on port 5555")
        print("Commands: /admin secret | /kick nick | /ban nick | /list | /help")

    def log_message(self, message: str):
        """
        Write every action to chat.log for audit purposes.
        LOGGED EVENTS: Joins, leaves, admin logins, kicks, bans, encrypted messages, decrypted messages.
        PURPOSE: Maintain audit trail for security analysis.
        """
        try:
            with open("chat.log", "a", encoding="utf-8") as f:
                # Format: [YYYY-MM-DD HH:MM:SS] message
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"[{timestamp}] {message}\n")
        except Exception:
            pass  # Silently fail if logging fails (don't crash server)

    def broadcast(self, message: str, exclude=None):
        """
        Send a message to all connected clients (except optionally one).
        USAGE: Relay encrypted messages to other users, or announce system events.
        
        Args:
            message: Text to broadcast
            exclude: Optional client socket to NOT send to (usually the sender)
        """
        for client in list(self.clients.keys()):
            if client == exclude:  # Skip the sender (they already know)
                continue
            try:
                client.send(message.encode('utf-8'))
            except:
                # If send fails, client is probably disconnected
                self.remove_client(client)

    def remove_client(self, client):
        """
        Clean up when a client disconnects.
        STEPS:
          1. Get the client's nickname
          2. Announce departure to other users
          3. Log the disconnect event
          4. Remove admin privileges (if they had any)
          5. Delete from clients dictionary
          6. Close the socket
        """
        if client in self.clients:
            nick = self.clients[client]['nick']
            # Announce to others (but not to the leaving client)
            self.broadcast(f"{nick} has left the chat.", exclude=client)
            self.log_message(f"{nick} disconnected")
            # Remove admin status if they had it
            if client in self.admins:
                self.admins.remove(client)
            # Remove from active clients
            del self.clients[client]
        # Close the socket
        client.close()

    def handle_command(self, client, command_str: str):
        """
        Process admin commands from clients (messages starting with /).
        COMMANDS:
          /admin secret    - Grant admin privileges
          /kick nick       - Remove a user
          /ban nick        - Remove and ban a user's IP
          /list            - List online users
          /help            - Show available commands
        """
        if client not in self.clients:
            return  # Ignore commands from unknown clients
        
        sender_nick = self.clients[client]['nick']
        parts = command_str.split()  # Split by whitespace
        cmd = parts[0][1:].lower()   # Remove leading '/' and lowercase

        # COMMAND: /admin secret
        # Anyone can become admin by knowing the password "secret"
        if cmd == "admin" and len(parts) > 1 and parts[1] == "secret":
            self.admins.add(client)  # Grant admin status
            client.send("🔑 Admin privileges granted!".encode('utf-8'))
            self.log_message(f"ADMIN LOGIN: {sender_nick}")
            return

        # Check if remaining commands require admin privileges
        if client not in self.admins:
            client.send("Admin-only command! Use /admin secret first.".encode('utf-8'))
            return  # Reject non-admin command

        # COMMAND: /kick nick
        # Admin command to remove a user from chat
        if cmd == "kick" and len(parts) > 1:
            target = parts[1]
            # Find the target user
            for c, info in list(self.clients.items()):
                if info['nick'].lower() == target.lower():
                    # Announce the kick
                    self.broadcast(f"Admin kicked {target}")
                    self.log_message(f"KICKED {target}")
                    # Tell target they're kicked
                    c.send("KICKED".encode('utf-8'))
                    # Clean up their connection
                    self.remove_client(c)
                    return
            # Target not found
            client.send(f"User {target} not found.".encode('utf-8'))

        # COMMAND: /ban nick
        # Admin command to remove a user AND ban their IP address
        elif cmd == "ban" and len(parts) > 1:
            target = parts[1]
            for c, info in list(self.clients.items()):
                if info['nick'].lower() == target.lower():
                    # Get target's IP address
                    ip = info['addr'][0]
                    # Add IP to ban list
                    self.banned_ips.add(ip)
                    # Announce the ban
                    self.broadcast(f"Admin banned {target} (IP: {ip})")
                    self.log_message(f"BANNED {target} ({ip})")
                    # Tell target they're banned
                    c.send("BANNED".encode('utf-8'))
                    # Clean up their connection
                    self.remove_client(c)
                    return
            client.send(f"User {target} not found.".encode('utf-8'))

        # COMMAND: /list
        # List all currently online users
        elif cmd == "list":
            online = [info['nick'] for info in self.clients.values()]
            client.send(f"Online users ({len(online)}): {', '.join(online)}".encode('utf-8'))

        # COMMAND: /help
        # Show available commands
        elif cmd == "help":
            client.send("/admin secret | /kick nick | /ban nick | /list | /help".encode('utf-8'))
        
        # Unknown command
        else:
            client.send("Unknown command. Type /help".encode('utf-8'))

    def handle_client(self, client, addr):
        """
        Thread handler for each connected client.
        FLOW:
          1. Receive and validate initial NICK message
          2. Check if IP is banned
          3. Add to clients dict
          4. Grant first user admin privileges
          5. Loop: Receive messages and relay them (encrypted)
        """
        try:
            # STEP 1: Receive nickname (first message must be "NICK:username")
            data = client.recv(4096).decode('utf-8', errors='ignore')
            if not data.startswith("NICK:"):
                # Invalid first message, reject connection
                client.close()
                return
            
            # Extract nickname (max 20 chars)
            nick = data[5:].strip()[:20]
            
            # STEP 2: Check if this IP is banned
            if addr[0] in self.banned_ips:
                client.send("BANNED".encode('utf-8'))
                client.close()
                return

            # STEP 3: Register the client
            self.clients[client] = {'nick': nick, 'addr': addr}
            join_msg = f"{nick} has joined the chat!"
            self.log_message(join_msg)
            self.broadcast(join_msg)  # Announce to all others

            # STEP 4: First user gets admin privileges
            if len(self.clients) == 1:
                self.admins.add(client)
                client.send("You are the first user — admin privileges granted!".encode('utf-8'))

        except Exception as e:
            # Connection error during NICK handshake
            client.close()
            return

        # STEP 5: Main message loop - receive and relay messages
        while True:
            try:
                # Receive message from client
                data = client.recv(4096).decode('utf-8', errors='ignore')
                
                # Skip empty messages
                if not data or data.strip() == "":
                    continue

                # ═══ ROUTE 1: ADMIN COMMAND ═══
                if data.startswith('/'):
                    self.handle_command(client, data)
                    continue

                # ═══ ROUTE 2: ENCRYPTED MESSAGE ═══
                # Expected format: "cipher_name:ciphertext" or "caesar:shift:ciphertext"
                if ':' in data:
                    parts = data.split(':', 2)  # Split into at most 3 parts
                    cipher_name = parts[0].lower()  # Get cipher type
                    sender_nick = self.clients[client]['nick']

                    # Handle Caesar cipher (has shift parameter)
                    if cipher_name == "caesar" and len(parts) == 3:
                        # Format: caesar:<shift>:<ciphertext>
                        shift = int(parts[1])
                        ciphertext = parts[2]
                        encrypted_on_wire = f"caesar:{shift}:{ciphertext}"
                    else:
                        # Format: cipher_name:ciphertext (no shift param)
                        shift = None
                        ciphertext = parts[1]
                        encrypted_on_wire = data

                    # === WHAT TRAVELS ON THE WIRE ===
                    # This is what an attacker sees (encrypted gibberish)
                    print(f"[SERVER] ENCRYPTED ON WIRE from {sender_nick}: {encrypted_on_wire}")
                    self.log_message(f"ENCRYPTED ON WIRE from {sender_nick}: {encrypted_on_wire}")

                    # === SERVER DECRYPTION (FOR LOGGING ONLY) ===
                    # Server demonstrates how decryption works (not sent to clients)
                    cipher = self.ciphers.get(cipher_name, ROT13Cipher())
                    if cipher_name == "caesar" and shift is not None:
                        cipher = CaesarCipher(shift=shift)  # Use correct shift
                    try:
                        decrypted = cipher.decrypt(ciphertext)
                        print(f"[SERVER] DECRYPTED MESSAGE from {sender_nick}: {decrypted}")
                        self.log_message(f"DECRYPTED MESSAGE from {sender_nick}: {decrypted}")
                    except:
                        # Decryption failed - keep ciphertext as fallback
                        decrypted = ciphertext

                    # === BROADCAST TO OTHER CLIENTS ===
                    # Send ENCRYPTED message to all other users
                    # They can decrypt it on their side with the shared key
                    self.broadcast(f"{sender_nick}> {encrypted_on_wire}", exclude=client)

            except Exception as e:
                # Connection error (client disconnected or malformed data)
                break

        # Client disconnected - clean up
        self.remove_client(client)

    def start(self):
        """
        Main server loop: Accept connections and spawn threads.
        Each client connection gets its own thread (handle_client).
        """
        while True:
            # Wait for incoming connection
            client, addr = self.server.accept()
            print(f"New connection from {addr}")
            # Spawn a new thread to handle this client
            # daemon=True means the thread exits when main program exits
            threading.Thread(target=self.handle_client, args=(client, addr), daemon=True).start()


# ╔═══════════════════════════════════════════════════════════════════════════╗
# ║ SERVER STARTUP                                                              ║
# ╚═══════════════════════════════════════════════════════════════════════════╝

if __name__ == "__main__":
    # Create server instance and start listening
    ChatServer().start()
