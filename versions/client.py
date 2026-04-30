"""
╔════════════════════════════════════════════════════════════════════════════╗
║ ENCRYPTED CHAT CLIENT (GUI)                                                ║
╠════════════════════════════════════════════════════════════════════════════╣
║ A Tkinter-based client that performs CLIENT-SIDE ENCRYPTION                ║
║                                                                            ║
║ KEY PRINCIPLE: Encryption happens HERE, not on the server                  ║
║   - You type plaintext in the GUI                                          ║
║   - Client encrypts before sending to server                               ║
║   - Server relays only the CIPHERTEXT to other users                       ║
║   - Other users receive ciphertext and decrypt on their side               ║
║                                                                            ║
║ WHAT AN ATTACKER SEES:                                                     ║
║   - Network packets contain ONLY encrypted gibberish                       ║
║   - Cannot read messages without the encryption key                        ║
║   - Can see usernames and cipher types (not secret)                        ║
║                                                                            ║
║ AVAILABLE CIPHERS:                                                         ║
║   - Caesar: Simple shift cipher (1-25) - configurable via GUI spinbox      ║
║   - Vigenère: Polyalphabetic substitution (uses key "KEY")                 ║
║   - ROT13: Fixed 13-position rotation (self-inverse)                       ║
║   - RSA: Asymmetric public-key encryption (outputs numbers)                ║
║                                                                            ║
║ USAGE:                                                                     ║
║   1. Run this client: python client.py                                     ║
║   2. Choose a nickname                                                     ║
║   3. Select encryption cipher from dropdown                                ║
║   4. (Caesar only) Adjust shift value with spinbox                         ║
║   5. Type message and press Send or Enter                                  ║
║   6. See encrypted form broadcast to all users                             ║
║   7. Receive encrypted messages from others (auto-decrypted)               ║
║                                                                            ║
║ DEMO: Open attacker.py in another terminal to see encrypted traffic        ║
║       The attacker sees only gibberish, not readable messages              ║
╚════════════════════════════════════════════════════════════════════════════╝
"""

import socket        # For network communication
import threading     # For background message receiving
import tkinter as tk # GUI framework
from tkinter import scrolledtext, ttk, simpledialog, messagebox  # GUI widgets
from abc import ABC, abstractmethod  # For encryption interface pattern

# DEBUG flag: Set to True to see RSA decryption math in terminal
DEBUG_RSA = True

# ═════════════════════════════════════════════════════════════════════════════
# CIPHER CLASSES - All encryption strategies used by this client
# ═════════════════════════════════════════════════════════════════════════════

class Cipher(ABC):
    """Abstract interface for all ciphers (Strategy Pattern)."""
    @abstractmethod
    def encrypt(self, text: str) -> str:
        """Convert plaintext → ciphertext (readable → gibberish)"""
        pass
    
    @abstractmethod
    def decrypt(self, text: str) -> str:
        """Convert ciphertext → plaintext (gibberish → readable)"""
        pass


class CaesarCipher(Cipher):
    """
    Classic Caesar cipher – now fully configurable via GUI shift spinner.
    User can change shift from 1-25 for each message.
    EXAMPLE: "HELLO" with shift=3 → "KHOOR"
    """
    def __init__(self, shift: int = 3):
        """Initialize with a shift value (1-25). Default is 3."""
        self.shift = shift

    def encrypt(self, text: str) -> str:
        """Shift each uppercase letter forward by self.shift positions."""
        return ''.join(chr((ord(c) + self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)

    def decrypt(self, text: str) -> str:
        """Shift each uppercase letter backward by self.shift positions."""
        return ''.join(chr((ord(c) - self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)


class VigenereCipher(Cipher):
    """
    Vigenère cipher: Polyalphabetic substitution using a repeating key.
    More secure than Caesar because different positions get different shifts.
    """
    def __init__(self, key: str = "KEY"):
        """Initialize with a repeating encryption key. Default is 'KEY'."""
        self.key = key.upper()
    
    def encrypt(self, text: str) -> str:
        """Encrypt using the repeating key to determine shifts."""
        result = []
        key_idx = 0  # Current position in the key
        for char in text:
            if char.isalpha():
                # Get shift amount from current key character
                shift = ord(self.key[key_idx % len(self.key)]) - 65
                base = ord('A') if char.isupper() else ord('a')
                result.append(chr((ord(char) - base + shift) % 26 + base))
                key_idx += 1  # Move to next key position only for letters
            else:
                result.append(char)  # Keep non-letters unchanged
        return ''.join(result)
    
    def decrypt(self, text: str) -> str:
        """Decrypt by reversing the Vigenère process."""
        result = []
        key_idx = 0
        for char in text:
            if char.isalpha():
                shift = ord(self.key[key_idx % len(self.key)]) - 65
                base = ord('A') if char.isupper() else ord('a')
                # Subtract the shift instead of adding to reverse encryption
                result.append(chr((ord(char) - base - shift) % 26 + base))
                key_idx += 1
            else:
                result.append(char)
        return ''.join(result)


class ROT13Cipher(Cipher):
    """
    ROT13: Fixed 13-position rotation (self-inverse cipher).
    Applying ROT13 twice returns the original message.
    EXAMPLE: "HELLO" → "URYYB" → "HELLO"
    """
    def encrypt(self, text: str) -> str:
        """Rotate each letter by 13 positions (A↔N, B↔O, etc.)"""
        return text.translate(str.maketrans(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
        ))
    
    def decrypt(self, text: str) -> str:
        """Since ROT13 is self-inverse, decryption is the same as encryption."""
        return self.encrypt(text)


class LittleRSACipher(Cipher):
    """
    Simplified RSA: Asymmetric public-key encryption (educational).
    
    CONCEPTS:
      - PUBLIC KEY: (e, n) - Used for encryption - anyone can use this
      - PRIVATE KEY: (d, n) - Used for decryption - only owner knows this
      - MODULUS (n): Product of two secret primes (p, q)
    
    ENCRYPTION: Each character → ASCII value → value^e mod n = encrypted number
    DECRYPTION: Each number → number^d mod n = ASCII value → character
    
    WHY NUMBERS: RSA works entirely in modular arithmetic. Results are integers.
    Multiple encrypted numbers are joined with commas: "65,72,76,76,79"
    """
    def __init__(self):
        """Initialize RSA parameters (simplified for educational use)."""
        self.p = 61              # First secret prime
        self.q = 53              # Second secret prime
        self.n = self.p * self.q  # Modulus (public): 3233
        self.e = 17              # Encryption exponent (public)
        # Decryption exponent (private): computed from e, p, q
        self.d = pow(self.e, -1, (self.p - 1) * (self.q - 1))

    def encrypt(self, text: str) -> str:
        """
        Encrypt each character using RSA.
        FORMULA: encrypted = ord(char)^e mod n
        RESULT: Comma-separated numbers
        """
        return ','.join(str(pow(ord(c), self.e, self.n)) for c in text)

    def decrypt(self, text: str) -> str:
        """
        Decrypt RSA-encrypted numbers back to characters.
        FORMULA: plaintext = encrypted^d mod n = original ASCII value
        """
        nums = [int(x) for x in text.split(',')]  # Parse comma-separated numbers
        result = []
        for c in nums:
            if DEBUG_RSA:
                print(f"  Decrypting ciphertext {c}")
                print(f"  Computing: {c}^{self.d} mod {self.n}")
            # Decrypt using private exponent
            plaintext_num = pow(c, self.d, self.n)
            if DEBUG_RSA:
                print(f"  Result: {plaintext_num} → chr({plaintext_num}) = '{chr(plaintext_num)}'")
            result.append(chr(plaintext_num))
        return ''.join(result)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN CLIENT CLASS - GUI-based encrypted chat client
# ═════════════════════════════════════════════════════════════════════════════

class ChatClient:
    """
    Tkinter GUI client for encrypted chat.
    
    FEATURES:
      - Connect to server at localhost:5555
      - Choose username on startup
      - Multiple encryption cipher options
      - Caesar shift adjustment (1-25) via spinbox
      - Send messages (Send button or Enter key)
      - Receive and auto-decrypt incoming messages
      - Admin commands (/admin, /kick, /ban, /list, /help)
      - Displays all activity in scrolled chat area
    
    MESSAGE FLOW:
      1. User types plaintext in GUI
      2. select() cipher and configure it (e.g., Caesar shift)
      3. click Send or press Enter
      4. Client encrypts message
      5. send("cipher:ciphertext") to server
      6. Server broadcasts to all other users
      7. Other clients receive and decrypt
    """
    def __init__(self):
        """Initialize GUI and connect to server."""
        # === NETWORK: Connect to server ===
        self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client.connect(('127.0.0.1', 5555))  # Connect to localhost:5555

        # === GUI: Create window and ask for nickname ===
        self.root = tk.Tk()
        self.root.withdraw()  # Hide window temporarily
        # Ask user to enter a nickname
        self.nick = simpledialog.askstring("Nickname", "Choose your nickname:", initialvalue="User")
        if not self.nick or not self.nick.strip():
            self.nick = "Anon"  # Default if user cancels
        self.root.deiconify()  # Show window
        self.root.title(f"Encrypted Chat — {self.nick}")
        self.root.geometry("750x550")

        # === HANDSHAKE: Send nickname to server ===
        self.client.send(f"NICK:{self.nick}".encode('utf-8'))

        # === GUI ELEMENTS ===
        # Chat display area (scrollable text widget)
        self.chat_area = scrolledtext.ScrolledText(self.root, height=20)
        self.chat_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        # Message input field
        self.msg_entry = ttk.Entry(self.root, width=50)
        self.msg_entry.pack(side=tk.LEFT, padx=10, pady=10, fill=tk.X, expand=True)
        # Bind Enter key to send message
        self.msg_entry.bind("<Return>", lambda event: self.send())

        # === CAESAR SHIFT CONTROL (NEW) ===
        # User can adjust shift for Caesar cipher (1-25)
        self.caesar_shift = tk.IntVar(value=3)  # Default shift: 3
        ttk.Label(self.root, text="Caesar Shift:").pack(side=tk.LEFT, padx=5)
        ttk.Spinbox(self.root, from_=1, to=25, textvariable=self.caesar_shift, width=5).pack(side=tk.LEFT, padx=5)

        # === CIPHER SELECTOR ===
        # Dropdown to choose which cipher to use
        self.cipher_var = tk.StringVar(value="rot13")
        ttk.Combobox(self.root, textvariable=self.cipher_var,
                     values=["caesar", "vigenere", "rot13", "rsa"]).pack(side=tk.LEFT, padx=5)

        # === SEND BUTTON ===
        ttk.Button(self.root, text="Send", command=self.send).pack(side=tk.RIGHT, padx=10)

        # === HELP TEXT ===
        ttk.Label(self.root, text="Commands: /kick nick | /ban nick | /list | /admin secret | /help",
                  foreground="gray").pack(pady=2)

        # === CIPHER FACTORY ===
        # Dictionary of cipher factories (lambdas to create fresh instances)
        self.ciphers = {
            "caesar": lambda: CaesarCipher(shift=self.caesar_shift.get()),  # Uses current shift
            "vigenere": lambda: VigenereCipher(),
            "rot13": lambda: ROT13Cipher(),
            "rsa": lambda: LittleRSACipher()
        }

        # === BACKGROUND THREAD: Receive messages ===
        # Spawn daemon thread to continuously receive messages from server
        threading.Thread(target=self.receive, daemon=True).start()
        
        # Start GUI main loop
        self.root.mainloop()

    def send(self):
        """
        Encrypt and send message when user clicks Send or presses Enter.
        
        FLOW:
          1. Get text from input field
          2. If it's a command (starts with /), send as-is
          3. If it's a message:
             a. Get selected cipher
             b. Create fresh cipher instance (so Caesar uses current shift)
             c. Encrypt the message
             d. Format: "cipher_name:ciphertext" (or "caesar:shift:ciphertext")
             e. Send to server
             f. Display plaintext locally (for UX)
          4. Clear input field
        """
        msg = self.msg_entry.get().strip()  # Get text and remove whitespace
        if not msg:
            return  # Ignore empty messages

        # === ROUTE 1: ADMIN COMMAND ===
        if msg.startswith('/'):
            # Commands are sent unencrypted to server
            self.client.send(msg.encode('utf-8'))
            # Show command in local chat
            self.chat_area.insert(tk.END, f"Command sent: {msg}\n")
        
        # === ROUTE 2: ENCRYPTED MESSAGE ===
        else:
            # Get selected cipher name
            cipher_name = self.cipher_var.get()
            # Create fresh cipher instance (important for Caesar to use current shift)
            cipher = self.ciphers[cipher_name]()
            # Encrypt the message
            encrypted = cipher.encrypt(msg)

            # Format message for transmission
            if cipher_name == "caesar":
                # Special format for Caesar: include the shift value
                send_str = f"caesar:{self.caesar_shift.get()}:{encrypted}"
            else:
                # Standard format: cipher_name:ciphertext
                send_str = f"{cipher_name}:{encrypted}"

            # Send to server (will be broadcast to all other users)
            self.client.send(send_str.encode('utf-8'))
            # Display plaintext locally so user sees what they sent
            self.chat_area.insert(tk.END, f"You> {msg}\n")
            self.chat_area.see(tk.END)  # Scroll to bottom

        # Clear input field for next message
        self.msg_entry.delete(0, tk.END)

    def receive(self):
        """
        Background thread: Continuously receive and process messages from server.
        
        MESSAGES CAN BE:
          1. System messages (join/leave announcements)
          2. Encrypted chat messages from other users
          3. Admin responses (/list results, /help, etc.)
          4. Kick/ban notifications
        
        FLOW:
          1. Receive raw message from server
          2. Check if it's a kick/ban notification
          3. If it contains ">", it's a chat message - parse sender and encrypted payload
          4. Identify cipher type and decrypt
          5. Display decrypted message
        """
        while True:
            try:
                # Receive message from server
                msg = self.client.recv(4096).decode('utf-8', errors='ignore')
                if not msg:
                    # Empty message = connection closed
                    break

                # === CHECK: Kick/Ban notification ===
                if "KICKED" in msg or "BANNED" in msg:
                    # User was kicked or banned
                    self.chat_area.insert(tk.END, "\n=== YOU WERE KICKED OR BANNED ===\n")
                    messagebox.showwarning("Disconnected", "You have been kicked/banned.")
                    self.root.after(500, self.root.quit)  # Close client after 500ms
                    break

                # === DECRYPT: Chat messages from other users ===
                if ">" in msg:
                    # Message format: "sender_nick> encrypted_message"
                    sender_part, rest = msg.split(">", 1)  # Split on first '>'
                    sender = sender_part.strip()  # Get sender name
                    payload = rest.strip()  # Get encrypted payload

                    # === Parse and decrypt Caesar cipher (has shift parameter) ===
                    if payload.startswith("caesar:"):
                        # Format: caesar:shift:ciphertext
                        _, shift_str, ciphertext = payload.split(":", 2)
                        shift = int(shift_str)
                        cipher = CaesarCipher(shift=shift)  # Create with correct shift
                        decrypted = cipher.decrypt(ciphertext)
                        display_msg = f"{sender}> {decrypted}"
                    
                    # === Parse and decrypt other ciphers ===
                    else:
                        # Format: cipher_name:ciphertext
                        cipher_name, ciphertext = payload.split(":", 1)
                        cipher = self.ciphers[cipher_name]()  # Create cipher instance
                        decrypted = cipher.decrypt(ciphertext)  # Decrypt
                        display_msg = f"{sender}> {decrypted}"
                
                # === NO DECRYPTION NEEDED: System messages ===
                else:
                    # This is a system message (join/leave/command response)
                    display_msg = msg

                # === DISPLAY: Add to chat area ===
                self.chat_area.insert(tk.END, display_msg + "\n")
                self.chat_area.see(tk.END)  # Auto-scroll to bottom
            
            except Exception as e:
                # Connection error or malformed data - exit receive loop
                break

# ═════════════════════════════════════════════════════════════════════════════
# APPLICATION ENTRY POINT
# ═════════════════════════════════════════════════════════════════════════════

if __name__ == "__main__":
    # Create and run client
    ChatClient()
