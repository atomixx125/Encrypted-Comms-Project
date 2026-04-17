import socket
import threading
import tkinter as tk
from tkinter import scrolledtext, ttk, simpledialog, messagebox
from abc import ABC, abstractmethod  # for Cipher classes

class Cipher(ABC):
    @abstractmethod
    def encrypt(self, text: str) -> str:
        pass
    @abstractmethod
    def decrypt(self, text: str) -> str:
        pass

class CaesarCipher(Cipher):
    def __init__(self, shift=3):
        self.shift = shift
    def encrypt(self, text): 
        return ''.join(chr((ord(c) + self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)
    def decrypt(self, text): 
        return ''.join(chr((ord(c) - self.shift - 65) % 26 + 65) if c.isupper() else c for c in text)

class VigenereCipher(Cipher):
    def __init__(self, key="KEY"):
        self.key = key.upper()
    def encrypt(self, text):
        result = []
        key_idx = 0
        for char in text:
            if char.isalpha():
                shift = ord(self.key[key_idx % len(self.key)]) - 65
                base = ord('A') if char.isupper() else ord('a')
                result.append(chr((ord(char) - base + shift) % 26 + base))
                key_idx += 1
            else:
                result.append(char)
        return ''.join(result)
    def decrypt(self, text):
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
    def encrypt(self, text):
        return text.translate(str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                                           "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"))
    def decrypt(self, text):
        return self.encrypt(text)

class LittleRSACipher(Cipher):
    def __init__(self):
        self.p = 61
        self.q = 53
        self.n = self.p * self.q
        self.e = 17
        self.d = pow(self.e, -1, (self.p-1)*(self.q-1))
    def encrypt(self, text):
        return ','.join(str(pow(ord(c), self.e, self.n)) for c in text)
    def decrypt(self, text):
        nums = [int(x) for x in text.split(',')]
        return ''.join(chr(pow(n, self.d, self.n)) for n in nums)

class ChatClient:
    def __init__(self):
        self.client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.client.connect(('127.0.0.1', 5555))
        
        self.root = tk.Tk()
        self.root.withdraw()
        self.nick = simpledialog.askstring("Nickname", "Choose your nickname:", initialvalue="User")
        if not self.nick or not self.nick.strip():
            self.nick = "Anon"
        self.root.deiconify()
        self.root.title(f"Encrypted Chat — {self.nick}")
        self.root.geometry("700x500")
        
        self.client.send(f"NICK:{self.nick}".encode('utf-8'))

        # GUI
        self.chat_area = scrolledtext.ScrolledText(self.root, height=20)
        self.chat_area.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        self.msg_entry = ttk.Entry(self.root, width=50)
        self.msg_entry.pack(side=tk.LEFT, padx=10, pady=10, fill=tk.X, expand=True)
        
        # HIT ENTER TO SEND
        self.msg_entry.bind("<Return>", lambda event: self.send())
        
        self.cipher_var = tk.StringVar(value="rot13")
        ttk.Combobox(self.root, textvariable=self.cipher_var, 
                    values=["caesar", "vigenere", "rot13", "rsa"]).pack(side=tk.LEFT, padx=5)
        
        ttk.Button(self.root, text="Send", command=self.send).pack(side=tk.RIGHT, padx=10)
        
        ttk.Label(self.root, text="Commands: /kick nick | /ban nick | /list | /admin secret | /help", 
                 foreground="gray").pack(pady=2)

        # Cipher instances for this client
        self.ciphers = {
            "caesar": CaesarCipher(),
            "vigenere": VigenereCipher(),
            "rot13": ROT13Cipher(),
            "rsa": LittleRSACipher()
        }

        threading.Thread(target=self.receive, daemon=True).start()
        self.root.mainloop()

    def send(self):
        msg = self.msg_entry.get().strip()
        if not msg:
            return
        
        if msg.startswith('/'):
            self.client.send(msg.encode('utf-8'))
            self.chat_area.insert(tk.END, f" Command sent: {msg}\n")
        else:
            # CLIENT-SIDE ENCRYPTION
            cipher_name = self.cipher_var.get()
            cipher = self.ciphers.get(cipher_name.lower(), ROT13Cipher())
            encrypted = cipher.encrypt(msg)
            send_str = f"{cipher_name}:{encrypted}"
            self.client.send(send_str.encode('utf-8'))
            
            # Local echo (cleartext)
            self.chat_area.insert(tk.END, f"You> {msg}\n")
            self.chat_area.see(tk.END)
        
        self.msg_entry.delete(0, tk.END)

    def receive(self):
        while True:
            try:
                msg = self.client.recv(4096).decode('utf-8', errors='ignore')
                if not msg:
                    break
                
                if "KICKED" in msg or "BANNED" in msg:
                    self.chat_area.insert(tk.END, "\n=== YOU WERE KICKED OR BANNED ===\n")
                    self.chat_area.see(tk.END)
                    messagebox.showwarning("Disconnected", "You have been kicked/banned from the server.")
                    self.root.after(500, self.root.quit)
                    break
                
                # Parse encrypted broadcast from server
                if ">" in msg and ":" in msg.split(">", 1)[1]:
                    try:
                        sender_part, rest = msg.split(">", 1)
                        sender = sender_part.strip()
                        cipher_part = rest.strip()
                        if ":" in cipher_part:
                            cipher_name, ciphertext = cipher_part.split(":", 1)
                            cipher = self.ciphers.get(cipher_name.lower(), ROT13Cipher())
                            decrypted = cipher.decrypt(ciphertext)
                            display_msg = f"{sender}> {decrypted}"
                        else:
                            display_msg = msg
                    except:
                        display_msg = msg
                else:
                    display_msg = msg
                
                self.chat_area.insert(tk.END, display_msg + "\n")
                self.chat_area.see(tk.END)
            except:
                break

if __name__ == "__main__":
    ChatClient()