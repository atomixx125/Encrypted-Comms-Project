import socket
import threading
from abc import ABC, abstractmethod
from datetime import datetime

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

class ChatServer:
    def __init__(self):
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(('0.0.0.0', 5555))
        self.server.listen(5)
        self.clients = {}
        self.admins = set()
        self.banned_ips = set()
        self.ciphers = {
            "caesar": CaesarCipher(),
            "vigenere": VigenereCipher(),
            "rot13": ROT13Cipher(),
            "rsa": LittleRSACipher()
        }
        print("🚀 Encrypted Chat Server started on port 5555")
        print("Commands: /admin secret | /kick nick | /ban nick | /list | /help")

    def log_message(self, message: str):
        try:
            with open("chat.log", "a", encoding="utf-8") as f:
                timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                f.write(f"[{timestamp}] {message}\n")
        except:
            pass

    def broadcast(self, message: str, exclude=None):
        for client in list(self.clients.keys()):
            if client == exclude:
                continue
            try:
                client.send(message.encode('utf-8'))
            except:
                self.remove_client(client)

    def remove_client(self, client):
        if client in self.clients:
            nick = self.clients[client]['nick']
            self.broadcast(f"{nick} has left the chat.", exclude=client)
            self.log_message(f"{nick} disconnected")
            if client in self.admins:
                self.admins.remove(client)
            del self.clients[client]
        client.close()

    def handle_command(self, client, command_str: str):
        # (unchanged from previous version - same admin/kick/ban logic)
        if client not in self.clients:
            return
        sender_nick = self.clients[client]['nick']
        parts = command_str.split()
        cmd = parts[0][1:].lower()

        if cmd == "admin" and len(parts) > 1 and parts[1] == "secret":
            self.admins.add(client)
            client.send("Admin privileges granted!".encode('utf-8'))
            self.log_message(f"ADMIN LOGIN: {sender_nick}")
            return

        if client not in self.admins:
            client.send("Admin-only command! Use /admin secret first.".encode('utf-8'))
            return

        if cmd == "kick" and len(parts) > 1:
            target = parts[1]
            for c, info in list(self.clients.items()):
                if info['nick'].lower() == target.lower():
                    self.broadcast(f"👢 Admin kicked {target}")
                    self.log_message(f"KICKED {target}")
                    c.send("KICKED".encode('utf-8'))
                    self.remove_client(c)
                    return
            client.send(f"User {target} not found.".encode('utf-8'))

        elif cmd == "ban" and len(parts) > 1:
            target = parts[1]
            for c, info in list(self.clients.items()):
                if info['nick'].lower() == target.lower():
                    ip = info['addr'][0]
                    self.banned_ips.add(ip)
                    self.broadcast(f"Admin banned {target} (IP: {ip})")
                    self.log_message(f"BANNED {target} ({ip})")
                    c.send("BANNED".encode('utf-8'))
                    self.remove_client(c)
                    return
            client.send(f"User {target} not found.".encode('utf-8'))

        elif cmd == "list":
            online = [info['nick'] for info in self.clients.values()]
            client.send(f"Online users ({len(online)}): {', '.join(online)}".encode('utf-8'))

        elif cmd == "help":
            help_text = "/admin secret | /kick nick | /ban nick | /list | /help"
            client.send(help_text.encode('utf-8'))
        else:
            client.send("Unknown command. Type /help".encode('utf-8'))

    def handle_client(self, client, addr):
        try:
            data = client.recv(4096).decode('utf-8', errors='ignore')
            if not data.startswith("NICK:"):
                client.close()
                return
            nick = data[5:].strip()[:20]
            if addr[0] in self.banned_ips:
                client.send("BANNED".encode('utf-8'))
                client.close()
                return

            self.clients[client] = {'nick': nick, 'addr': addr}
            join_msg = f"{nick} has joined the chat!"
            self.log_message(join_msg)
            self.broadcast(join_msg)

            if len(self.clients) == 1:
                self.admins.add(client)
                client.send("You are the first user — admin privileges granted!".encode('utf-8'))

        except:
            client.close()
            return

        while True:
            try:
                data = client.recv(4096).decode('utf-8', errors='ignore')
                if not data or data.strip() == "":
                    continue

                if data.startswith('/'):
                    self.handle_command(client, data)
                    continue

                # REAL ENCRYPTED CHAT MESSAGE
                if ':' in data:
                    cipher_name, ciphertext = data.split(':', 1)
                    sender_nick = self.clients[client]['nick']
                    encrypted_on_wire = f"{cipher_name}:{ciphertext}"

                    # Show both versions in server terminal + log
                    print(f"[SERVER] ENCRYPTED ON WIRE from {sender_nick}: {encrypted_on_wire}")
                    self.log_message(f"ENCRYPTED ON WIRE from {sender_nick}: {encrypted_on_wire}")

                    # Decrypt for demo (server can see plaintext)
                    cipher = self.ciphers.get(cipher_name.lower(), ROT13Cipher())
                    try:
                        decrypted = cipher.decrypt(ciphertext)
                        print(f"[SERVER] DECRYPTED MESSAGE from {sender_nick}: {decrypted}")
                        self.log_message(f"DECRYPTED MESSAGE from {sender_nick}: {decrypted}")
                    except:
                        decrypted = ciphertext
                        print(f"[SERVER] DECRYPT ERROR from {sender_nick}")

                    # Broadcast ONLY the encrypted version (attacker sees this)
                    broadcast_msg = f"{sender_nick}> {encrypted_on_wire}"
                    self.broadcast(broadcast_msg, exclude=client)

            except:
                break

        self.remove_client(client)

    def start(self):
        while True:
            client, addr = self.server.accept()
            print(f"New connection from {addr}")
            threading.Thread(target=self.handle_client, args=(client, addr), daemon=True).start()

if __name__ == "__main__":
    ChatServer().start()