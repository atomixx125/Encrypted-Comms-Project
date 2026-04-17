import socket
import time

print("🔴 ATTACKER MODE ACTIVATED - Eavesdropping on port 5555")
print("This script can ONLY see encrypted messages (gibberish).")
print("Legit users see cleartext.\n")

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(('127.0.0.1', 5555))

# Join so the server accepts us (harmless for demo)
client.send(b"NICK:Eavesdropper")
print("Connected as Eavesdropper. Intercepting all traffic...\n")

try:
    while True:
        data = client.recv(4096).decode('utf-8', errors='ignore')
        if data:
            print(f"ATTACKER INTERCEPTED (ENCRYPTED): {data.strip()}")
        time.sleep(0.05)
except KeyboardInterrupt:
    print("\n\nAttacker shutting down...")
except Exception as e:
    print(f"Error: {e}")
finally:
    client.close()
