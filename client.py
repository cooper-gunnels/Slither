# client.py
import threading
import time
import urllib.parse
import socketio
from typing import Optional
from typing import Dict
from flask import request
from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle
)

SERVER_URL_DEFAULT = "http://flask.cgunnels.org"
SERVER_URL = "https://flask.cgunnels.org"
clients: Dict[str, Dict] = {}

def current_participants():
    """Return sorted list of connected usernames based on our clients map."""
    return sorted([v["username"] for v in clients.values() if v.get("username")])

def broadcast_participants():
    """Send the current list to everyone (plaintext event)."""
    socketio.emit("participants", {"users": current_participants()})

def broadcast_system(message: str):
    """Encrypt and send a system message to each *handshaken* client."""
    for rsid, recip in clients.items():
        key = recip.get("aes_key")
        if not key:
            continue
        bundle = aesgcm_encrypt(key, message.encode("utf-8"), aad=b"chat")
        socketio.emit(
            "chat_message_encrypted",
            {"from": "system", "bundle": bundle.__dict__},
            to=rsid
        )

class ChatClient:
    def __init__(self, server_url: str, username: str):
        self.sio = socketio.Client(reconnection=True, logger=False, engineio_logger=False)
        self.server_url = server_url
        self.username = username

        # Ephemeral EC keypair for this session
        self.priv = generate_ec_keypair()
        self.aes_key: Optional[bytes] = None

        self._register_handlers()

    def _register_handlers(self):
        @self.sio.event
        def connect():
            print("[i] Connected to server, waiting for server pubkey...")
            
        @self.sio.event
        def disconnect():
            print("[client] disconnected.")

        @self.sio.on("server_pubkey")
        def _server_pubkey(data):
            try:
                server_pub_pem = data["server_pub_pem"]
                server_pub = load_public_key_pem(server_pub_pem)
                # Derive AES key
                self.aes_key = derive_shared_key(self.priv, server_pub)
                # Wait until client is marked connected (belt & suspenders)
                for _ in range(20):
                    if self.sio.connected:
                        break
                    time.sleep(0.05)
                # Send our ephemeral public key to finish handshake
                my_pub_pem = serialize_public_key_pem(self.priv.public_key())
                self.sio.emit("client_pubkey", {"client_pub_pem": my_pub_pem}, namespace="/")
            except Exception as e:
                print(f"[!] Handshake error: {e}")
                self.sio.disconnect()

        @self.sio.on("handshake_complete")
        def _handshake_complete(data):
            if data.get("ok"):
                print("[i] Secure session established (AES-GCM key derived).")

        @self.sio.on("chat_message_encrypted")
        def _chat_message_encrypted(data):
            if not self.aes_key:
                return
            try:
                sender = data.get("from", "unknown")
                b = data["bundle"]
                bundle = CipherBundle(nonce_b64=b["nonce_b64"], ct_b64=b["ct_b64"])
                pt = aesgcm_decrypt(self.aes_key, bundle, aad=b"chat")
                msg = pt.decode("utf-8", errors="replace")
                print(f"\n[{sender}] {msg}")
            except Exception as e:
                print(f"[!] Decrypt failed: {e}")

        @self.sio.on("error")
        def _error(data):
            print(f"[!] Server error: {data}")

        @self.sio.event
        def connect_error(data):
            print(f"[!] connect_error: {data}")

        @self.sio.on("participants")
        def _participants(data):
            users = data.get("users", [])
            print(f"[participants] {', '.join(users) if users else '(none)'}")


    def connect(self):
        # Append username as query param
        url = self.server_url
        sep = '&' if '?' in url else '?'
        url = f"{url}{sep}username={urllib.parse.quote(self.username)}"

        # Force POLLING-ONLY to avoid Werkzeug websocket issues
        self.sio.connect(
            url,
            transports=["polling"],        # <— important
            headers={},
            auth=None,
            socketio_path="socket.io"
        )
        print("[i] Connected. Type messages and press Enter. Use /quit to exit.")
        threading.Thread(target=self.input_loop, daemon=True).start()
        self.sio.wait()

    def input_loop(self):
        while True:
            try:
                text = input()
            except EOFError:
                text = "/quit"

            cmd = text.strip().lower()

            # show current participants
            if cmd in ("/who", "/participants"):
                self.sio.emit("who")
                # Optional immediate feedback while waiting on server reply:
                # print("[participants] (request sent)")
                continue

            # quit cleanly
            if cmd in ("/quit", "/exit"):
                print("[client] disconnecting…")
                self.sio.disconnect()
                return

            if not self.aes_key:
                # Optional: uncomment if you want a hint
                # print("[i] Still negotiating keys. Please wait…")
                continue

            bundle = aesgcm_encrypt(self.aes_key, text.encode("utf-8"), aad=b"chat")
            self.sio.emit("chat_message_encrypted", {"bundle": bundle.__dict__})


def main():
    username = input("Choose a username: ").strip() or "guest"
    #url = input(f"Server URL [{SERVER_URL_DEFAULT}]: ").strip() or SERVER_URL_DEFAULT
    client = ChatClient(SERVER_URL, username)
    try:
        client.connect()
    except KeyboardInterrupt:
        print("\n[i] Bye.")

if __name__ == "__main__":
    main()
