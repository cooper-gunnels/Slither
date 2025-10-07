# client.py
import threading
import time
import urllib.parse
import socketio
from typing import Optional

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle
)

SERVER_URL_DEFAULT = "http://flask.cgunnels.org"
SERVER_URL = "https://flask.cgunnels.org"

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

            if text.strip().lower() in ("/quit", "/exit"):
                self.sio.disconnect()
                return

            if not self.aes_key:
                print("[i] Still negotiating keys. Please wait…")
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
