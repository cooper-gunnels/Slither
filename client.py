# client.py
import threading
import time
import urllib.parse
import socketio
from typing import Optional

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle, handshake_salt
)

# Hardcode the public tunnel URL (polling via Cloudflare)
SERVER_URL = "https://flask.cgunnels.org"


class ChatClient:
    def __init__(self, server_url: str, username: str):
        # quiet; flip to True while debugging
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

        @self.sio.event
        def connect_error(data):
            print(f"[connect_error] {data}")

        @self.sio.on("server_pubkey")
        def _server_pubkey(data):
            try:
                server_pub_pem = data["server_pub_pem"]
                server_pub = load_public_key_pem(server_pub_pem)

                # Derive AES key using salted HKDF bound to both public keys
                my_pub_pem = serialize_public_key_pem(self.priv.public_key())
                salt = handshake_salt(server_pub_pem, my_pub_pem)
                self.aes_key = derive_shared_key(self.priv, server_pub, salt=salt)

                # Wait until Engine.IO marks us connected (belt & suspenders)
                for _ in range(20):
                    if self.sio.connected:
                        break
                    time.sleep(0.05)

                # Send our ephemeral public key to finish handshake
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
                # accept optional aad_b64 (new)
                bundle = CipherBundle(
                    nonce_b64=b["nonce_b64"],
                    ct_b64=b["ct_b64"],
                    aad_b64=b.get("aad_b64"),
                )
                pt = aesgcm_decrypt(self.aes_key, bundle, aad=b"chat")
                msg = pt.decode("utf-8", errors="replace")
                print(f"\n[{sender}] {msg}")
            except Exception as e:
                print(f"[!] Decrypt failed: {e}")

        @self.sio.on("participants")
        def _participants(data):
            users = data.get("users", [])
            print(f"[participants] {', '.join(users) if users else '(none)'}")

        @self.sio.on("error")
        def _error(data):
            # suppress noisy server errors unless debugging
            pass

    def connect(self):
        # Append username as query param (server reads it from request.args)
        url = self.server_url
        sep = '&' if '?' in url else '?'
        url = f"{url}{sep}username={urllib.parse.quote(self.username)}"

        # Force POLLING-ONLY to avoid WS upgrade behind Cloudflare
        self.sio.connect(
            url,
            transports=["polling"],
            headers={},
            auth=None,
            socketio_path="socket.io",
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

            if cmd in ("/who", "/participants"):
                self.sio.emit("who")
                continue

            if cmd in ("/quit", "/exit"):
                print("[client] disconnecting…")
                try:
                    # tell the server right now so it can broadcast immediately
                    self.sio.emit("client_quit", {"reason": "user_exit"})
                    # give it a tick to flush the emit over polling
                    time.sleep(0.1)
                except Exception:
                    pass
                self.sio.disconnect()
                return
                
            if not self.aes_key:
                # still negotiating keys; ignore plain text until ready
                continue

            # Encrypt with padding + per-message AAD salt
            bundle = aesgcm_encrypt(self.aes_key, text.encode("utf-8"), aad=b"chat", max_pad=64)
            self.sio.emit("chat_message_encrypted", {"bundle": bundle.__dict__})


def main():
    username = input("Choose a username: ").strip() or "guest"
    client = ChatClient(SERVER_URL, username)
    try:
        client.connect()
    except KeyboardInterrupt:
        print("\n[i] Bye.")


if __name__ == "__main__":
    main()
