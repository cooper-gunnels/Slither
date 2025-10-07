# server.py
import os
import json
from typing import Dict, Optional

from flask import Flask, request
from flask_socketio import SocketIO, emit, disconnect
from dotenv import load_dotenv

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle
)

load_dotenv()

HOST = os.getenv("CHAT_HOST", "0.0.0.0")
PORT = int(os.getenv("CHAT_PORT", "7000"))
CORS_ORIGINS = os.getenv("CORS_ORIGINS", "*")  # lock this down if you want

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET", os.urandom(16).hex())

# Use eventlet for robust WebSocket support behind Cloudflare tunnels
socketio = SocketIO(
    app,
    cors_allowed_origins=["https://flask.cgunnels.org"],  # not '*'
    async_mode="threading",
    allow_upgrades=False,  # force long-polling (no WS upgrade)
    # (optional) logger=True, engineio_logger=True,
)

# Server static (long-lived) ECC keypair
SERVER_PRIV = generate_ec_keypair()
SERVER_PUB_PEM = serialize_public_key_pem(SERVER_PRIV.public_key())

# In-memory session state
# sid -> { "username": str, "client_pub_pem": str, "aes_key": bytes }
clients: Dict[str, Dict] = {}

@app.route("/")
def index():
    return "Encrypted Chat Server is running."

@socketio.on("connect")
def on_connect():
    # You can pass ?username=YourName in the client connection URL
    username = request.args.get("username", f"user_{request.sid[:6]}")
    sid = request.sid
    clients[sid] = {"username": username, "client_pub_pem": None, "aes_key": None}

    # Send server pubkey to client to kick off ECDH
    emit("server_pubkey", {"server_pub_pem": SERVER_PUB_PEM})
    print(f"[+] {username} connected ({sid})")

@socketio.on("client_pubkey")
def on_client_pubkey(data):
    """Client sends its ephemeral public key (PEM). We derive the AES key."""
    sid = request.sid
    entry = clients.get(sid)
    if not entry:
        disconnect()
        return

    client_pub_pem = data.get("client_pub_pem")
    if not client_pub_pem:
        emit("error", {"message": "Missing client_pub_pem"})
        return

    try:
        client_pub = load_public_key_pem(client_pub_pem)
        aes_key = derive_shared_key(SERVER_PRIV, client_pub)
    except Exception as e:
        emit("error", {"message": f"Key negotiation failed: {e}"})
        disconnect()
        return

    entry["client_pub_pem"] = client_pub_pem
    entry["aes_key"] = aes_key

    # Confirm to client that session is established
    emit("handshake_complete", {"ok": True})
    # Optionally send a system message (encrypted) just to this client
    sys_msg = f"Welcome {entry['username']}! Handshake complete."
    bundle = aesgcm_encrypt(aes_key, sys_msg.encode(), aad=b"chat")  # was b"sysmsg"
    emit("chat_message_encrypted", {"from": "system", "bundle": bundle.__dict__})

@socketio.on("chat_message_encrypted")
def on_chat_message_encrypted(data):
    """
    Client -> Server: { "bundle": {nonce_b64, ct_b64} }
    Server decrypts using the sender's key and re-encrypts separately per recipient.
    """
    sid = request.sid
    sender = clients.get(sid)
    if not sender or not sender.get("aes_key"):
        emit("error", {"message": "Handshake not complete"})
        return

    try:
        b = data.get("bundle", {})
        bundle = CipherBundle(nonce_b64=b["nonce_b64"], ct_b64=b["ct_b64"])
        plaintext = aesgcm_decrypt(sender["aes_key"], bundle, aad=b"chat")
        message_text = plaintext.decode("utf-8", errors="replace")
    except Exception as e:
        emit("error", {"message": f"Decrypt failed: {e}"})
        return

    print(f"[msg] {sender['username']}: {message_text}")

    # Re-encrypt for each connected client
    for rsid, recip in clients.items():
        if not recip.get("aes_key"):
            continue
        out_bundle = aesgcm_encrypt(recip["aes_key"], message_text.encode(), aad=b"chat")
        socketio.emit(
            "chat_message_encrypted",
            {"from": sender["username"], "bundle": out_bundle.__dict__},
            to=rsid
        )

@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    entry = clients.pop(sid, None)
    if entry:
        print(f"[-] {entry['username']} disconnected ({sid})")

if __name__ == "__main__":
    # Bind to 0.0.0.0:7000 so the Cloudflare HTTP tunnel can reach it.
    print(f"Starting Encrypted Chat Server on {HOST}:{PORT} ...")
    socketio.run(app, host="127.0.0.1", port=7000, allow_unsafe_werkzeug=True)
