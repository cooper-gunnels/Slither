# server.py
import os
import time
from typing import Dict

from flask import Flask, request
from flask_socketio import SocketIO, emit, disconnect
from dotenv import load_dotenv

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle,
    handshake_salt
)

load_dotenv()

# Bind to localhost; Cloudflare Tunnel should proxy HTTP -> http://127.0.0.1:7000
HOST = os.getenv("CHAT_HOST", "127.0.0.1")
PORT = int(os.getenv("CHAT_PORT", "7000"))
CORS_ORIGINS = ["https://flask.cgunnels.org"]

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET", os.urandom(16).hex())

# Polling-only (Werkzeug + Cloudflare friendly) with tighter heartbeats
socketio = SocketIO(
    app,
    cors_allowed_origins=CORS_ORIGINS,
    async_mode="threading",
    allow_upgrades=False,   # force long-polling (no WS upgrade)
    ping_interval=10,       # faster dead-client detection
    ping_timeout=10,        # total ~20s worst-case
    # logger=True, engineio_logger=True,  # uncomment to debug
)

# ---- Keys and state ---------------------------------------------------------
SERVER_PRIV = generate_ec_keypair()
SERVER_PUB_PEM = serialize_public_key_pem(SERVER_PRIV.public_key())

# sid -> { "username": str, "client_pub_pem": str|None, "aes_key": bytes|None }
clients: Dict[str, Dict] = {}

def current_participants():
    return sorted([v["username"] for v in clients.values() if v.get("username")])

def broadcast_participants():
    """Send the current participants list to everyone (plaintext event)."""
    socketio.emit("participants", {"users": current_participants()})

def broadcast_system(message: str):
    """Encrypt and send a system message to every handshaken client (with noise)."""
    for rsid, recip in clients.items():
        key = recip.get("aes_key")
        if not key:
            continue
        bundle = aesgcm_encrypt(key, message.encode(), aad=b"chat", max_pad=64)
        socketio.emit(
            "chat_message_encrypted",
            {"from": "system", "bundle": bundle.__dict__},
            to=rsid
        )

# ---- HTTP -------------------------------------------------------------------
@app.route("/")
def index():
    return "Encrypted Chat Server is running."

# ---- Socket.IO events -------------------------------------------------------
@socketio.on("connect")
def on_connect():
    sid = request.sid
    username = request.args.get("username", f"user_{sid[:6]}")
    clients[sid] = {"username": username, "client_pub_pem": None, "aes_key": None}

    emit("server_pubkey", {"server_pub_pem": SERVER_PUB_PEM})
    print(f"[+] {username} connected ({sid})")

    # Update presence for everyone
    broadcast_participants()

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
        # Derive AES key using salted HKDF bound to both public keys
        salt = handshake_salt(SERVER_PUB_PEM, client_pub_pem)
        aes_key = derive_shared_key(SERVER_PRIV, client_pub, salt=salt)
    except Exception as e:
        emit("error", {"message": f"Key negotiation failed: {e}"})
        disconnect()
        return

    entry["client_pub_pem"] = client_pub_pem
    entry["aes_key"] = aes_key

    # Confirm to client that session is established
    emit("handshake_complete", {"ok": True})

    # Encrypted welcome (per-client) with padding + per-message AAD salt
    sys_msg = f"Welcome {entry['username']}! Handshake complete."
    bundle = aesgcm_encrypt(aes_key, sys_msg.encode(), aad=b"chat", max_pad=64)
    emit("chat_message_encrypted", {"from": "system", "bundle": bundle.__dict__})

    # Announce join to everyone (encrypted) + refresh presence
    broadcast_participants()
    broadcast_system(f"{entry['username']} has joined the chat.")

@socketio.on("chat_message_encrypted")
def on_chat_message_encrypted(data):
    """
    Client -> Server: { "bundle": {nonce_b64, ct_b64, [aad_b64]} }
    Server decrypts with sender's key and re-encrypts separately per recipient.
    """
    sid = request.sid
    sender = clients.get(sid)
    if not sender or not sender.get("aes_key"):
        emit("error", {"message": "Handshake not complete"})
        return

    try:
        b = data.get("bundle", {})
        bundle = CipherBundle(
            nonce_b64=b["nonce_b64"],
            ct_b64=b["ct_b64"],
            aad_b64=b.get("aad_b64"),
        )
        plaintext = aesgcm_decrypt(sender["aes_key"], bundle, aad=b"chat")
        message_text = plaintext.decode("utf-8", errors="replace")
    except Exception as e:
        emit("error", {"message": f"Decrypt failed: {e}"})
        return

    print(f"[msg] {sender['username']}: {message_text}")

    # Re-encrypt for each connected client (with noise)
    for rsid, recip in clients.items():
        key = recip.get("aes_key")
        if not key:
            continue
        out_bundle = aesgcm_encrypt(key, message_text.encode(), aad=b"chat", max_pad=64)
        socketio.emit(
            "chat_message_encrypted",
            {"from": sender["username"], "bundle": out_bundle.__dict__},
            to=rsid
        )

@socketio.on("who")
def on_who():
    emit("participants", {"users": current_participants()})


@socketio.on("client_quit")
def on_client_quit(data):
    """Immediate, explicit departure from a client (/quit) with ACK."""
    sid = request.sid
    entry = clients.pop(sid, None)
    if entry:
        username = entry.get("username", "someone")
        print(f"[-] {username} quit ({sid})")
        broadcast_participants()
        broadcast_system(f"{username} has left the chat.")

    # 1) Return an ACK to the client emit(callback=...) immediately.
    #    The return value is delivered as the Socket.IO ACK.
    ack = {"ok": True}

    # 2) Schedule the disconnect a moment later so the ACK has time to go out.
    socketio.start_background_task(_delayed_disconnect, sid)

    return ack  # <-- THIS is the ACK for the client's emit callback


def _delayed_disconnect(sid):
    time.sleep(0.05)  # tiny delay to let the ACK flush
    try:
        disconnect(sid=sid)
    except Exception:
        pass
@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    entry = clients.pop(sid, None)
    if entry:
        username = entry.get("username", "someone")
        print(f"[-] {username} disconnected ({sid})")
        # Update presence, then announce departure (encrypted)
        broadcast_participants()
        broadcast_system(f"{username} has left the chat.")

# ---- Main -------------------------------------------------------------------
if __name__ == "__main__":
    print(f"Starting Encrypted Chat Server on {HOST}:{PORT} ...")
    socketio.run(app, host=HOST, port=PORT, allow_unsafe_werkzeug=True)
