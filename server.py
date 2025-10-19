# server_e2ee.py — E2EE relay server with instant leave ACK + single announce
import os
from typing import Dict, Optional, Any, List, Set

from flask import Flask, request
from flask_socketio import SocketIO, emit, disconnect
from dotenv import load_dotenv

load_dotenv()

HOST = os.getenv("CHAT_HOST", "127.0.0.1")
PORT = int(os.getenv("CHAT_PORT", "7000"))

CORS = os.getenv("CORS_ORIGINS", "https://flask.cgunnels.org")
if CORS == "*":
    CORS_ORIGINS = "*"
else:
    CORS_ORIGINS = [o.strip() for o in CORS.split(",") if o.strip()]

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET", os.urandom(16).hex())

socketio = SocketIO(
    app,
    cors_allowed_origins=CORS_ORIGINS,
    async_mode="threading",
    allow_upgrades=False,     # keep long-poll for Cloudflare/Werkzeug
    ping_interval=8,          # a bit tighter pings
    ping_timeout=8,
    # logger=True, engineio_logger=True,
)

USERS: Dict[str, Dict[str, Optional[str]]] = {}
LEFT_ANNOUNCED: Set[str] = set()


def _user_list() -> List[Dict[str, Any]]:
    return [
        {"sid": sid, "username": rec.get("username") or f"user_{sid[:6]}", "pubkey_pem": rec.get("pubkey_pem")}
        for sid, rec in USERS.items()
    ]


def _broadcast_user_list():
    socketio.emit("user_list", {"users": _user_list()})


@app.route("/")
def index():
    return "E2EE relay is running."


@socketio.on("connect")
def on_connect():
    sid = request.sid
    username = request.args.get("username", f"user_{sid[:6]}")
    USERS[sid] = {"username": username, "pubkey_pem": None}
    LEFT_ANNOUNCED.discard(sid)

    emit("welcome", {"sid": sid})
    emit("user_list", {"users": _user_list()})

    socketio.emit("user_joined", {"sid": sid, "username": username})
    _broadcast_user_list()
    print(f"[+] JOIN {username} ({sid})")


@socketio.on("announce_pubkey")
def on_announce_pubkey(data):
    sid = request.sid
    rec = USERS.get(sid)
    if not rec:
        disconnect()
        return
    pem = data.get("pubkey_pem")
    if not pem:
        emit("error", {"message": "Missing pubkey_pem"})
        return
    rec["pubkey_pem"] = pem
    _broadcast_user_list()


@socketio.on("list_users")
def on_list_users():
    emit("user_list", {"users": _user_list()})


@socketio.on("send_encrypted")
def on_send_encrypted(data):
    sid_from = request.sid
    rec_from = USERS.get(sid_from)
    if not rec_from:
        emit("error", {"message": "Unknown sender"})
        disconnect()
        return

    bundles = data.get("bundles", {})
    from_name = rec_from.get("username") or f"user_{sid_from[:6]}"

    for dest_sid, bundle in bundles.items():
        if dest_sid == sid_from or dest_sid not in USERS:
            continue
        socketio.emit(
            "recv_encrypted",
            {"from_sid": sid_from, "from_username": from_name, "bundle": bundle},
            to=dest_sid
        )
    emit("send_ack", {"ok": True})


@socketio.on("client_quit")
def on_client_quit(data):
    """Client-initiated quit: announce immediately, ACK, then we drop them."""
    sid = request.sid
    rec = USERS.get(sid)
    if not rec:
        # return an ACK anyway so client can proceed
        return {"ok": True}
    username = rec.get("username") or f"user_{sid[:6]}"
    print(f"[x] QUIT {username} ({sid})")

    # Announce immediately (once)
    if sid not in LEFT_ANNOUNCED:
        socketio.emit("user_left", {"sid": sid, "username": username})
        LEFT_ANNOUNCED.add(sid)

    USERS.pop(sid, None)
    _broadcast_user_list()

    # Returning a value sends an ACK to the client (python-socketio feature)
    return {"ok": True}


@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    rec = USERS.pop(sid, None)
    if rec:
        username = rec.get("username") or f"user_{sid[:6]}"
        if sid not in LEFT_ANNOUNCED:
            socketio.emit("user_left", {"sid": sid, "username": username})
            LEFT_ANNOUNCED.add(sid)
        print(f"[-] LEAVE {username} ({sid})")
        _broadcast_user_list()
    LEFT_ANNOUNCED.discard(sid)


if __name__ == "__main__":
    print(f"Starting E2EE relay on {HOST}:{PORT} …")
    socketio.run(app, host=HOST, port=PORT, allow_unsafe_werkzeug=True)
