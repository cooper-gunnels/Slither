# server.py — E2EE relay server with cid/sid mapping, reconnect, room requests, key epochs
import os
from typing import Dict, Optional, Any, List

from flask import Flask, request
from flask_socketio import SocketIO, emit, disconnect
from dotenv import load_dotenv

load_dotenv()

HOST = os.getenv("CHAT_HOST", "127.0.0.1")
PORT = int(os.getenv("CHAT_PORT", "7000"))

# Room model stores client_ids (cids), not sids
# ROOMS[rid] = {"name": str, "owner_cid": str, "members": set[cid], "pending": set[cid]}
ROOMS: Dict[str, Dict[str, Any]] = {}

# Session index
# SESS[cid] = {"sid": Optional[str], "username": str, "pubkey_pem": Optional[str], "quit": bool}
SESS: Dict[str, Dict[str, Any]] = {}

# Maps for quick lookup
SID_TO_CID: Dict[str, str] = {}  # sid -> cid
CID_TO_SID: Dict[str, str] = {}  # cid -> sid (live only)

CORS = os.getenv("CORS_ORIGINS", "https://flask.cgunnels.org")
CORS_ORIGINS = "*" if CORS == "*" else [o.strip() for o in CORS.split(",") if o.strip()]

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET", os.urandom(16).hex())

socketio = SocketIO(
    app,
    cors_allowed_origins=CORS_ORIGINS,
    async_mode="threading",
    allow_upgrades=True,   # <- enable websocket upgrades
    ping_interval=8,
    ping_timeout=8,
)

# ---------- helpers ----------

def _live_sid(cid: str) -> Optional[str]:
    return CID_TO_SID.get(cid)

def _username(cid: str) -> str:
    rec = SESS.get(cid) or {}
    return rec.get("username") or f"user_{cid[:6]}"

def _user_list() -> List[Dict[str, Any]]:
    out = []
    for cid, rec in SESS.items():
        out.append({
            "sid": rec.get("sid"),  # may be None if offline
            "cid": cid,
            "username": rec.get("username") or f"user_{cid[:6]}",
            "pubkey_pem": rec.get("pubkey_pem"),
        })
    return out

def _rooms_list() -> List[Dict[str, Any]]:
    return [{"room_id": rid, "name": r["name"]} for rid, r in ROOMS.items()]

def _push_room_user_list(rid: str):
    r = ROOMS.get(rid)
    if not r: return
    payload = {
        "room_id": rid,
        "owner_cid": r["owner_cid"],  # <--- ADD THIS LINE
        "users": [
            {
                "sid": SESS[cid].get("sid"),
                "username": _username(cid),
            }
            for cid in sorted(r["members"])
        ],
    }
    for mcid in r["members"]:
        t_sid = _live_sid(mcid)
        if t_sid:
            socketio.emit("room_user_list", payload, to=t_sid)

def _close_room(rid: str, reason: str = "closed"):
    r = ROOMS.pop(rid, None)
    if not r:
        return
    payload = {"room_id": rid, "room_name": r["name"], "reason": reason}
    for mcid in list(r["members"]):
        msid = _live_sid(mcid)
        if msid:
            socketio.emit("room_closed", payload, to=msid)
    # broadcast updated rooms to everyone
    socketio.emit("rooms_list", {"rooms": _rooms_list()})

# ---------- routes & events ----------

@app.route("/")
def index():
    return "E2EE relay is running."

@socketio.on("connect")
def on_connect():
    sid = request.sid
    username = request.args.get("username") or f"user_{sid[:6]}"
    client_id = request.args.get("client_id") or sid

    SID_TO_CID[sid] = client_id
    CID_TO_SID[client_id] = sid  # keep live reverse map

    if client_id not in SESS:
        SESS[client_id] = {"sid": sid, "username": username, "pubkey_pem": None, "quit": False}
    else:
        SESS[client_id]["sid"] = sid
        if not SESS[client_id].get("username"):
            SESS[client_id]["username"] = username

    emit("welcome", {"sid": sid})
    socketio.emit("rooms_list", {"rooms": _rooms_list()})

@socketio.on("announce_pubkey")
def on_announce_pubkey(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    if not cid or cid not in SESS:
        disconnect(); return
    pem = (data or {}).get("pubkey_pem")
    if not pem:
        emit("error", {"message": "Missing pubkey_pem"}); return
    SESS[cid]["pubkey_pem"] = pem

@socketio.on("list_users")
def on_list_users():
    return {"users": _user_list()}

@socketio.on("list_rooms")
def on_list_rooms():
    emit("rooms_list", {"rooms": _rooms_list()})

@socketio.on("create_room")
def on_create_room(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    if not cid:
        disconnect(); return
    name = (data or {}).get("name") or f"room-{cid[:6]}"
    rid = f"{name}-{cid[:6]}"
    if rid in ROOMS:
        emit("error", {"message": "Room already exists"}); return

    ROOMS[rid] = {"name": name, "owner_cid": cid, "members": {cid}, "pending": set()}
    emit("room_created", {"room_id": rid, "name": name})
    socketio.emit("rooms_list", {"rooms": _rooms_list()})
    _push_room_user_list(rid)

@socketio.on("request_join")
def on_request_join(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    rid = (data or {}).get("room_id")
    r = ROOMS.get(rid)

    if not cid or not r:
        emit("error", {"message": "No such room"}); return

    if cid in r["members"]:
        emit("join_already", {"room_id": rid}); return
    if cid == r["owner_cid"]:
        emit("error", {"message": "Owner already in room"}); return

    r["pending"].add(cid)
    owner_sid = _live_sid(r["owner_cid"])
    if owner_sid:
        socketio.emit("join_request", {
            "room_id": rid,
            "room_name": r["name"],
            "requester_cid": cid,
            "requester_sid": _live_sid(cid),
            "requester_username": _username(cid),
            "requester_pubkey_pem": SESS.get(cid, {}).get("pubkey_pem"),
        }, to=owner_sid)
    emit("join_requested", {"room_id": rid})

@socketio.on("decide_join")
def on_decide_join(data):
    owner_sid = request.sid
    owner_cid = SID_TO_CID.get(owner_sid)
    rid = (data or {}).get("room_id")
    target_cid = (data or {}).get("requester_cid") or (data or {}).get("requester_sid")
    approve = bool((data or {}).get("approve", False))

    r = ROOMS.get(rid)
    if not r or r["owner_cid"] != owner_cid or target_cid not in r["pending"]:
        emit("error", {"message": "Invalid approval"}); return

    r["pending"].discard(target_cid)
    if approve:
        r["members"].add(target_cid)
        t_sid = _live_sid(target_cid)
        if t_sid:
            socketio.emit("join_approved", {"room_id": rid, "room_name": r["name"]}, to=t_sid)
        emit("member_added", {"room_id": rid, "member_cid": target_cid})
        _push_room_user_list(rid)
    else:
        t_sid = _live_sid(target_cid)
        if t_sid:
            socketio.emit("join_denied", {"room_id": rid, "room_name": r["name"]}, to=t_sid)
        emit("member_denied", {"room_id": rid, "member_cid": target_cid})

@socketio.on("kick_member")
def on_kick_member(data):
    owner_sid = request.sid
    owner_cid = SID_TO_CID.get(owner_sid)
    rid = (data or {}).get("room_id")
    target_cid = (data or {}).get("target_cid")
    target_sid = (data or {}).get("target_sid")

    r = ROOMS.get(rid)
    if not r or owner_cid != r["owner_cid"]:
        emit("error", {"message": "Only the room owner can kick members"})
        return

    # Prefer explicit target_cid, but resolve from target_sid if needed
    if not target_cid and target_sid:
        target_cid = SID_TO_CID.get(target_sid)

    if not target_cid:
        emit("error", {"message": "Missing or unknown target member"})
        return

    if target_cid == owner_cid:
        emit("error", {"message": "Owner cannot kick themselves"})
        return

    if target_cid not in r["members"]:
        emit("error", {"message": "Target is not a member of this room"})
        return

    # Remove from membership & pending
    r["members"].discard(target_cid)
    r["pending"].discard(target_cid)

    t_sid = _live_sid(target_cid)
    uname = _username(target_cid)

    # Tell the kicked client
    if t_sid:
        socketio.emit("kicked", {
            "room_id": rid,
            "room_name": r["name"],
            "reason": "Removed by room owner",
        }, to=t_sid)

    # Inform remaining members
    for mcid in list(r["members"]):
        msid = _live_sid(mcid)
        if msid:
            socketio.emit("room_member_left", {
                "room_id": rid,
                "member_sid": t_sid,
                "member_username": uname,
            }, to=msid)

    # Refresh full list for everyone
    _push_room_user_list(rid)

    # Tell the owner so they can rotate keys
    socketio.emit("member_kicked", {
        "room_id": rid,
        "target_cid": target_cid,
        "target_username": uname,
    }, to=owner_sid)

@socketio.on("room_users")
def on_room_users(data):
    rid = (data or {}).get("room_id")
    cid = SID_TO_CID.get(request.sid)
    r = ROOMS.get(rid)
    if not r or cid not in r["members"]:
        emit("error", {"message": "Not a room member"}); return
    _push_room_user_list(rid)

@socketio.on("room_join_ready")
def on_room_join_ready(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    rid = (data or {}).get("room_id")
    r = ROOMS.get(rid)
    if not r or cid not in r["members"]:
        emit("error", {"message": "Not a member"}); return

    for mcid in list(r["members"]):
        if mcid == cid:
            continue
        t_sid = _live_sid(mcid)
        if t_sid:
            socketio.emit("room_member_joined", {
                "room_id": rid,
                "member_sid": sid,
                "member_username": _username(cid),
            }, to=t_sid)

    _push_room_user_list(rid)

@socketio.on("send_room")
def on_send_room(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    rid = (data or {}).get("room_id")
    bundle = (data or {}).get("bundle")
    key_epoch = (data or {}).get("key_epoch")  # <--- pass-through epoch
    r = ROOMS.get(rid)
    if not r or not bundle or cid not in r["members"]:
        emit("error", {"message": "Invalid room message"}); return

    from_name = _username(cid)
    delivered = 0
    for mcid in r["members"]:
        if mcid == cid:
            continue
        t_sid = _live_sid(mcid)
        if not t_sid:
            continue
        socketio.emit("recv_room", {
            "room_id": rid,
            "from_sid": sid,
            "from_username": from_name,
            "bundle": bundle,
            "key_epoch": key_epoch,  # <--- forward epoch to recipients
        }, to=t_sid)
        delivered += 1
    emit("send_ack", {"ok": True, "delivered": delivered})

@socketio.on("room_epoch_bump")
def on_room_epoch_bump(data):
    """Owner notifies members that a new epoch will be/was rolled. Server does not track epoch."""
    sid = request.sid
    owner_cid = SID_TO_CID.get(sid)
    rid = (data or {}).get("room_id")
    r = ROOMS.get(rid)
    if not r or r["owner_cid"] != owner_cid:
        emit("error", {"message": "Only owner can bump epoch"}); return
    for mcid in r["members"]:
        msid = _live_sid(mcid)
        if msid:
            socketio.emit("room_epoch_changed", {
                "room_id": rid,
                # epoch intentionally omitted; clients carry/advance their local epoch
            }, to=msid)

@socketio.on("room_key_push")
def on_room_key_push(data):
    sid = request.sid
    owner_cid = SID_TO_CID.get(sid)
    rid = (data or {}).get("room_id")
    dest_cid = (data or {}).get("dest_cid") or (data or {}).get("dest_sid")
    bundle = (data or {}).get("bundle")
    key_epoch = (data or {}).get("key_epoch")  # <--- include when forwarding
    r = ROOMS.get(rid)

    if not r or owner_cid != r["owner_cid"] or not bundle or not dest_cid or dest_cid not in r["members"]:
        emit("error", {"message": "Invalid key push"}); return

    t_sid = _live_sid(dest_cid)
    if t_sid:
        socketio.emit("room_key_share", {
            "from_sid": sid,
            "from_cid": owner_cid,
            "owner_pubkey_pem": SESS.get(owner_cid, {}).get("pubkey_pem"),
            "room_id": rid,
            "room_name": r["name"],
            "bundle": bundle,
            "key_epoch": key_epoch,  # <--- forward epoch
        }, to=t_sid)
    emit("send_ack", {"ok": True})

@socketio.on("client_quit")
def on_client_quit(data):
    sid = request.sid
    cid = SID_TO_CID.get(sid)
    if not cid:
        return {"ok": True}

    rec = SESS.get(cid)
    if rec:
        rec["quit"] = True
        rec["sid"] = None

    SID_TO_CID.pop(sid, None)
    CID_TO_SID.pop(cid, None)

    # Notify remaining members
    for rid, r in list(ROOMS.items()):
        if r["owner_cid"] == cid:
            _close_room(rid, reason="owner_left")
        elif cid in r["members"]:
            r["members"].discard(cid)
            for mcid in list(r["members"]):
                msid = _live_sid(mcid)
                if msid:
                    socketio.emit("room_member_left", {
                        "room_id": rid,
                        "member_sid": sid,
                        "member_username": _username(cid),
                    }, to=msid)
            _push_room_user_list(rid)

    return {"ok": True}

@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    cid = SID_TO_CID.pop(sid, None)
    if not cid or cid not in SESS:
        return

    SESS[cid]["sid"] = None
    CID_TO_SID.pop(cid, None)

    for rid, r in list(ROOMS.items()):
        if r.get("owner_cid") == cid:
            _close_room(rid, reason="owner_left")
        elif cid in r["members"]:
            r["members"].discard(cid)
            for mcid in list(r["members"]):
                msid = _live_sid(mcid)
                if msid:
                    socketio.emit("room_member_left", {
                        "room_id": rid,
                        "member_sid": sid,
                        "member_username": _username(cid),
                    }, to=msid)
            _push_room_user_list(rid)

    socketio.emit("rooms_list", {"rooms": _rooms_list()})

if __name__ == "__main__":
    print(f"Starting E2EE relay on {HOST}:{PORT} …")
    socketio.run(app, host=HOST, port=PORT, allow_unsafe_werkzeug=True)
