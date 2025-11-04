# gui_client.py — Tk GUI client with Requests panel, no startup prompt, cid reconnect
import urllib.parse
import tkinter as tk
import os
import re
import uuid
import pathlib
from tkinter import ttk, messagebox, simpledialog
from typing import Optional, Dict, Any
import socketio
from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle
)
CID_ENV = os.getenv("E2EE_CID")
SERVER_URL = "https://flask.cgunnels.org"
AAD_COMPAT = b"chat"
USE_SALT = False
AUTO_REFRESH_SECS = 5

def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower()) or "user"

def _load_or_create_client_id(username: Optional[str] = None) -> str:
    """
    Returns a stable client_id for this user on this machine.
    Priority:
      1) E2EE_CID env var (if set)
      2) Per-username file: ~/.e2ee_chat_client_id_<slug(username)>
      3) Legacy file: ~/.e2ee_chat_client_id (if present)
      4) New random UUID
    """
    if CID_ENV:
        return CID_ENV

    # per-username file (prevents two local GUIs sharing one cid)
    if username:
        p = pathlib.Path.home() / f".e2ee_chat_client_id_{_slug(username)}"
        try:
            if p.exists():
                return p.read_text().strip()
            cid = str(uuid.uuid4())
            p.write_text(cid)
            return cid
        except Exception:
            pass

    # legacy single file (kept for backward compatibility)
    legacy = pathlib.Path.home() / ".e2ee_chat_client_id"
    try:
        if legacy.exists():
            return legacy.read_text().strip()
        cid = str(uuid.uuid4())
        legacy.write_text(cid)
        return cid
    except Exception:
        return str(uuid.uuid4())

def _salt_from_pubkeys(pem_a: str, pem_b: str) -> bytes:
    a = pem_a.encode("utf-8"); b = pem_b.encode("utf-8")
    return (a + b) if a < b else (b + a)

class ChatGUI:
    def __init__(self, username: str):
        self.username = username
        self.self_sid: Optional[str] = None
        self.client_id = _load_or_create_client_id(self.username)

        self.priv = generate_ec_keypair()
        self.pub_pem = serialize_public_key_pem(self.priv.public_key())

        # state before handlers
        self.active_room_owner_cid: Optional[str] = None
        self.rooms: Dict[str, Dict[str, Any]] = {}    # rid -> {"name": str}
        self.active_room_id: Optional[str] = None
        self.room_keys: Dict[str, bytes] = {}         # rid -> AES key
        self.room_members: Dict[str, Dict[str, str]] = {}  # rid -> {sid: username}
        self.pending_requests: list[dict[str, str]] = []
        self._prev_members: Dict[str, set[str]] = {}      # rid -> set(sid)
        self._sid_name_cache: Dict[str, str] = {}         # sid -> last known username
        self._recent_anns: Dict[tuple, float] = {}        # (kind, rid, sid) -> ts
        self._ANN_TTL = 3.0                               # seconds to suppress dupes

        # directory cache of peers (by cid)
        self.peers: Dict[str, Dict[str, Optional[str]]] = {}  # {"username","pubkey_pem","sid","key"}
        self.room_owner: Dict[str, str] = {}

        self.sio = socketio.Client(
            reconnection=True,
            logger=False,
            engineio_logger=False,
            request_timeout=15,
        )

        self.root = tk.Tk()
        self.root.title("Slither")
        self.root.geometry("980x600")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_widgets()
        self._register_handlers()
        self._connect()
        self._start_auto_refresh()
        
    # ---------- UI ----------
    def _build_widgets(self):
        top = ttk.Frame(self.root, padding=8); top.pack(side=tk.TOP, fill=tk.X)
        self.lbl_room_top = ttk.Label(top, text="Room: (none)", font=("TkDefaultFont", 11, "bold"))
        self.lbl_room_top.pack(side=tk.LEFT)
        self.lbl_status = ttk.Label(top, text="Not connected")
        self.lbl_status.pack(side=tk.RIGHT)
 
        center = ttk.Frame(self.root, padding=8)
        center.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        center.grid_columnconfigure(0, weight=1)
        center.grid_columnconfigure(1, weight=0)
        center.grid_rowconfigure(0, weight=1)

        # LEFT: messages
        msg_frame = ttk.Frame(center)
        msg_frame.grid(row=0, column=0, sticky="nsew", padx=(0,8))
        msg_frame.grid_rowconfigure(0, weight=1)
        msg_frame.grid_columnconfigure(0, weight=1)

        self.txt = tk.Text(msg_frame, state=tk.DISABLED, wrap=tk.WORD)
        self.txt.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(msg_frame, command=self.txt.yview)
        sb.grid(row=0, column=1, sticky="ns")
        self.txt["yscrollcommand"] = sb.set

        # RIGHT: sidebar (Participants, Rooms, Requests)
        sidebar = ttk.Frame(center)
        sidebar.grid(row=0, column=1, sticky="ns")

        # Participants
        ttk.Label(sidebar, text="Participants").pack(anchor="w")
        self.part_list = tk.Listbox(sidebar, height=10, width=22)
        self.part_list.pack(fill=tk.X)

        # Kick button (owner only; validated in handler)
        kick_frame = ttk.Frame(sidebar)
        kick_frame.pack(fill=tk.X, pady=(4, 4))
        self.btn_kick = ttk.Button(kick_frame, text="Kick Selected",
            command=self._kick_selected_member)
        self.btn_kick.pack(fill=tk.X)

        # Rooms
        ttk.Label(sidebar, text="Rooms").pack(anchor="w", pady=(8,0))
        self.rooms_list = tk.Listbox(sidebar, height=8, width=22)
        self.rooms_list.pack(fill=tk.X)
        btns = ttk.Frame(sidebar); btns.pack(fill=tk.X, pady=4)
        ttk.Button(btns, text="Create", command=self._create_room).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=2)
        ttk.Button(btns, text="Join", command=self._join_selected_room).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=2)

        # --- Pending join requests panel ---
        ttk.Label(sidebar, text="Pending Requests").pack(anchor="w", pady=(8,0))
        pending_frame = ttk.Frame(sidebar); pending_frame.pack(fill=tk.X)
        self.pending_list = tk.Listbox(pending_frame, height=8, width=18)
        self.pending_list.pack(fill=tk.X)

        pbtns = ttk.Frame(sidebar); pbtns.pack(fill=tk.X, pady=4)
        
        # Store Approve and Deny buttons and Pack
        self.btn_approve = ttk.Button(pbtns, text="Approve", command=self._approve_selected)
        self.btn_deny = ttk.Button(pbtns, text="Deny",    command=self._deny_selected)
        self.btn_approve.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=2) 
        self.btn_deny.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=2)    
        
        # Bottom: input
        bottom = ttk.Frame(self.root, padding=8); bottom.pack(side=tk.BOTTOM, fill=tk.X)
        self.me_label = ttk.Label(bottom, text=f"{self.username}:"); self.me_label.pack(side=tk.LEFT)
        self.entry = ttk.Entry(bottom); self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        self.entry.bind("<Return>", self._on_send)
        ttk.Button(bottom, text="Send", command=self._on_send).pack(side=tk.LEFT, padx=4)
        ttk.Button(bottom, text="Quit", command=self._on_quit).pack(side=tk.LEFT)

        # Initialize buttons as disabled on UI start
        self._update_owner_controls(is_owner=False)

    def _update_owner_controls(self, is_owner: bool):
        """Sets the state of owner-only controls (Kick, Approve, Deny)."""
        new_state = tk.NORMAL if is_owner else tk.DISABLED
        
        # 1. Kick Button
        if hasattr(self, 'btn_kick'):
            self.btn_kick['state'] = new_state
            
        # 2. Approve Button
        if hasattr(self, 'btn_approve'):
            self.btn_approve['state'] = new_state
            
        # 3. Deny Button
        if hasattr(self, 'btn_deny'):
            self.btn_deny['state'] = new_state

    def _start_auto_refresh(self):
        self.root.after(int(AUTO_REFRESH_SECS * 1000), self._refresh_tick)

    def _refresh_tick(self):
        if self.sio.connected:
            try:
                self.sio.emit("list_users")   # refresh directory (pubkeys/users)
                self.sio.emit("list_rooms")   # refresh rooms
            except Exception:
                pass
            if self.active_room_id:
                try:
                    self.sio.emit("room_users", {"room_id": self.active_room_id})  # refresh participants
                except Exception:
                    pass
        self._start_auto_refresh()

    def _rotate_room_key(self, rid: str):
            """
            Generates a new random AES key for the room and distributes it
            to all current members (excluding self).
            """
            # 1. Generate new 32-byte AES Key
            new_key = os.urandom(32)
            self.room_keys[rid] = new_key
            self._append(f"[i] Rotating security key for room...")

            # 2. Get the list of CURRENT members (kicked user is already gone from this list)
            members = self.room_members.get(rid, {})

            # 3. Distribute to each member
            for sid, uname in members.items():
                if sid == self.self_sid: 
                    continue # Skip self

                # We need the member's CID to find their Public Key
                target_cid = None
                target_pub_pem = None

                # Look up in our local peer directory
                for c, p in self.peers.items():
                    if p.get("sid") == sid:
                        target_cid = c
                        target_pub_pem = p.get("pubkey_pem")
                        break
                
                # If we can't find their key, we can't send them the new room key
                if not target_cid or not target_pub_pem:
                    self._append(f"[!] Warning: Could not find public key for {uname}. They will not receive the new key.")
                    continue

                try:
                    # 4. Encrypt the NEW room key using ECDH + AES-GCM
                    peer_pub = load_public_key_pem(target_pub_pem)
                    salt = _salt_from_pubkeys(self.pub_pem, target_pub_pem) if USE_SALT else None
                    
                    # Derive temporary shared secret for transport
                    ecdh_secret = derive_shared_key(self.priv, peer_pub, salt=salt)
                    
                    # Encrypt the room key
                    bundle = aesgcm_encrypt(ecdh_secret, new_key, aad=AAD_COMPAT)

                    # 5. Send to server
                    self.sio.emit("room_key_push", {
                        "room_id": rid, 
                        "dest_cid": target_cid, 
                        "bundle": bundle.__dict__
                    })
                except Exception as e:
                    self._append(f"[!] Failed to rotate key for {uname}: {e}")
            
            self._append("[i] Room key rotation complete.")

    def _approve_selected(self):
        sel = self.pending_list.curselection()
        if not sel:
            messagebox.showinfo("Approve", "Select a request first.", parent=self.root)
            return
        idx = sel[0]
        req = self.pending_requests.pop(idx)
        self.pending_list.delete(idx)
        self._decide_join(req["room_id"], req["requester_cid"], True)

    def _decide_join(self, rid: str, requester_cid: str, approve: bool):
        try:
            self.sio.emit("decide_join", {
                "room_id": rid, 
                "requester_cid": requester_cid,   # << key matches server
                "approve": approve
            })
        except Exception:
            pass

    def _share_room_key_with(self, rid: str, dest_cid: str):
        key = self.room_keys.get(rid) or os.urandom(32)
        self.room_keys[rid] = key
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except Exception: pass

        pem = (self.peers.get(dest_cid) or {}).get("pubkey_pem")
        if not pem:
            try:
                resp = self.sio.call("list_users", timeout=2.0)
                if isinstance(resp, dict):
                    self.peers.clear()
                    for u in resp.get("users", []):
                        cid = u.get("cid")
                        if cid:
                            self.peers[cid] = {
                                "username": u.get("username") or "user",
                                "pubkey_pem": u.get("pubkey_pem"),
                                "sid": u.get("sid"),
                                "key": None
                            }
                    pem = (self.peers.get(dest_cid) or {}).get("pubkey_pem")
            except Exception:
                pem = None

        if not pem:
            self._append("[!] Cannot share room key: requester has no pubkey announced.")
            return

        try:
            peer_pub = load_public_key_pem(pem)
            salt = _salt_from_pubkeys(self.pub_pem, pem) if USE_SALT else None
            ecdh = derive_shared_key(self.priv, peer_pub, salt=salt)
            b = aesgcm_encrypt(ecdh, key, aad=AAD_COMPAT)
            self.sio.emit("room_key_push", {"room_id": rid, "dest_cid": dest_cid, "bundle": b.__dict__})
            self._append("[i] Room key shared.")
        except Exception as e:
            self._append(f"[!] Failed to send room key: {e}")


    def _deny_selected(self):
        sel = self.pending_list.curselection()
        if not sel: 
            messagebox.showinfo("Deny", "Select a request first.", parent=self.root); 
            return
        idx = sel[0]
        req = self.pending_requests.pop(idx)
        self.pending_list.delete(idx)
        self._decide_join(req["room_id"], req["requester_cid"], False)

    def _show_pending(self):
        if not self.pending_requests:
            messagebox.showinfo("Pending", "No pending requests.", parent=self.root); 
        else:
            self.pending_list.focus_set()

    def _kick_selected_member(self):
        """Owner-only: kick the selected participant from the active room."""
        rid = self.active_room_id
        if not rid:
            messagebox.showinfo("Kick", "You must be in a room first.", parent=self.root)
            return

        owner_cid = self.room_owner.get(rid)
        if owner_cid and owner_cid != self.client_id:
            messagebox.showinfo("Kick", "Only the room owner can kick members.", parent=self.root)
            return

        members = self.room_members.get(rid, {})
        if not members:
            messagebox.showinfo("Kick", "No participants to kick.", parent=self.root)
            return

        sel = self.part_list.curselection()
        if not sel:
            messagebox.showinfo("Kick", "Select a participant to kick.", parent=self.root)
            return

        # map selected index in the listbox to a SID from members
        idx = sel[0]
        sids = list(members.keys())
        if idx >= len(sids):
            return

        target_sid = sids[idx]
        target_name = members.get(target_sid, "user")

        if target_sid == self.self_sid:
            messagebox.showinfo("Kick", "Use Quit to leave the room yourself.", parent=self.root)
            return

        if not messagebox.askyesno(
            "Kick",
            f"Remove {target_name} from this room and rotate the key?",
            parent=self.root,
        ):
            return

        try:
            # Let the server resolve SID -> CID and handle the rest
            self.sio.emit("kick_member", {
                "room_id": rid,
                "target_sid": target_sid,
            })
        except Exception as e:
            self._append(f"[!] Failed to send kick request: {e}")

    def _refresh_members(self):
        rid = self.active_room_id
        if self.sio.connected and rid:
            self.sio.emit("room_users", {"room_id": rid})

    def _append(self, text: str):
        self.txt.config(state=tk.NORMAL)
        self.txt.insert(tk.END, text + "\n")
        self.txt.see(tk.END)
        self.txt.config(state=tk.DISABLED)

    def _render_participants(self, members: Dict[str, str]):
        self.part_list.delete(0, tk.END)
        for sid, uname in members.items():
            self.part_list.insert(tk.END, uname + (" (you)" if sid == self.self_sid else ""))

    def _render_requests(self):
        # Show "roomname — requester (cid[:6])"
        self.req_list.delete(0, tk.END)
        for key, req in self.pending_requests.items():
            rn = self.rooms.get(req["room_id"], {}).get("name", req["room_id"][:6])
            label = f"{rn} — {req['requester_username']} [{req['requester_cid'][:6]}]"
            self.req_list.insert(tk.END, label)

    def _reset_to_lobby(self, msg: Optional[str] = None):
        self.active_room_id = None
        self.lbl_room_top.config(text="Room: No room selected ")
        self.part_list.delete(0, tk.END)
        if msg:
            self._append(msg)

    # ---------- socket handlers ----------
    def _register_handlers(self):
        @self.sio.event
        def connect():
            self.lbl_status.config(text="Connected")
            self._append("[i] Connected to server.")
            self._ask_rooms_list()
            self._ask_user_list()

        @self.sio.on("welcome")
        def _welcome(data):
            self.self_sid = data.get("sid")
            self._append(f"[i] You are {self.username}")
            self.lbl_status.config(text="Connected")

        @self.sio.on("member_added")
        def _member_added(data):
            rid = data.get("room_id")
            mcid = data.get("member_cid")
            if rid and mcid:
                self._share_room_key_with(rid, mcid)

        @self.sio.on("recv_room")
        def _recv_room(data):
            rid = data.get("room_id")
            bundle = data.get("bundle", {})
            from_name = data.get("from_username", "user")

            if not rid or not bundle:
                self._append("[!] Invalid room message")
                return
            rk = self.room_keys.get(rid)
            if not rk:
                self._append("[!] Missing room key for this room; cannot decrypt.")
                return
            try:
                pt = aesgcm_decrypt(rk, CipherBundle(**bundle), aad=AAD_COMPAT)
                text = pt.decode("utf-8", "replace")
                # only show in current room; you could also queue per-room if you add tabs
                if rid == self.active_room_id:
                    self._append(f"[{from_name}] {text}")
            except Exception as e:
                self._append(f"[!] Failed to decrypt room message: {e}")

        @self.sio.on("user_list")
        def _user_list(data):
            # Cache directory (cid/sid/username/pubkey)
            self.peers.clear()
            for u in data.get("users", []):
                cid = u.get("cid")
                uname = u.get("username") or "user"
                pem = u.get("pubkey_pem")
                sid = u.get("sid")
                if cid:
                    self.peers[cid] = {"username": uname, "pubkey_pem": pem, "sid": sid, "key": None}

        @self.sio.on("rooms_list")
        def _rooms_list(data):
            self.rooms.clear()
            self.rooms_list.delete(0, tk.END)
            for r in data.get("rooms", []):
                rid = r["room_id"]; nm = r["name"]
                self.rooms[rid] = {"name": nm}
                self.rooms_list.insert(tk.END, f"{nm} [{rid[:6]}]")

        @self.sio.on("room_created")
        def _room_created(data):
            rid = data["room_id"]; nm = data["name"]
            self.rooms[rid] = {"name": nm}
            if rid not in self.room_keys:
                self.room_keys[rid] = os.urandom(32)
            self.active_room_id = rid
            self.lbl_room_top.config(text=f"Room: {nm}")
            self.part_list.delete(0, tk.END)
            self.sio.emit("room_users", {"room_id": rid})
            self._append(f"[i] Created room '{nm}'. You are owner.")
            self.room_owner[rid] = self.client_id
            self.active_room_owner_cid = self.client_id
            self._update_owner_controls(is_owner=True)    


        @self.sio.on("join_requested")
        def _join_requested(_):
            self._append("[i] Join request sent. Waiting for approval…")

        @self.sio.on("join_request")
        def _join_request(data):
            rid = data["room_id"]; nm = data["room_name"]
            rcid = data["requester_cid"]; rname = data["requester_username"]
            # fast-path: cache pubkey if server included it
            rpub = data.get("requester_pubkey_pem")
            self.peers.setdefault(rcid, {})["pubkey_pem"] = rpub

            item = {"room_id": rid, "room_name": nm, "requester_cid": rcid, "requester_username": rname}
            self.pending_requests.append(item)
            self.pending_list.insert(tk.END, f"{rname} → {nm} [{rid[:6]}]")
            self._append(f"[i] Join request for '{nm}' from {rname}.")

        @self.sio.on("join_approved")
        def _join_approved(data):
            rid = data["room_id"]; nm = data["room_name"]
            self._append(f"[i] Approved for room '{nm}'. Waiting for key…")

        @self.sio.on("join_denied")
        def _join_denied(data):
            self._append(f"[i] Join denied for room '{data.get('room_name','room')}'.")

        @self.sio.on("kicked")
        def _kicked(data):
            rid = data.get("room_id")
            room_name = data.get("room_name", "(room)")
            reason = data.get("reason", "Removed from room")

            # Clean local state for this room
            if rid:
                self.room_keys.pop(rid, None)
                self.room_members.pop(rid, None)
                self.room_owner.pop(rid, None)

            if self.active_room_id == rid:
                self._reset_to_lobby(f"[i] You were removed from '{room_name}': {reason}")
            else:
                self._append(f"[i] You were removed from '{room_name}': {reason}")

        @self.sio.on("member_kicked")
        def _member_kicked(data):
            rid = data.get("room_id")
            kicked_name = data.get("target_username", "user")

            if not rid:
                return

            if rid == self.active_room_id:
                self._append(f"[i] Kicked {kicked_name}. Rotating room key for remaining members…")
                # Refresh local membership view
                self._refresh_members()
                # Rotate key & re-share with current members
                self._rotate_room_key(rid)
            else:
                self._append(f"[i] Kicked {kicked_name} from room [{rid[:6]}].")

        @self.sio.on("room_user_list")
        def _room_user_list(data):
            rid = data.get("room_id")
            if not rid:
                return

            owner_cid = data.get("owner_cid")
            if owner_cid:
                self.room_owner[rid] = owner_cid  # <--- ADD THIS

            members: Dict[str, str] = {}
            for u in data.get("users", []):
                sid = u.get("sid") or ""
                uname = u.get("username", "user")
                if sid:
                    members[sid] = uname
                    self._sid_name_cache[sid] = uname
            self.room_members[rid] = members
            if rid == self.active_room_id:
                if owner_cid:
                    self.active_room_owner_cid = owner_cid
                self._render_participants(members)
                is_owner = (owner_cid == self.client_id)
                self._update_owner_controls(is_owner)

        @self.sio.on("room_member_joined")
        def _room_member_joined(data):
            rid = data.get("room_id")
            sid = data.get("member_sid")
            uname = data.get("member_username", "user")
            if not rid or not sid:
                return
            self.room_members.setdefault(rid, {})[sid] = uname
            if rid == self.active_room_id:
                self._render_participants(self.room_members[rid])
                # NEW: show a system line to the host/participants
                self._append(f"[i] {uname} joined the room.")

        @self.sio.on("room_member_left")
        def _room_member_left(data):
            rid = data.get("room_id")
            sid = data.get("member_sid")
            uname = data.get("member_username", "user")
            if not rid or not sid:
                return

            # Update participant list
            self.room_members.setdefault(rid, {}).pop(sid, None)
            if rid == self.active_room_id:
                self._render_participants(self.room_members[rid])
                # >>> Make sure this line exists <<<
                self._append(f"[i] {uname} left the room.")

        @self.sio.on("room_closed")
        def _room_closed(data):
            rid = data.get("room_id")
            rn = data.get("room_name", "(room)")
            if self.active_room_id == rid:
                self.room_keys.pop(rid, None)
                self.room_members.pop(rid, None)
                self._reset_to_lobby(f"[i] Host left. Room '{rn}' has ended.")
                self.active_room_id = None
                self.active_room_owner_cid = None
                self.lbl_room_top.config(text="Room: (none)")
                self._update_owner_controls(is_owner=False)

        @self.sio.on("room_key_share")
        def _room_key_share(data):
            rid = data.get("room_id")
            room_name = data.get("room_name") or self.rooms.get(rid, {}).get("name", rid[:6])
            bundle = data.get("bundle", {})
            if not rid or not bundle:
                self._append("[!] Invalid room key share"); return
            try:
                owner_sid = data.get("from_sid")
                pem = data.get("owner_pubkey_pem")  # <-- fast path from server

                # fallback: look up by sid in our local directory
                if not pem:
                    for rec in self.peers.values():
                        if rec.get("sid") == owner_sid:
                            pem = rec.get("pubkey_pem")
                            break

                # last resort: synchronously fetch fresh directory (requires server change in step 2)
                if not pem:
                    try:
                        resp = self.sio.call("list_users", timeout=2.0)
                        if isinstance(resp, dict):
                            self.peers.clear()
                            for u in resp.get("users", []):
                                cid = u.get("cid")
                                if cid:
                                    self.peers[cid] = {
                                        "username": u.get("username") or "user",
                                        "pubkey_pem": u.get("pubkey_pem"),
                                        "sid": u.get("sid"),
                                        "key": None
                                    }
                            # try again by sid
                            for rec in self.peers.values():
                                if rec.get("sid") == owner_sid:
                                    pem = rec.get("pubkey_pem")
                                    break
                    except Exception:
                        pem = None

                if not pem:
                    self._append("[!] No owner pubkey for key-share.")
                    return

                owner_pub = load_public_key_pem(pem)
                salt = _salt_from_pubkeys(self.pub_pem, pem) if USE_SALT else None
                k_owner = derive_shared_key(self.priv, owner_pub, salt=salt)
                raw = aesgcm_decrypt(k_owner, CipherBundle(**bundle), aad=AAD_COMPAT)
                if len(raw) != 32:
                    self._append("[!] Bad room key size."); return

                self.room_keys[rid] = raw
                self.active_room_id = rid
                self.lbl_room_top.config(text=f"Room: {room_name}")
                self.sio.emit("room_join_ready", {"room_id": rid})
                self.sio.emit("room_users", {"room_id": rid})
                self._append(f"[i] Joined room '{room_name}'")
            except Exception as e:
                self._append(f"[!] Failed to unwrap room key: {e}")
        @self.sio.on("room_member_left")
        def _room_member_left(data):
            rid = data.get("room_id"); sid = data.get("member_sid")
            uname = data.get("member_username", "user")
            if not rid or not sid:
                return
            self.room_members.setdefault(rid, {}).pop(sid, None)
            if rid == self.active_room_id:
                self._render_participants(self.room_members[rid])
                self._append(f"[i] {uname} left the room.")  # <— add this line

        @self.sio.event
        def disconnect():
            self.lbl_status.config(text="Disconnected")
            self._append("[i] Disconnected.")

    # ---------- client ops ----------
    def _connect(self):
        try:
            url = (
                f"{SERVER_URL}"
                f"{'&' if '?' in SERVER_URL else '?'}username={urllib.parse.quote(self.username)}"
                f"&client_id={urllib.parse.quote(self.client_id)}"
            )
            self.sio.connect(url, transports=["polling"], headers={}, auth=None, socketio_path="socket.io")
        except Exception as e:
            messagebox.showerror("Connect", f"Failed to connect: {e}", parent=self.root)

    def _ask_user_list(self):
        if self.sio.connected:
            try: self.sio.emit("list_users")
            except Exception: pass

    def _ask_rooms_list(self):
        if self.sio.connected:
            try: self.sio.emit("list_rooms")
            except Exception: pass

    def _on_send(self, event=None):
        text = self.entry.get().strip()
        if not text or not self.sio.connected:
            return
        self.entry.delete(0, tk.END)

        if self.active_room_id and self.active_room_id in self.room_keys:
            rk = self.room_keys[self.active_room_id]
            b = aesgcm_encrypt(rk, text.encode("utf-8"), aad=AAD_COMPAT)
            try:
                ack = self.sio.call("send_room", {"room_id": self.active_room_id, "bundle": b.__dict__}, timeout=3.0)
                self._append(f"[{self.username}] {text}")
                if isinstance(ack, dict) and ack.get("ok") and ack.get("delivered", 0) == 0:
                    self._append("[i] No other chat participants in this room.")
            except Exception as e:
                self._append(f"[!] Room send failed: {e}")
            return

        self._append("[i] Select or create a room first (no DM broadcast).")

    def _on_quit(self):
        # Tell server we truly left so it doesn't keep us in room
        try:
            _ = self.sio.call("client_quit", {"reason": "gui_quit"}, timeout=2.0)
        except Exception:
            try: self.sio.emit("client_quit", {"reason": "gui_quit"})
            except Exception: pass
        try: self.sio.disconnect()
        except Exception: pass
        self.root.destroy()

    def _on_close(self):
        self._on_quit()

    def run(self):
        self.root.mainloop()

    # ---------- room UI ops ----------
    def _create_room(self):
        nm = simpledialog.askstring("Create Room", "Room name:", parent=self.root)
        if not nm:
            return
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except Exception: pass
        self.sio.emit("create_room", {"name": nm})

    def _join_selected_room(self):
        sel = self.rooms_list.curselection()
        if not sel:
            messagebox.showinfo("Join", "Select a room first.", parent=self.root); return
        rid = list(self.rooms.keys())[sel[0]]
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except Exception: pass
        self.sio.emit("request_join", {"room_id": rid})

    def _handle_request(self, approve: bool):
        sel = self.req_list.curselection()
        if not sel:
            return
        # resolve the selected pending request
        key = list(self.pending_requests.keys())[sel[0]]
        req = self.pending_requests.pop(key)
        self._render_requests()
        rid = req["room_id"]; rcid = req["requester_cid"]
        try:
            self.sio.emit("decide_join", {"room_id": rid, "requester_cid": rcid, "approve": approve})
        except Exception:
            pass
        if approve:
            # after server confirms, owner should share the room key
            k = self.room_keys.get(rid) or os.urandom(32)
            self.room_keys[rid] = k
            # find requester's pubkey via peers (by cid)
            rec = self.peers.get(rcid)
            pem = rec.get("pubkey_pem") if rec else None
            if not pem:
                self._append("[!] Cannot share room key: requester has no pubkey announced."); return
            peer_pub = load_public_key_pem(pem)
            salt = _salt_from_pubkeys(self.pub_pem, pem) if USE_SALT else None
            ecdh = derive_shared_key(self.priv, peer_pub, salt=salt)
            b = aesgcm_encrypt(ecdh, k, aad=AAD_COMPAT)
            try:
                self.sio.emit("room_key_push", {"room_id": rid, "dest_cid": rcid, "bundle": b.__dict__})
                self._append("[i] Room key shared.")
            except Exception as e:
                self._append(f"[!] Failed to send room key: {e}")

def main():
    root = tk.Tk(); root.withdraw()
    username = simpledialog.askstring("Login", "Choose a username:", parent=root) or "guest"
    root.destroy()
    ChatGUI(username).run()

if __name__ == "__main__":
    main()
