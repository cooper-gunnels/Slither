# gui_client.py
import urllib.parse
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
from typing import Optional, Dict

import socketio

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle
)

SERVER_URL = "https://flask.cgunnels.org"
AAD_COMPAT = b"chat"
USE_SALT = False


def _salt_from_pubkeys(pem_a: str, pem_b: str) -> bytes:
    a = pem_a.encode("utf-8"); b = pem_b.encode("utf-8")
    return (a + b) if a < b else (b + a)


class ChatGUI:
    def __init__(self, username: str):
        self.username = username
        self.self_sid: Optional[str] = None

        self.priv = generate_ec_keypair()
        self.pub_pem = serialize_public_key_pem(self.priv.public_key())

        self.peers: Dict[str, Dict[str, Optional[str]]] = {}

        self.sio = socketio.Client(
            reconnection=True,
            logger=False,
            engineio_logger=False,
            request_timeout=15,
        )

        self.root = tk.Tk()
        self.root.title("Encrypted Chat (E2EE)")
        self.root.geometry("900x580")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_widgets()
        self._register_handlers()
        self._connect()

    def _build_widgets(self):
        top = ttk.Frame(self.root, padding=8); top.pack(side=tk.TOP, fill=tk.X)
        self.lbl_status = ttk.Label(top, text="Not connected"); self.lbl_status.pack(side=tk.LEFT)
        ttk.Button(top, text="Refresh Users", command=self._ask_user_list).pack(side=tk.RIGHT)

        center = ttk.Frame(self.root, padding=8); center.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        msg_frame = ttk.Frame(center); msg_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.txt = tk.Text(msg_frame, state=tk.DISABLED, wrap=tk.WORD); self.txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        sb = ttk.Scrollbar(msg_frame, command=self.txt.yview); sb.pack(side=tk.RIGHT, fill=tk.Y)
        self.txt["yscrollcommand"] = sb.set

        side = ttk.Frame(center); side.pack(side=tk.RIGHT, fill=tk.Y)
        ttk.Label(side, text="Participants").pack(anchor="w")
        self.part_list = tk.Listbox(side, height=20); self.part_list.pack(fill=tk.Y)

        bottom = ttk.Frame(self.root, padding=8); bottom.pack(side=tk.BOTTOM, fill=tk.X)
        self.me_label = ttk.Label(bottom, text=f"{self.username}:"); self.me_label.pack(side=tk.LEFT)
        self.entry = ttk.Entry(bottom); self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        self.entry.bind("<Return>", self._on_send)
        ttk.Button(bottom, text="Send", command=self._on_send).pack(side=tk.LEFT, padx=4)
        ttk.Button(bottom, text="Quit", command=self._on_quit).pack(side=tk.LEFT)

    def _append(self, text: str):
        self.txt.config(state=tk.NORMAL); self.txt.insert(tk.END, text + "\n"); self.txt.see(tk.END); self.txt.config(state=tk.DISABLED)

    def _register_handlers(self):
        @self.sio.event
        def connect():
            self.lbl_status.config(text="Connected (publishing key)")
            self._append("[i] Connected. Announcing public key…")
            self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
            self._ask_user_list()

        @self.sio.on("welcome")
        def _welcome(data):
            self.self_sid = data.get("sid")
            self._append(f"[i] You are {self.username}")
            self.lbl_status.config(text="Connected")

        @self.sio.on("user_list")
        def _user_list(data):
            self.peers.clear(); self.part_list.delete(0, tk.END)
            for u in data.get("users", []):
                sid = u.get("sid"); uname = u.get("username") or "user"; pem = u.get("pubkey_pem")
                self.peers[sid] = {"username": uname, "pubkey_pem": pem, "key": None}
                label = uname + (" (you)" if sid == self.self_sid else "")
                self.part_list.insert(tk.END, label)
            self._ensure_keys_with_peers()

        @self.sio.on("user_joined")
        def _user_joined(data):
            self._append(f"[i] {data.get('username','someone')} joined.")

        @self.sio.on("user_left")
        def _user_left(data):
            self._append(f"[i] {data.get('username','someone')} left.")

        @self.sio.on("recv_encrypted")
        def _recv_encrypted(data):
            from_sid = data.get("from_sid"); from_name = data.get("from_username", "user")
            bundle = data.get("bundle", {})
            if not from_sid or not bundle: return
            key = self._ensure_key_with_peer(from_sid)
            if not key:
                self._append(f"[!] Missing key for {from_name} — cannot decrypt."); return
            try:
                b = CipherBundle(nonce_b64=bundle["nonce_b64"], ct_b64=bundle["ct_b64"], aad_b64=bundle.get("aad_b64"))
                msg = aesgcm_decrypt(key, b, aad=AAD_COMPAT).decode("utf-8", errors="replace")
                self._append(f"[{from_name}] {msg}")
            except Exception as e:
                self._append(f"[!] Decrypt failed from {from_name}: {e}")

        @self.sio.event
        def disconnect():
            self.lbl_status.config(text="Disconnected")
            self._append("[i] Disconnected.")

    def _connect(self):
        try:
            url = f"{SERVER_URL}{'&' if '?' in SERVER_URL else '?'}username={urllib.parse.quote(self.username)}"
            self.sio.connect(url, transports=["polling"], headers={}, auth=None, socketio_path="socket.io")
            self._append("[i] Type in the box and press Enter. Use Quit to leave.")
        except Exception as e:
            messagebox.showerror("Connect", f"Failed to connect: {e}", parent=self.root)

    def _ask_user_list(self):
        if self.sio.connected:
            try: self.sio.emit("list_users")
            except Exception: pass

    def _ensure_key_with_peer(self, sid: str) -> Optional[bytes]:
        if sid == self.self_sid: return None
        rec = self.peers.get(sid); 
        if not rec: return None
        if rec.get("key"): return rec["key"]
        pem_peer = rec.get("pubkey_pem"); 
        if not pem_peer: return None
        try:
            peer_pub = load_public_key_pem(pem_peer)
            salt = _salt_from_pubkeys(self.pub_pem, pem_peer) if USE_SALT else None
            key = derive_shared_key(self.priv, peer_pub, salt=salt)
            rec["key"] = key
            return key
        except Exception:
            return None

    def _ensure_keys_with_peers(self):
        for sid in list(self.peers.keys()):
            if sid == self.self_sid: continue
            self._ensure_key_with_peer(sid)

    def _on_send(self, event=None):
        text = self.entry.get().strip()
        if not text: return
        self.entry.delete(0, tk.END)
        if not self.sio.connected: return

        bundles = {}
        for sid, rec in self.peers.items():
            if sid == self.self_sid: continue
            key = rec.get("key") or self._ensure_key_with_peer(sid)
            if not key: continue
            b = aesgcm_encrypt(key, text.encode("utf-8"), aad=AAD_COMPAT)
            bundles[sid] = b.__dict__

        if not bundles:
            self._append("[i] No recipients with keys yet. Click Refresh Users.")
            return

        try:
            self.sio.emit("send_encrypted", {"bundles": bundles})
            self._append(f"[{self.username}] {text}")
        except Exception as e:
            self._append(f"[!] Send failed: {e}")

    def _instant_quit(self, reason: str = "user_exit"):
        # block for ACK so 'left' prints everywhere instantly
        try:
            _ = self.sio.call("client_quit", {"reason": reason}, timeout=2.0)
        except Exception:
            try: self.sio.emit("client_quit", {"reason": reason})
            except Exception: pass
        try: self.sio.disconnect()
        except Exception: pass

    def _on_quit(self):
        self._instant_quit("gui_quit")
        self.root.destroy()

    def _on_close(self):
        self._on_quit()

    def run(self):
        self.root.mainloop()


def main():
    root = tk.Tk(); root.withdraw()
    username = simpledialog.askstring("Login", "Choose a username:", parent=root) or "guest"
    root.destroy()
    ChatGUI(username).run()


if __name__ == "__main__":
    main()
