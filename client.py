# gui_client.py
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import threading
import queue
import time
import urllib.parse
import socketio
from typing import Optional

from crypto_utils import (
    generate_ec_keypair, serialize_public_key_pem, load_public_key_pem,
    derive_shared_key, aesgcm_encrypt, aesgcm_decrypt, CipherBundle, handshake_salt
)

SERVER_URL = "https://flask.cgunnels.org"  # Cloudflare tunnel (polling-only)


class GUIChatClient:
    def __init__(self, username: str, server_url: str = SERVER_URL):
        # ---- UI state
        self.username = username
        self.server_url = server_url
        self.msg_q: "queue.Queue[tuple]" = queue.Queue()
        self.connected = False

        # ---- Crypto/session
        self.priv = generate_ec_keypair()
        self.aes_key: Optional[bytes] = None

        # ---- Socket.IO client
        self.sio = socketio.Client(reconnection=True, logger=False, engineio_logger=False)
        self._register_handlers()

        # ---- Build UI
        self.root = tk.Tk()
        self.root.title(f"Slither")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        # Layout grid
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)

        main = ttk.Frame(self.root, padding=8)
        main.grid(row=0, column=0, sticky="nsew")
        main.columnconfigure(0, weight=3)
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)
        main.rowconfigure(1, weight=0)

        # Chat display
        chat_frame = ttk.Frame(main)
        chat_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        chat_frame.rowconfigure(0, weight=1)
        chat_frame.columnconfigure(0, weight=1)

        self.chat_text = tk.Text(chat_frame, wrap="word", state="disabled", height=24)
        chat_scroll = ttk.Scrollbar(chat_frame, command=self.chat_text.yview)
        self.chat_text.configure(yscrollcommand=chat_scroll.set)
        self.chat_text.grid(row=0, column=0, sticky="nsew")
        chat_scroll.grid(row=0, column=1, sticky="ns")

        # Participants
        part_frame = ttk.LabelFrame(main, text="Participants")
        part_frame.grid(row=0, column=1, sticky="nsew")
        part_frame.rowconfigure(0, weight=1)
        part_frame.columnconfigure(0, weight=1)

        self.part_list = tk.Listbox(part_frame, height=12)
        part_scroll = ttk.Scrollbar(part_frame, command=self.part_list.yview)
        self.part_list.configure(yscrollcommand=part_scroll.set)
        self.part_list.grid(row=0, column=0, sticky="nsew")
        part_scroll.grid(row=0, column=1, sticky="ns")

        # Input row
        input_frame = ttk.Frame(main)
        input_frame.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))

        # columns: [name label][entry][send][who][quit]
        input_frame.columnconfigure(0, weight=0)  # name label
        input_frame.columnconfigure(1, weight=1)  # entry expands
        input_frame.columnconfigure(2, weight=0)
        input_frame.columnconfigure(3, weight=0)
        input_frame.columnconfigure(4, weight=0)

        # NEW: username preview label so users see how it will appear
        name_label = ttk.Label(input_frame, text=f"[{self.username}]")
        name_label.grid(row=0, column=0, sticky="w", padx=(0, 6))

        self.entry = ttk.Entry(input_frame)
        self.entry.grid(row=0, column=1, sticky="ew")
        self.entry.bind("<Return>", self._on_send)

        send_btn = ttk.Button(input_frame, text="Send", command=self._on_send)
        send_btn.grid(row=0, column=2, padx=(8, 0))

        quit_btn = ttk.Button(input_frame, text="Quit", command=self._on_quit)
        quit_btn.grid(row=0, column=4, padx=(8, 0))

        # Start background tasks
        threading.Thread(target=self._connect_thread, daemon=True).start()
        self._drain_queue()

    # ---------- Socket.IO handlers ----------
    def _register_handlers(self):
        @self.sio.event
        def connect():
            self.connected = True
            # Clear participants immediately on (re)connect
            self.msg_q.put(("participants", []))
            # Ask server for a fresh list right away
            try:
                self.sio.emit("who")
            except Exception:
                pass
            self._status("[i] Connected to server, waiting for server pubkey…")
      
        @self.sio.event
        def disconnect():
            self.connected = False
            # Clear participants list when we disconnect
            self.msg_q.put(("participants", []))
            self._status("[i] Disconnected.")

        @self.sio.event
        def connect_error(data):
            self._status(f"[connect_error] {data}")

        @self.sio.on("server_pubkey")
        def _server_pubkey(data):
            try:
                server_pub_pem = data["server_pub_pem"]
                server_pub = load_public_key_pem(server_pub_pem)

                my_pub_pem = serialize_public_key_pem(self.priv.public_key())
                salt = handshake_salt(server_pub_pem, my_pub_pem)
                self.aes_key = derive_shared_key(self.priv, server_pub, salt=salt)

                # Wait until fully joined to the default namespace "/"
                for _ in range(40):  # up to ~2s
                    if self.sio.connected and "/" in getattr(self.sio, "namespaces", {"/"}):
                        break
                    time.sleep(0.05)

                # Emit without explicit namespace (defaults to "/")
                self.sio.emit("client_pubkey", {"client_pub_pem": my_pub_pem})
            except Exception as e:
                self._status(f"[!] Handshake error: {e}")
                self.sio.disconnect()

        @self.sio.on("handshake_complete")
        def _handshake_complete(data):
            if data.get("ok"):
                self._status("[i] Secure session established.")
                # Ask for fresh list post-handshake too
                try: self.sio.emit("who")
                except Exception: pass

        @self.sio.on("chat_message_encrypted")
        def _chat_message_encrypted(data):
            if not self.aes_key:
                return
            try:
                sender = data.get("from", "unknown")
                b = data["bundle"]
                bundle = CipherBundle(
                    nonce_b64=b["nonce_b64"], ct_b64=b["ct_b64"], aad_b64=b.get("aad_b64")
                )
                pt = aesgcm_decrypt(self.aes_key, bundle, aad=b"chat")
                msg = pt.decode("utf-8", errors="replace")
                self._chat(f"[{sender}] {msg}")
            except Exception as e:
                self._status(f"[!] Decrypt failed: {e}")

        @self.sio.on("participants")
        def _participants(data):
            users = data.get("users", [])
            self.msg_q.put(("participants", users))

        @self.sio.on("error")
        def _error(data):
            pass

    # ---------- Background connect ----------
    def _connect_thread(self):
        try:
            url = self.server_url
            sep = '&' if '?' in url else '?'
            url = f"{url}{sep}username={urllib.parse.quote(self.username)}"
            self.sio.connect(
                url,
                transports=["polling"],
                headers={},
                auth=None,
                socketio_path="socket.io",
            )
            self._status("[i] Type in the box and press Enter. Use Quit to leave.")
            self.sio.wait()
        except Exception as e:
            self._status(f"[!] Connection error: {e}")

    # ---------- UI thread-safe helpers ----------
    def _chat(self, text: str):
        self.msg_q.put(("chat", text))

    def _status(self, text: str):
        self.msg_q.put(("status", text))

    def _drain_queue(self):
        try:
            while True:
                kind, payload = self.msg_q.get_nowait()
                if kind in ("chat", "status"):
                    self.chat_text.configure(state="normal")
                    self.chat_text.insert("end", payload + "\n")
                    self.chat_text.see("end")
                    self.chat_text.configure(state="disabled")
                elif kind == "participants":
                    self.part_list.delete(0, "end")
                    for u in payload:
                        self.part_list.insert("end", u)
                self.msg_q.task_done()
        except queue.Empty:
            pass
        self.root.after(80, self._drain_queue)

    # ---------- UI callbacks ----------
    def _on_send(self, event=None):
        text = self.entry.get().strip()
        if not text:
            return
        self.entry.delete(0, "end")

        if text.lower() in ("/who", "/participants"):
            self._on_who()
            return
        if text.lower() in ("/quit", "/exit"):
            self._on_quit()
            return

        if not self.aes_key:
            self._status("[i] Still negotiating keys…")
            return

        try:
            bundle = aesgcm_encrypt(self.aes_key, text.encode("utf-8"), aad=b"chat", max_pad=64)
            self.sio.emit("chat_message_encrypted", {"bundle": bundle.__dict__})
        except Exception as e:
            self._status(f"[!] Send error: {e}")

    def _on_who(self):
        try:
            self.sio.emit("who")
        except Exception as e:
            self._status(f"[!] Who error: {e}")

    def _on_quit(self):
        try:
            if self.sio.connected:
                # Emit with ACK and wait briefly so the server can broadcast immediately.
                done = threading.Event()

                def _ack(*args):
                    # args will contain the dict {"ok": True} from server
                    done.set()

                try:
                    self.sio.emit("client_quit", {"reason": "user_exit"}, callback=_ack)
                    # Wait up to 1 second for ACK (usually returns in a few ms)
                    done.wait(timeout=1.0)
                except Exception:
                    pass

                # Now disconnect cleanly
                try:
                    self.sio.disconnect()
                except Exception:
                    pass

                # Small grace to let any final packets flush
                time.sleep(0.05)
        finally:
            self.root.destroy()

    def _on_close(self):
        self._on_quit()

    # ---------- Run ----------
    def run(self):
        self.root.mainloop()


def main():
    # Prompt for username using Tk
    root = tk.Tk()
    root.withdraw()
    username = simpledialog.askstring("Login", "Choose a username:", parent=root)
    root.destroy()
    if not username:
        return
    app = GUIChatClient(username=username)
    app.run()


if __name__ == "__main__":
    main()
