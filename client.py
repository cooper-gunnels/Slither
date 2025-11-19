import tkinter as tk
import os
import re
import uuid
import pathlib
import ctypes
import traceback
import base64
import struct
import hashlib
import sys
from urllib.parse import quote
from tkinter import ttk, messagebox, simpledialog
from typing import Optional, Dict, Any, List, Callable
from dataclasses import dataclass

# Third-party imports
import socketio
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# =================================================================================
# PART 1: CRYPTOGRAPHIC UTILITIES
# =================================================================================

@dataclass
class CipherBundle:
    nonce_b64: str
    ct_b64: str
    aad_b64: Optional[str] = None 

# -------------------------
# Keypair helpers
# -------------------------

def generate_ec_keypair():
    """Generate a P-256 (SECP256R1) private key."""
    return ec.generate_private_key(ec.SECP256R1())

def serialize_public_key_pem(pubkey) -> str:
    """Serialize an EC public key to PEM string."""
    pem = pubkey.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("utf-8")

def load_public_key_pem(pem_str: str):
    """Load a PEM-encoded public key."""
    return serialization.load_pem_public_key(pem_str.encode("utf-8"))

def _pub_der(pubkey) -> bytes:
    """Return SubjectPublicKeyInfo (DER) of a public key."""
    return pubkey.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

# -------------------------
# Unique Identity Fingerprint (Visual Hash)
# -------------------------

def generate_fingerprint(pem_str: str) -> str:
    """
    Generate a Unique Fingerprint for a SINGLE public key.
    This creates a deterministic, human-readable code unique to this user.
    """
    if not pem_str: return "NO-KEY"
    try:
        # 1. Load the key to get standard DER bytes (ignores PEM formatting differences)
        pub_key = load_public_key_pem(pem_str)
        der_bytes = _pub_der(pub_key)
        
        # 2. Hash the key itself
        digest = hashlib.sha256(der_bytes).digest()
        
        # 3. Format as A1B2-C3D4 (First 4 bytes is enough for visual verification)
        hex_str = digest.hex()[:8].upper()
        return f"{hex_str[:4]}-{hex_str[4:]}"
    except Exception:
        return "INVALID-KEY"

# -------------------------
# Handshake salt + HKDF
# -------------------------

def derive_shared_key(private_key, peer_public_key, *, salt: bytes,
                      info: bytes = b"chat-ecdh-aesgcm-1") -> bytes:
    shared_secret = private_key.exchange(ec.ECDH(), peer_public_key)
    hkdf = HKDF(algorithm=hashes.SHA256(), length=128, salt=salt, info=info)
    return hkdf.derive(shared_secret)

def _salt_from_pubkeys(pem_a: str, pem_b: str) -> bytes:
    a = pem_a.encode("utf-8")
    b = pem_b.encode("utf-8")
    return (a + b) if a < b else (b + a)

# -------------------------
# Message padding / noise
# -------------------------

def add_noise(plaintext: bytes, max_pad: int = 64) -> bytes:
    pad_len = os.urandom(1)[0] % (max_pad + 1)
    header = struct.pack(">H", len(plaintext))
    return header + plaintext + os.urandom(pad_len)

def strip_noise(padded: bytes) -> bytes:
    if len(padded) < 2:
        return b""
    (orig_len,) = struct.unpack(">H", padded[:2])
    return padded[2:2 + orig_len]

# -------------------------
# AES-GCM with AAD salt
# -------------------------

def aesgcm_encrypt(aes_key: bytes, plaintext: bytes, *, aad: bytes = b"",
                   max_pad: int = 64) -> CipherBundle:
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    aad_salt = os.urandom(8)
    padded = add_noise(plaintext, max_pad=max_pad)
    ct = aesgcm.encrypt(nonce, padded, aad + aad_salt)
    return CipherBundle(
        nonce_b64=base64.b64encode(nonce).decode(),
        ct_b64=base64.b64encode(ct).decode(),
        aad_b64=base64.b64encode(aad_salt).decode(),
    )

def aesgcm_decrypt(aes_key: bytes, bundle: CipherBundle, *, aad: bytes = b"") -> bytes:
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(bundle.nonce_b64)
    ct = base64.b64decode(bundle.ct_b64)
    aad_salt = base64.b64decode(bundle.aad_b64) if bundle.aad_b64 else b""
    padded = aesgcm.decrypt(nonce, ct, aad + aad_salt)
    return strip_noise(padded)


# =================================================================================
# PART 2: GUI CLIENT
# =================================================================================

CID_ENV = os.getenv("E2EE_CID")
SERVER_URL = "https://flask.cgunnels.org"
AAD_COMPAT = b"chat"
USE_SALT = True
AUTO_REFRESH_SECS = 5

# --- Aesthetics Configuration ---
COLOR_BG = "#000000"
COLOR_FG = "#00FF00"
COLOR_DISABLED = "#555555"
COLOR_ACCENT = "#1A1A1A"
COLOR_SELECT = "#003300"
COLOR_SCROLL = "#242222"  
FONT_MAIN = ("Courier New", 12)
FONT_BOLD = ("Courier New", 12, "bold")
BORDER_WIDTH = 2

def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower()) or "user"
def resource_path(relative_path):
    try:
        base_path = sys._MEIPASS
    except Exception:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

def _load_or_create_client_id(username: Optional[str] = None) -> str:
    if CID_ENV:
        return CID_ENV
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
    legacy = pathlib.Path.home() / ".e2ee_chat_client_id"
    try:
        if legacy.exists():
            return legacy.read_text().strip()
        cid = str(uuid.uuid4())
        legacy.write_text(cid)
        return cid
    except Exception:
        return str(uuid.uuid4())

def _apply_window_dark_mode(root):
    try:
        if os.name == 'nt':
            root.update()
            DWMWA_USE_IMMERSIVE_DARK_MODE = 20
            set_window_attribute = ctypes.windll.dwmapi.DwmSetWindowAttribute
            get_parent = ctypes.windll.user32.GetParent
            hwnd = get_parent(root.winfo_id())
            value = ctypes.c_int(2)
            set_window_attribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(value), ctypes.sizeof(value))
    except Exception:
        pass

# --- Custom Login GUI Class ---
class LoginGUI:
    def __init__(self):
        self.username = None
        self.root = tk.Tk()
        self.root.title("Slither Login")
        try:
            icon_path = resource_path("snake.ico")
            self.root.iconbitmap(icon_path)
        except Exception:
            pass 
        self.root.geometry("400x180")
        self.root.configure(bg=COLOR_BG)
        self.root.resizable(False, False)

        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        x = (screen_width // 2) - 200
        y = (screen_height // 2) - 90
        self.root.geometry(f"+{x}+{y}")

        _apply_window_dark_mode(self.root)
        
        frame = tk.Frame(self.root, bg=COLOR_BG, padx=20, pady=20)
        frame.pack(fill=tk.BOTH, expand=True)

        tk.Label(frame, text="ENTER USERNAME: ", font=FONT_BOLD, bg=COLOR_BG, fg=COLOR_FG).pack(anchor="w", pady=(0, 10))

        self.var = tk.StringVar()
        entry = tk.Entry(frame, textvariable=self.var, font=FONT_MAIN, bg=COLOR_ACCENT, fg=COLOR_FG, 
                         insertbackground=COLOR_FG, relief=tk.FLAT, bd=1)
        entry.config(highlightbackground=COLOR_FG, highlightcolor=COLOR_FG, highlightthickness=1)
        entry.pack(fill=tk.X, pady=(0, 15), ipady=3)
        entry.bind("<Return>", self.on_confirm)
        entry.focus_set()

        btn = tk.Button(frame, text="CONNECT", command=self.on_confirm, bg=COLOR_ACCENT, fg=COLOR_FG, 
                        activebackground=COLOR_SELECT, activeforeground="#FFF", font=FONT_BOLD, relief=tk.FLAT)
        btn.pack(fill=tk.X, ipady=3)

    def on_confirm(self, event=None):
        val = self.var.get().strip()
        if val:
            self.username = val
            self.root.destroy()

    def run(self):
        self.root.mainloop()
        return self.username

# --- Custom Input Dialog ---
def _custom_ask_string(parent, title, prompt):
    dialog = tk.Toplevel(parent)
    dialog.title(title)
    dialog.geometry("400x150")
    dialog.configure(bg=COLOR_BG)
    dialog.resizable(False, False)
    
    if parent.winfo_viewable():
        x = parent.winfo_rootx() + (parent.winfo_width() // 2) - 200
        y = parent.winfo_rooty() + (parent.winfo_height() // 2) - 75
    else:
        x = parent.winfo_screenwidth() // 2 - 200
        y = parent.winfo_screenheight() // 2 - 75
    dialog.geometry(f"+{x}+{y}")
    
    _apply_window_dark_mode(dialog)

    result = {"value": None}
    var = tk.StringVar()

    def on_confirm(event=None):
        val = var.get().strip()
        if val:
            result["value"] = val
            dialog.destroy()
    
    dialog.bind("<Escape>", lambda e: dialog.destroy())

    frame = tk.Frame(dialog, bg=COLOR_BG, padx=20, pady=20)
    frame.pack(fill=tk.BOTH, expand=True)

    tk.Label(frame, text=prompt, font=FONT_BOLD, bg=COLOR_BG, fg=COLOR_FG).pack(anchor="w", pady=(0, 10))

    entry = tk.Entry(frame, textvariable=var, font=FONT_MAIN, bg=COLOR_ACCENT, fg=COLOR_FG, 
                     insertbackground=COLOR_FG, relief=tk.FLAT, bd=1)
    entry.config(highlightbackground=COLOR_FG, highlightcolor=COLOR_FG, highlightthickness=1)
    entry.pack(fill=tk.X, pady=(0, 15), ipady=3)
    entry.bind("<Return>", on_confirm)
    entry.focus_set()

    btn = tk.Button(frame, text="OK", command=on_confirm, bg=COLOR_ACCENT, fg=COLOR_FG, 
                    activebackground=COLOR_SELECT, activeforeground="#FFF", font=FONT_BOLD, relief=tk.FLAT)
    btn.pack(fill=tk.X)

    dialog.transient(parent)
    dialog.grab_set()
    parent.wait_window(dialog)
    return result["value"]


class ChatGUI:
    def __init__(self, username: str):
        self.username = username
        self.self_sid: Optional[str] = None
        self.client_id = _load_or_create_client_id(self.username)

        # Ephemeral Keypair (Generated fresh on every startup)
        self.priv = generate_ec_keypair()
        self.pub_pem = serialize_public_key_pem(self.priv.public_key())
        
        # Calculate MY unique fingerprint immediately
        self.my_fingerprint = generate_fingerprint(self.pub_pem)

        # State
        self.active_room_owner_cid: Optional[str] = None
        self.rooms: Dict[str, Dict[str, Any]] = {}
        self.active_room_id: Optional[str] = None
        self.room_keys: Dict[str, bytes] = {}
        self.room_members: Dict[str, Dict[str, str]] = {}
        self.pending_requests: list[dict[str, str]] = []
        self._sid_name_cache: Dict[str, str] = {}
        self.peers: Dict[str, Dict[str, Optional[str]]] = {}
        self.room_owner: Dict[str, str] = {}
        
        # Identity Verification Store: {sid: fingerprint_string}
        self.identity_codes: Dict[str, str] = {}

        self.sio = socketio.Client(
            reconnection=True,
            logger=False,
            engineio_logger=False,
            request_timeout=15,
        )

        self.root = tk.Tk()
        self.root.title("Slither")
        try:
            icon_path = resource_path("snake.ico")
            self.root.iconbitmap(icon_path)
        except Exception:
            pass 
        self.root.geometry("1100x720")
        self.root.configure(bg=COLOR_BG)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        _apply_window_dark_mode(self.root)

        self._apply_styles()
        self._build_widgets()
        self._register_handlers()

        # Start the logo animation, then connect when done
        self._print_logo_animated(on_complete=self._connect)

        self._start_auto_refresh()

    def _print_logo_animated(self, on_complete: Callable):
        serpent = r"""
                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⣀⣀⣀⣀⣀⣀⣀⣀⠀⠀⠀⠀⠀⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⣠⣶⣿⣿⣿⣿⣿⣿⣿⣿⣿⡉⠙⣻⣷⣶⣤⣀⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⣼⣿⣿⣿⡿⠋⠀⠀⠀⠀⢹⣿⣿⡟⠉⠉⠉⢻⡿⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠰⣿⣿⣿⣿⠀⠀⠀⠀⠀⠀⠀⣿⣿⣇⠀⠀⠀⠈⠇⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⢿⣿⣿⣿⣷⣄⠀⠀⠀⠀⠀⠉⠛⠿⣷⣤⡤⠀⠀⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⠈⠻⣿⣿⣿⣿⣿⣶⣦⣤⣤⣀⣀⣀⡀⠉⠀⠀⠀⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⠻⢿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣦⡀⠀⠀⠀⠀
                 ⠀⠀⠀⢀⣀⣤⣄⣀⠀⠀⠀⠀⠀⠀⠀⠉⠉⠙⠛⠿⣿⣿⣿⣿⣿⣿⣦⠀⠀⠀
                 ⠀⠀⣰⣿⣿⣿⣿⣿⣷⣤⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⢿⣿⣿⣿⣿⣧⠀⠀
                 ⠀⠀⣿⣿⣿⠁⠀⠈⠙⢿⣿⣦⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢻⣿⣿⣿⣿⠀⠀
                 ⠀⠀⢿⣿⣿⣆⠀⠀⠀⠀⠈⠛⠿⣿⣶⣦⡤⠴⠀⠀⠀⠀⠀⣸⣿⣿⣿⡿⠀⠀
                 ⠀⠀⠈⢿⣿⣿⣿⣷⣄⡀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣰⣿⣿⣿⣿⠃⠀⠀
                 ⠀⠀⠀⠀⠙⢿⣿⣿⣿⣶⣦⣤⣀⣀⡀⠀⠀⠀⣀⣠⣴⣾⣿⣿⣿⡿⠃⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠈⠙⠻⠿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⣿⡿⠟⠋⠀⠀⠀⠀⠀
                 ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠉⠙⠛⠛⠛⠛⠛⠛⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀
        """
        slither_text = r"""
        ╔════════════════════════════════════════════════════════════╗
        ║ ███████╗ ██╗      ██╗ ████████╗ ██╗  ██╗ ███████╗ ██████╗  ║
        ║ ██╔════╝ ██║      ██║ ╚══██╔══╝ ██║  ██║ ██╔════╝ ██╔══██╗ ║
        ║ ███████╗ ██║      ██║    ██║    ███████║ █████╗   ██████╔╝ ║
        ║ ╚════██║ ██║      ██║    ██║    ██╔══██║ ██╔══╝   ██╔══██╗ ║
        ║ ███████║ ███████╗ ██║    ██║    ██║  ██║ ███████╗ ██║  ██║ ║
        ║ ╚══════╝ ╚══════╝ ╚═╝    ╚═╝    ╚═╝  ╚═╝ ╚══════╝ ╚═╝  ╚═╝ ║
        ╚════════════════════════════════════════════════════════════╝
        """
        lines = [line for line in serpent.split('\n') if line.strip()]
        lines.extend([line for line in slither_text.split('\n') if line.strip("\n")])
        self._animate_lines(lines, 0, on_complete)

    def _animate_lines(self, lines: List[str], index: int, on_complete: Callable):
        try:
            if not self.root.winfo_exists(): return
        except Exception: return

        if index < len(lines):
            self._append(lines[index])
            self.root.after(40, lambda: self._animate_lines(lines, index + 1, on_complete))
        else:
            if on_complete:
                on_complete()

    def _apply_styles(self):
        style = ttk.Style()
        style.theme_use('clam')

        style.configure(".", background=COLOR_BG, foreground=COLOR_FG, font=FONT_MAIN, borderwidth=0)
        style.configure("Vertical.TScrollbar", background="#333333", troughcolor="#1A1A1A", bordercolor="#333333", arrowcolor="#CCCCCC")
        style.configure("TFrame", background=COLOR_BG)
        style.configure("TLabel", background=COLOR_BG, foreground=COLOR_FG)
        style.configure("Status.TLabel", foreground="#008800")
        style.configure("Header.TLabel", font=FONT_BOLD, foreground=COLOR_FG)

        style.configure("TButton", 
            background=COLOR_ACCENT, 
            foreground=COLOR_FG, 
            borderwidth=1, 
            focuscolor=COLOR_SELECT
        )

        style.map("TButton", 
            background=[("disabled", "#333333"), ("active", COLOR_SELECT)],
            foreground=[("disabled", "#555555"), ("active", "#FFFFFF")]
        )

        style.configure("TNotebook", background=COLOR_BG, borderwidth=0)
        style.configure("TNotebook.Tab", background=COLOR_ACCENT, foreground=COLOR_FG, padding=[10, 2], borderwidth=0, font=FONT_BOLD)
        style.map("TNotebook.Tab", 
            background=[("selected", COLOR_SELECT), ("active", COLOR_ACCENT), ("disabled", COLOR_ACCENT)], 
            foreground=[("selected", COLOR_FG), ("disabled", "#555555"), ("!disabled", COLOR_FG)]
        )
        style.configure("Participants.TNotebook", background=COLOR_BG, borderwidth=0)
        style.configure("Participants.TNotebook.Tab", background=COLOR_ACCENT, foreground=COLOR_FG, padding=[10, 4], borderwidth=0, width=20, anchor="center", font=FONT_BOLD)
        style.map("Participants.TNotebook.Tab", background=[("selected", COLOR_ACCENT)], foreground=[("selected", COLOR_FG)])

    def _build_widgets(self):
        # Top Bar
        top_outer = tk.Frame(self.root, bg=COLOR_BG, highlightbackground=COLOR_ACCENT, highlightcolor=COLOR_ACCENT, highlightthickness=BORDER_WIDTH, bd=0)
        top_outer.pack(side=tk.TOP, fill=tk.X, padx=5, pady=5)
        top = ttk.Frame(top_outer, padding="10 5 10 5")
        top.pack(side=tk.TOP, fill=tk.X)
        self.lbl_room_top = ttk.Label(top, text="[ Room: None ]", font=FONT_BOLD)
        self.lbl_room_top.pack(side=tk.LEFT)
        self.lbl_status = ttk.Label(top, text="Not connected", style="Status.TLabel")
        self.lbl_status.pack(side=tk.RIGHT)

        # Main Split
        main_container = ttk.Frame(self.root, padding=5)
        main_container.pack(side=tk.TOP, fill=tk.BOTH, expand=True)
        main_container.grid_columnconfigure(0, weight=5) 
        main_container.grid_columnconfigure(1, weight=1)
        main_container.grid_rowconfigure(0, weight=1)

        # Chat Column
        chat_col = ttk.Frame(main_container)
        chat_col.grid(row=0, column=0, sticky="nsew", padx=(0, 5))
        
        chat_box_outer = tk.Frame(chat_col, bg=COLOR_BG, highlightbackground=COLOR_ACCENT, highlightcolor=COLOR_ACCENT, highlightthickness=BORDER_WIDTH, bd=0)
        chat_box_outer.pack(fill=tk.BOTH, expand=True)

        chat_frame = ttk.Frame(chat_box_outer, padding=5)
        chat_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        self.txt = tk.Text(chat_frame, bg=COLOR_BG, fg=COLOR_FG, insertbackground=COLOR_FG, selectbackground=COLOR_SELECT, selectforeground="#FFFFFF", font=FONT_MAIN, wrap=tk.WORD, state=tk.DISABLED, bd=1, relief=tk.SOLID)
        self.txt.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        input_frame = tk.Frame(chat_box_outer, bg=COLOR_BG)
        input_frame.pack(side=tk.BOTTOM, fill=tk.X, padx=5, pady=5)
        self.me_label = ttk.Label(input_frame, text=f"{self.username} §>", font=FONT_BOLD)
        self.me_label.pack(side=tk.LEFT)
        self.entry = tk.Entry(input_frame, font=FONT_MAIN, bg=COLOR_ACCENT, fg=COLOR_FG, insertbackground=COLOR_FG, relief=tk.FLAT)
        self.entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=8)
        self.entry.bind("<Return>", self._on_send)

        # Sidebar
        sidebar_box = tk.Frame(main_container, bg=COLOR_BG, highlightbackground=COLOR_ACCENT, highlightcolor=COLOR_ACCENT, highlightthickness=BORDER_WIDTH, bd=0)
        sidebar_box.grid(row=0, column=1, sticky="nsew")
        sidebar = ttk.Frame(sidebar_box, padding=5)
        sidebar.pack(fill=tk.BOTH, expand=True)

        # Participants
        self.parts_notebook = ttk.Notebook(sidebar, style="Participants.TNotebook")
        self.parts_notebook.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        p_tab = ttk.Frame(self.parts_notebook, padding=5)
        self.parts_notebook.add(p_tab, text="Participants")
        
        # Participant Listbox with specific binding for MITM check
        self.part_list = tk.Listbox(p_tab, height=8, bg=COLOR_ACCENT, fg=COLOR_FG, selectbackground=COLOR_SELECT, selectforeground="#FFFFFF", bd=0, highlightthickness=0, font=FONT_MAIN)
        self.part_list.pack(fill=tk.BOTH, expand=True, pady=5)
        self.part_list.bind("<Double-Button-1>", self._on_participant_double_click) # MITM Feature
        
        tk.Label(p_tab, text="Double Click User for Verification Code", font=("Consolas", 8), fg=COLOR_FG, bg=COLOR_ACCENT).pack()

        self.btn_kick = ttk.Button(p_tab, text="Kick Selected", command=self._kick_selected_member, state=tk.DISABLED)
        self.btn_kick.pack(fill=tk.X)

        # Rooms/Requests Notebook
        self.notebook = ttk.Notebook(sidebar)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        tab_rooms = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(tab_rooms, text="Rooms")
        self.rooms_list = tk.Listbox(tab_rooms, bg=COLOR_ACCENT, fg=COLOR_FG, selectbackground=COLOR_SELECT, selectforeground="#FFFFFF", bd=0, highlightthickness=0, font=FONT_BOLD)
        self.rooms_list.pack(fill=tk.BOTH, expand=True, pady=(0, 5))
        r_btns = ttk.Frame(tab_rooms)
        r_btns.pack(fill=tk.X)
        ttk.Button(r_btns, text="Create", command=self._create_room).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        ttk.Button(r_btns, text="Join", command=self._join_selected_room).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(2, 0))

        # Requests Tab
        tab_reqs = ttk.Frame(self.notebook, padding=5)
        self.notebook.add(tab_reqs, text="Requests", state=tk.DISABLED)
        self.pending_list = tk.Listbox(tab_reqs, bg=COLOR_ACCENT, fg=COLOR_FG, selectbackground=COLOR_SELECT, selectforeground="#FFFFFF", bd=0, highlightthickness=0, font=FONT_BOLD)
        self.pending_list.pack(fill=tk.BOTH, expand=True, pady=(0, 5))
        q_btns = ttk.Frame(tab_reqs)
        q_btns.pack(fill=tk.X)
        self.btn_approve = ttk.Button(q_btns, text="Approve", command=self._approve_selected, state=tk.DISABLED)
        self.btn_deny = ttk.Button(q_btns, text="Deny", command=self._deny_selected, state=tk.DISABLED)
        self.btn_approve.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 2))
        self.btn_deny.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(2, 0))

        # Sidebar Buttons
        sidebar_btns = tk.Frame(sidebar, bg=COLOR_BG)
        sidebar_btns.pack(fill=tk.X, pady=(5, 0))
        btn_send_sidebar = ttk.Button(sidebar_btns, text="SEND", command=self._on_send)
        btn_quit_sidebar = ttk.Button(sidebar_btns, text="QUIT", command=self._on_quit)
        btn_send_sidebar.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 5))
        btn_quit_sidebar.pack(side=tk.LEFT, expand=True, fill=tk.X)

        self._update_owner_controls(is_owner=True)

    def _connect(self):
        try:
            url = (
                f"{SERVER_URL}"
                f"{'&' if '?' in SERVER_URL else '?'}username={quote(self.username)}"
                f"&client_id={quote(self.client_id)}"
            )
            self.sio.connect(url, transports=["polling"], headers={}, auth=None, socketio_path="socket.io")
        except Exception as e:
            messagebox.showerror("Connect", f"Failed to connect: {e}", parent=self.root)

    def _ask_rooms_list(self):
        try: self.sio.emit("list_rooms")
        except: pass

    def _ask_user_list(self):
        try: self.sio.emit("list_users")
        except: pass

    def _update_owner_controls(self, is_owner: bool):
        new_state = tk.NORMAL if is_owner else tk.DISABLED
        if hasattr(self, 'btn_kick'): self.btn_kick['state'] = new_state
        if hasattr(self, 'btn_approve'): self.btn_approve['state'] = new_state
        if hasattr(self, 'btn_deny'): self.btn_deny['state'] = new_state
        if hasattr(self, 'notebook'):
            try: self.notebook.tab(1, state=("normal" if is_owner else "disabled"))
            except: pass

    def _start_auto_refresh(self):
        self.root.after(int(AUTO_REFRESH_SECS * 1000), self._refresh_tick)

    def _refresh_tick(self):
        if self.sio.connected:
            try:
                self.sio.emit("list_users"); self.sio.emit("list_rooms")
            except: pass
            if self.active_room_id:
                try: self.sio.emit("room_users", {"room_id": self.active_room_id})
                except: pass
        self._start_auto_refresh()

    def _rotate_room_key(self, rid: str):
        new_key = os.urandom(32)
        self.room_keys[rid] = new_key
        members = self.room_members.get(rid, {})
        for sid, uname in members.items():
            if sid == self.self_sid: continue
            target_cid = None; target_pub_pem = None
            for c, p in self.peers.items():
                if p.get("sid") == sid:
                    target_cid = c; target_pub_pem = p.get("pubkey_pem"); break
            if not target_cid or not target_pub_pem:
                self._append(f"[WARN] No pubkey for {uname}. Skipping.")
                continue
            try:
                peer_pub = load_public_key_pem(target_pub_pem)
                salt = _salt_from_pubkeys(self.pub_pem, target_pub_pem) if USE_SALT else None
                ecdh_secret = derive_shared_key(self.priv, peer_pub, salt=salt)
                bundle = aesgcm_encrypt(ecdh_secret, new_key, aad=AAD_COMPAT)
                self.sio.emit("room_key_push", {"room_id": rid, "dest_cid": target_cid, "bundle": bundle.__dict__})
            except Exception as e:
                self._append(f"[ERR] Rotate failed for {uname}: {e}")
        self._append("[SYSTEM] Key rotation complete.")

    def _approve_selected(self):
        sel = self.pending_list.curselection()
        if not sel: return
        idx = sel[0]; req = self.pending_requests.pop(idx); self.pending_list.delete(idx)
        self._decide_join(req["room_id"], req["requester_cid"], True)

    def _decide_join(self, rid: str, requester_cid: str, approve: bool):
        try: self.sio.emit("decide_join", {"room_id": rid, "requester_cid": requester_cid, "approve": approve})
        except: pass

    def _share_room_key_with(self, rid: str, dest_cid: str):
        # 1. Generate/Get Key
        key = self.room_keys.get(rid) or os.urandom(32)
        self.room_keys[rid] = key
        
        # 2. Ensure Pubkey is announced
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except: pass
        
        # 3. Find recipient data
        peer_data = self.peers.get(dest_cid) or {}
        pem = peer_data.get("pubkey_pem")
        recipient_sid = peer_data.get("sid")

        # 4. FIX: If pem OR sid is missing, we must refresh the user list
        if not pem or not recipient_sid:
            try:
                resp = self.sio.call("list_users", timeout=2.0)
                if isinstance(resp, dict):
                    self.peers.clear()
                    for u in resp.get("users", []):
                        cid = u.get("cid")
                        if cid: self.peers[cid] = {"username": u.get("username") or "user", "pubkey_pem": u.get("pubkey_pem"), "sid": u.get("sid"), "key": None}
                    
                    # Re-fetch specific peer data
                    peer_data = self.peers.get(dest_cid) or {}
                    pem = peer_data.get("pubkey_pem")
                    recipient_sid = peer_data.get("sid")
            except: pem = None
        
        if not pem:
            self._append("[WARN] Cannot share room key: requester has no pubkey.")
            return

        try:
            # 5. Crypto Handshake
            peer_pub = load_public_key_pem(pem)
            salt = _salt_from_pubkeys(self.pub_pem, pem) if USE_SALT else None
            ecdh_secret = derive_shared_key(self.priv, peer_pub, salt=salt)
            b = aesgcm_encrypt(ecdh_secret, key, aad=AAD_COMPAT)
            
            # 6. UNIQUE IDENTITY: Generate Fingerprint of THEIR key
            # Now we should have the recipient_sid from the refresh
            if recipient_sid:
                fingerprint = generate_fingerprint(pem)
                self.identity_codes[recipient_sid] = fingerprint
            
            self.sio.emit("room_key_push", {"room_id": rid, "dest_cid": dest_cid, "bundle": b.__dict__})
            self._append("[SYSTEM] Room key shared securely.")
        except Exception as e: 
            self._append(f"[ERR] Failed to send room key: {e}")

    def _deny_selected(self):
        sel = self.pending_list.curselection()
        if not sel: return
        idx = sel[0]; req = self.pending_requests.pop(idx); self.pending_list.delete(idx)
        self._decide_join(req["room_id"], req["requester_cid"], False)

    def _show_pending(self):
        if self.pending_requests: self.notebook.select(1); self.pending_list.focus_set()

    def _kick_selected_member(self):
            rid = self.active_room_id
            if not rid: return
            
            owner_cid = self.room_owner.get(rid)
            if owner_cid and owner_cid != self.client_id:
                messagebox.showinfo("Kick", "Only room owner can kick members.", parent=self.root)
                return

            sel = self.part_list.curselection()
            if not sel: return
            idx = sel[0]
            
            if not hasattr(self, 'current_participant_sids') or idx >= len(self.current_participant_sids):
                return

            target_sid = self.current_participant_sids[idx]
            target_name = self.room_members.get(rid, {}).get(target_sid, "user")

            if target_sid == self.self_sid:
                messagebox.showinfo("Kick", "Use Quit to leave.", parent=self.root)
                return

            if not messagebox.askyesno("Kick", f"Remove {target_name}?", parent=self.root):
                return

            try:
                self.sio.emit("kick_member", {"room_id": rid, "target_sid": target_sid})
            except Exception as e:
                self._append(f"[ERR] Kick request failed: {e}")

    def _refresh_members(self):
        rid = self.active_room_id
        if self.sio.connected and rid: self.sio.emit("room_users", {"room_id": rid})

    def _append(self, text: str):
        self.txt.config(state=tk.NORMAL)
        self.txt.insert(tk.END, text + "\n")
        self.txt.see(tk.END)
        self.txt.config(state=tk.DISABLED)

    # --- MITM / Identity Features ---

    def _find_peer_pem(self, target_sid):
        # Helper to scan self.peers for the SID's pubkey
        for cid, data in self.peers.items():
            if data.get('sid') == target_sid:
                return data.get('pubkey_pem')
        return None

    def _on_participant_double_click(self, event):
        sel = self.part_list.curselection()
        if not sel: return
        idx = sel[0]
        if not hasattr(self, 'current_participant_sids') or idx >= len(self.current_participant_sids):
            return
            
        target_sid = self.current_participant_sids[idx]
        rid = self.active_room_id
        target_name = self.room_members.get(rid, {}).get(target_sid, "user")

        # CASE 1: User Double-Clicked THEMSELVES
        # Show MY OWN fingerprint so I can read it to others.
        if target_sid == self.self_sid:
            msg = (
                f"MY PUBLIC IDENTITY: {self.username}\n\n"
                f"Read this code to your peers.\n"
                f"They should double-click YOUR name and see this match.\n\n"
                f"MY FINGERPRINT:  {self.my_fingerprint}"
            )
            messagebox.showinfo("My Fingerprint", msg, parent=self.root)
            return

        # CASE 2: User Double-Clicked a PEER
        # Calculate THEIR fingerprint on the fly from their announced public key
        target_pem = self._find_peer_pem(target_sid)
        
        if not target_pem:
             # Try refreshing user list once if we don't have it
             try:
                self.sio.emit("list_users")
             except: pass
             messagebox.showinfo("Verify Identity", "Public key not found for this user. Wait a moment and try again.", parent=self.root)
             return
             
        fingerprint = generate_fingerprint(target_pem)

        msg = (
            f"VERIFY IDENTITY FOR: {target_name}\n\n"
            f"1. Ask {target_name} to read their fingerprint to you.\n"
            f"2. Compare it to the code below.\n"
            f"3. If they do NOT match, you are being intercepted.\n\n"
            f"THEIR FINGERPRINT:  {fingerprint}"
        )
        
        messagebox.showinfo("Secure Identity Verification", msg, parent=self.root)

    def _render_participants(self, members: Dict[str, str]):
            self.part_list.delete(0, tk.END)
            self.current_participant_sids = []
            
            sorted_members = sorted(members.items(), key=lambda item: item[1].lower())
            
            for sid, uname in sorted_members:
                verified_mark = ""
                # Check if we have a pubkey for them (allowing verification)
                if sid != self.self_sid:
                    if self._find_peer_pem(sid):
                        verified_mark = " 🛡️"
                else:
                    verified_mark = " 🛡️" # Self is always verified
                
                display_text = uname + (" (YOU)" if sid == self.self_sid else "") + verified_mark
                self.part_list.insert(tk.END, display_text)
                self.current_participant_sids.append(sid)

    def _render_requests(self):
        self.pending_list.delete(0, tk.END)
        for req in self.pending_requests:
            rn = self.rooms.get(req["room_id"], {}).get("name", req["room_id"][:6])
            label = f"{rn} <- {req['requester_username']}"
            self.pending_list.insert(tk.END, label)

    def _reset_to_lobby(self, msg: Optional[str] = None):
        self.active_room_id = None
        self.lbl_room_top.config(text="[ Room: (Lobby) ]")
        self.part_list.delete(0, tk.END)
        if msg: self._append(msg)

    def _register_handlers(self):
        @self.sio.event
        def connect():
            self.lbl_status.config(text="Connected")
            self._append("[SYSTEM] Connection established.")
            self._append("[SYSTEM] Create or join room to chat.")
            self._ask_rooms_list(); self._ask_user_list()

        @self.sio.on("welcome")
        def _welcome(data):
            self.self_sid = data.get("sid")
            self._append(f"[SYSTEM] Username: {self.username}")
            self.lbl_status.config(text="CONNECTED")

        @self.sio.on("member_added")
        def _member_added(data):
            rid = data.get("room_id"); mcid = data.get("member_cid")
            if rid and mcid: self._share_room_key_with(rid, mcid)

        @self.sio.on("recv_room")
        def _recv_room(data):
            rid = data.get("room_id"); bundle = data.get("bundle", {}); from_name = data.get("from_username", "user")
            if not rid or not bundle: return
            rk = self.room_keys.get(rid)
            if not rk: self._append("[WARN] Missing room key."); return
            try:
                pt = aesgcm_decrypt(rk, CipherBundle(**bundle), aad=AAD_COMPAT)
                text = pt.decode("utf-8", "replace")
                if rid == self.active_room_id: self._append(f"[{from_name}]  > {text}")
            except Exception as e: self._append(f"[ERR] Decryption failure: {e}")

        @self.sio.on("user_list")
        def _user_list(data):
            self.peers.clear()
            for u in data.get("users", []):
                cid = u.get("cid")
                if cid: self.peers[cid] = {"username": u.get("username"), "pubkey_pem": u.get("pubkey_pem"), "sid": u.get("sid"), "key": None}
            # Re-render participants if we are in a room to update shields
            if self.active_room_id:
                self._render_participants(self.room_members.get(self.active_room_id, {}))

        @self.sio.on("rooms_list")
        def _rooms_list(data):
            self.rooms.clear(); self.rooms_list.delete(0, tk.END)
            for r in data.get("rooms", []):
                rid = r["room_id"]; nm = r["name"]
                self.rooms[rid] = {"name": nm}
                self.rooms_list.insert(tk.END, f"{nm} [{rid[:4]}]")

        @self.sio.on("room_created")
        def _room_created(data):
            rid = data["room_id"]; nm = data["name"]
            self.rooms[rid] = {"name": nm}
            if rid not in self.room_keys: self.room_keys[rid] = os.urandom(32)
            self.active_room_id = rid
            self.lbl_room_top.config(text=f"[ Room: {nm} ]")
            self.part_list.delete(0, tk.END)
            self.sio.emit("room_users", {"room_id": rid})
            self._append(f"[SYSTEM] Created room '{nm}'. You are owner.")
            self.room_owner[rid] = self.client_id
            self.active_room_owner_cid = self.client_id
            self._update_owner_controls(is_owner=True)

        @self.sio.on("join_requested")
        def _join_requested(_): self._append("[SYSTEM] Join request sent. Waiting...")

        @self.sio.on("join_request")
        def _join_request(data):
            rid = data["room_id"]; nm = data["room_name"]
            rcid = data["requester_cid"]; rname = data["requester_username"]
            self.peers.setdefault(rcid, {})["pubkey_pem"] = data.get("requester_pubkey_pem")
            self.pending_requests.append({"room_id": rid, "room_name": nm, "requester_cid": rcid, "requester_username": rname})
            self._render_requests()
            self._append(f"[SYSTEM] Join request for '{nm}' from {rname}.")

        @self.sio.on("join_approved")
        def _join_approved(data): self._append(f"[SYSTEM] Approved for room '{data['room_name']}'. Waiting for key...")

        @self.sio.on("join_denied")
        def _join_denied(data): self._append(f"[SYSTEM] Join denied for room '{data.get('room_name','room')}'.")

        @self.sio.on("kicked")
        def _kicked(data):
            rid = data.get("room_id"); room_name = data.get("room_name", "(room)")
            if rid:
                self.room_keys.pop(rid, None); self.room_members.pop(rid, None); self.room_owner.pop(rid, None)
            if self.active_room_id == rid: self._reset_to_lobby(f"[SYSTEM] You were kicked from room: '{room_name}'")
            else: self._append(f"[SYSTEM] You have been kicked from the room: '{room_name}'")

        @self.sio.on("member_kicked")
        def _member_kicked(data):
            rid = data.get("room_id"); kicked_name = data.get("target_username", "user")
            if not rid: return
            if rid in self.room_members:
                for s, u in list(self.room_members[rid].items()):
                    if u == kicked_name: del self.room_members[rid][s]
                if rid == self.active_room_id: self._render_participants(self.room_members[rid])
            if rid == self.active_room_id:
                self._append(f"[SYSTEM] Kicked {kicked_name}. Rotating keys...")
                self._refresh_members(); self._rotate_room_key(rid)
            else: self._append(f"[SYSTEM] Kicked {kicked_name} from room.")

        @self.sio.on("room_user_list")
        def _room_user_list(data):
            rid = data.get("room_id"); owner_cid = data.get("owner_cid")
            if not rid: return
            if owner_cid: self.room_owner[rid] = owner_cid
            members = {}
            for u in data.get("users", []):
                if u.get("sid"): members[u.get("sid")] = u.get("username", "user")
            self.room_members[rid] = members
            if rid == self.active_room_id:
                if owner_cid: self.active_room_owner_cid = owner_cid
                self._render_participants(members)
                self._update_owner_controls(owner_cid == self.client_id)

        @self.sio.on("room_member_joined")
        def _room_member_joined(data):
            rid = data.get("room_id"); sid = data.get("member_sid"); uname = data.get("member_username", "user")
            if not rid or not sid: return
            self.room_members.setdefault(rid, {})[sid] = uname
            if rid == self.active_room_id:
                self._render_participants(self.room_members[rid]); self._append(f"[SYSTEM] {uname} joined.")

        @self.sio.on("room_member_left")
        def _room_member_left(data):
            rid = data.get("room_id"); sid = data.get("member_sid"); uname = data.get("member_username", "user")
            if not rid or not sid: return
            self.room_members.setdefault(rid, {}).pop(sid, None)
            if rid == self.active_room_id:
                self._render_participants(self.room_members[rid]); self._append(f"[SYSTEM] {uname} left.")

        @self.sio.on("room_closed")
        def _room_closed(data):
            rid = data.get("room_id"); rn = data.get("room_name", "(room)")
            if self.active_room_id == rid:
                self.room_keys.pop(rid, None); self.room_members.pop(rid, None)
                self._reset_to_lobby(f"[SYSTEM] Host left. Room '{rn}' terminated.")
                self.active_room_id = None; self.active_room_owner_cid = None
                self._update_owner_controls(False)

        @self.sio.on("room_key_share")
        def _room_key_share(data):
            rid = data.get("room_id"); bundle = data.get("bundle", {})
            room_name = data.get("room_name") or self.rooms.get(rid, {}).get("name", rid[:6])
            if not rid or not bundle: return
            try:
                owner_sid = data.get("from_sid"); pem = data.get("owner_pubkey_pem")
                if not pem:
                    for rec in self.peers.values():
                        if rec.get("sid") == owner_sid: pem = rec.get("pubkey_pem"); break
                if not pem: self._append("[WARN] No owner pubkey."); return
                
                # Crypto Handshake (Receive Side)
                owner_pub = load_public_key_pem(pem)
                salt = _salt_from_pubkeys(self.pub_pem, pem) if USE_SALT else None
                k_owner = derive_shared_key(self.priv, owner_pub, salt=salt)
                raw = aesgcm_decrypt(k_owner, CipherBundle(**bundle), aad=AAD_COMPAT)
                
                # UNIQUE IDENTITY: Generate Fingerprint of OWNER'S key
                if owner_sid:
                    fingerprint = generate_fingerprint(pem)
                    self.identity_codes[owner_sid] = fingerprint
                    
                    # FIX: Inject owner data into peers list so UI lookup works
                    # Check if we already have them
                    have_owner = False
                    for p in self.peers.values():
                        if p.get("sid") == owner_sid:
                            p["pubkey_pem"] = pem # Ensure it's current
                            have_owner = True
                            break
                    if not have_owner:
                        self.peers[f"owner_{owner_sid}"] = {
                            "sid": owner_sid,
                            "pubkey_pem": pem,
                            "username": "Room Owner" # Placeholder, will update on list refresh
                        }

                self._append(f"[SYSTEM] Room key received for '{room_name}'.")
                if self.active_room_id and self.active_room_id != rid:
                    self._append(f"[SYSTEM] Leaving room '{self.rooms.get(self.active_room_id, {}).get('name')}'...")
                self.room_keys[rid] = raw; self.active_room_id = rid
                self.lbl_room_top.config(text=f"[ Room: {room_name} ]")
                self.sio.emit("room_join_ready", {"room_id": rid}); self.sio.emit("room_users", {"room_id": rid})
                self._append(f"[SYSTEM] Joined room '{room_name}'.")
            except Exception as e: self._append(f"[ERR] Key share error: {e}")

        @self.sio.event
        def disconnect(): self.lbl_status.config(text="DISCONNECTED"); self._append("[SYSTEM] Link lost.")

    def _create_room(self):
        nm = _custom_ask_string(self.root, "Create Room", "Room name:")
        if not nm: return
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except: pass
        self.sio.emit("create_room", {"name": nm})

    def _join_selected_room(self):
        sel = self.rooms_list.curselection()
        if not sel: return
        rid = list(self.rooms.keys())[sel[0]]
        try: self.sio.emit("announce_pubkey", {"pubkey_pem": self.pub_pem})
        except: pass
        self.sio.emit("request_join", {"room_id": rid})

    def _on_send(self, event=None):
        text = self.entry.get().strip(); 
        if not text or not self.sio.connected: return
        self.entry.delete(0, tk.END)
        if self.active_room_id and self.active_room_id in self.room_keys:
            try:
                rk = self.room_keys[self.active_room_id]
                b = aesgcm_encrypt(rk, text.encode("utf-8"), aad=AAD_COMPAT)
                self.sio.call("send_room", {"room_id": self.active_room_id, "bundle": b.__dict__}, timeout=3.0)
                self._append(f"[{self.username}] §> {text}")
            except Exception as e: self._append(f"[ERR] Send failed: {e}")
        else: self._append("[SYSTEM] Join a room to chat.")

    def _on_quit(self):
        try: self.sio.call("client_quit", {"reason": "gui_quit"}, timeout=2.0)
        except: pass
        try: self.sio.disconnect()
        except: pass
        self.root.destroy()

    def _on_close(self): self._on_quit()
    def run(self): self.root.mainloop()

def main():
    try:
        login_app = LoginGUI()
        username = login_app.run()
        
        if username:
            ChatGUI(username).run()
    except KeyboardInterrupt:
        print("Application stopped by user (KeyboardInterrupt).")
    except Exception as e:
        error_msg = f"Fatal Error:\n{traceback.format_exc()}"
        try: ctypes.windll.user32.MessageBoxW(0, error_msg, "Slither Crash", 0x10)
        except: print(error_msg)

if __name__ == "__main__":
    main()