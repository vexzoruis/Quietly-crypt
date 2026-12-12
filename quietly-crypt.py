import os
import io
import stat
import json
import time
import struct
import random
import secrets
import platform
import threading
from pathlib import Path

import customtkinter as ctk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from PIL import Image, ImageOps

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"

if IS_WIN:
    try:
        import ctypes
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

FONT = ("SF Pro Text", 13) if IS_MAC else ("Segoe UI", 13)
MONO = ("Menlo", 12) if IS_MAC else ("Consolas", 12)

# skip these — they're OS-managed and pointless to vault
IGNORED = {".DS_Store", "Thumbs.db", "desktop.ini", ".localized"}


def fmt_bytes(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{int(n)} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024
    return f"{n:.1f} PB"


def fmt_eta(sec):
    if sec is None or sec < 0:
        return "--:--"
    sec = int(sec)
    if sec < 60:
        return f"00:{sec:02d}"
    m, s = divmod(sec, 60)
    if m < 60:
        return f"{m:02d}:{s:02d}"
    h, m = divmod(m, 60)
    return f"{h}:{m:02d}:{s:02d}"


class ProgressTracker:
    # byte-based, not file-count based — otherwise 1 small file + 1 huge file
    # makes the bar jump to 50% instantly and then sit there forever
    def __init__(self, total_bytes):
        self.total = max(1, total_bytes)
        self.done = 0
        self.start = time.time()

    def add(self, n):
        self.done = min(self.total, self.done + n)

    def elapsed(self):
        return time.time() - self.start

    def speed(self):
        el = self.elapsed()
        return self.done / el if el > 0.2 else 0

    def eta(self):
        el = self.elapsed()
        if self.done <= 0 or el <= 0.2:
            return None
        rate = self.done / el
        if rate <= 0:
            return None
        return max(0, (self.total - self.done) / rate)


class Core:
    MAGIC = b"PV06"
    FORMAT_VERSION = 1
    ALGO = 1                       # 1 = AES-256-GCM + scrypt/HKDF-SHA256
    CHUNK = 1024 * 1024
    APP_SALT = b"quietly-master-v6"

    def __init__(self):
        self.names = ["sys_cache_", "srv_log_", "dhcp_v_", "win_meta_", "net_tmp_"]
        self.exts = [".dat", ".tmp", ".sys", ".log"]
        self._master_cache = {}

    # scrypt is intentionally slow, so we pay for it once per password pair
    # and reuse the master across every file in a batch
    def master(self, p1, p2):
        key = (p1, p2)
        if key not in self._master_cache:
            raw = f"{len(p1)}:{p1}|{len(p2)}:{p2}".encode("utf-8")
            self._master_cache[key] = Scrypt(
                salt=self.APP_SALT, length=32, n=2**15, r=8, p=1
            ).derive(raw)
        return self._master_cache[key]

    # per-file subkey — a single leaked file key never helps with other files
    def file_key(self, p1, p2, salt):
        return HKDF(
            algorithm=hashes.SHA256(), length=32,
            salt=salt, info=b"quietly-file-v6",
        ).derive(self.master(p1, p2))

    def category(self, name):
        ext = Path(name).suffix.lower()
        if ext in {".jpg", ".jpeg", ".png", ".bmp", ".gif", ".webp", ".heic", ".tiff"}:
            return "IMG"
        if ext in {".mp4", ".mkv", ".mov", ".avi", ".wmv", ".webm", ".m4v"}:
            return "VID"
        if ext in {".mp3", ".wav", ".flac", ".aac", ".ogg", ".m4a"}:
            return "AUD"
        if ext in {".txt", ".md", ".log", ".doc", ".docx", ".pdf", ".rtf", ".csv", ".json", ".py"}:
            return "DOC"
        return "BIN"

    # best-effort wipe: overwrite the head and unlink. On SSDs with wear leveling
    # (and on CoW filesystems) this does NOT guarantee the old blocks are gone,
    # so treat it as "mostly gone" rather than secure erase
    def wipe(self, path):
        if not path.exists():
            return
        try:
            if IS_WIN:
                os.chmod(path, stat.S_IWRITE)
            size = path.stat().st_size
            n = min(size, 1024 * 1024)
            if n:
                with open(path, "r+b") as f:
                    f.write(secrets.token_bytes(n))
                    f.flush()
                    os.fsync(f.fileno())
            path.unlink()
        except Exception:
            try:
                path.unlink()
            except Exception:
                pass

    # layout: magic(4) ver(1) algo(1) salt(16) meta_nonce(12) meta_len(4) enc_meta base_nonce(8) chunks
    # ver/algo are cleartext so we can bail on a mismatched build without
    # asking for a password — but they're also bound into the GCM AAD, so
    # tampering with the header breaks the tag instead of silently producing junk
    def _read_header(self, f):
        head = f.read(4)
        if head != self.MAGIC:
            return None                            # not ours — skip quietly
        rest = f.read(2)
        if len(rest) < 2:
            return {"err": "CORRUPT"}
        ver, algo = rest[0], rest[1]
        if ver != self.FORMAT_VERSION:
            return {"err": "UNSUPPORTED_VERSION"}
        if algo != self.ALGO:
            return {"err": "UNSUPPORTED_ALGO"}
        salt = f.read(16)
        if len(salt) < 16:
            return {"err": "CORRUPT"}
        return {"ver": ver, "algo": algo, "salt": salt}

    def _aad_meta(self, hdr):
        return self.MAGIC + bytes([hdr["ver"], hdr["algo"]]) + hdr["salt"]

    def _aad_chunk(self, hdr, i, total):
        return (struct.pack(">QI", i, total)
                + self.MAGIC + bytes([hdr["ver"], hdr["algo"]]) + hdr["salt"])

    def encrypt(self, stream, size, name, rel, dst, p1, p2, on_progress=None):
        salt = secrets.token_bytes(16)
        meta_n = secrets.token_bytes(12)
        base_n = secrets.token_bytes(8)
        hdr = {"ver": self.FORMAT_VERSION, "algo": self.ALGO, "salt": salt}
        key = self.file_key(p1, p2, salt)
        aes = AESGCM(key)

        # force at least one chunk even for 0-byte files so decrypt's loop stays uniform
        chunks = max(1, (size + self.CHUNK - 1) // self.CHUNK)
        meta = json.dumps({
            "n": name, "r": rel, "s": size, "c": chunks,
            "v": self.FORMAT_VERSION, "a": self.ALGO,
        }).encode()
        enc_meta = aes.encrypt(meta_n, meta, self._aad_meta(hdr))

        tmp = dst.with_name(dst.name + ".part")
        try:
            with open(tmp, "wb") as out:
                out.write(self.MAGIC + bytes([self.FORMAT_VERSION, self.ALGO]) + salt + meta_n)
                out.write(struct.pack(">I", len(enc_meta)))
                out.write(enc_meta + base_n)
                for i in range(chunks):
                    data = stream.read(self.CHUNK)
                    nonce = base_n + struct.pack(">I", i)
                    enc = aes.encrypt(nonce, data, self._aad_chunk(hdr, i, chunks))
                    out.write(struct.pack(">I", len(enc)) + enc)
                    if on_progress:
                        on_progress(len(data))
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, dst)
        except Exception:
            tmp.unlink(missing_ok=True)
            raise

    def peek(self, path, p1, p2):
        try:
            with open(path, "rb") as f:
                hdr = self._read_header(f)
                if hdr is None:
                    return None
                if "err" in hdr:
                    return hdr["err"]
                meta_n = f.read(12)
                ln = f.read(4)
                if len(ln) < 4:
                    return "CORRUPT"
                n = struct.unpack(">I", ln)[0]
                if n > 1024 * 1024:                # metadata should never be this fat
                    return "CORRUPT"
                enc = f.read(n)
                if len(enc) < n:
                    return "CORRUPT"
            raw = AESGCM(self.file_key(p1, p2, hdr["salt"])).decrypt(
                meta_n, enc, self._aad_meta(hdr)
            )
            return json.loads(raw.decode())
        except Exception:
            return "AUTH_FAIL"

    def decrypt(self, path, out, p1, p2, on_progress=None):
        with open(path, "rb") as f:
            hdr = self._read_header(f)
            if hdr is None:
                return None, "BAD"
            if "err" in hdr:
                return None, hdr["err"]
            meta_n = f.read(12)
            ln = f.read(4)
            if len(ln) < 4:
                return None, "CORRUPT"
            n = struct.unpack(">I", ln)[0]
            if n > 1024 * 1024:
                return None, "CORRUPT"
            enc_meta = f.read(n)
            base_n = f.read(8)
            if len(base_n) < 8:
                return None, "CORRUPT"
            aes = AESGCM(self.file_key(p1, p2, hdr["salt"]))
            try:
                meta = json.loads(aes.decrypt(meta_n, enc_meta, self._aad_meta(hdr)).decode())
            except Exception:
                return None, "AUTH_FAIL"
            total = meta["c"]
            for i in range(total):
                ln = f.read(4)
                if len(ln) < 4:
                    return None, "CORRUPT"
                c = struct.unpack(">I", ln)[0]
                chunk = f.read(c)
                if len(chunk) < c:
                    return None, "CORRUPT"
                nonce = base_n + struct.pack(">I", i)
                try:
                    data = aes.decrypt(nonce, chunk, self._aad_chunk(hdr, i, total))
                except Exception:
                    return None, "CORRUPT"
                out.write(data)
                if on_progress:
                    on_progress(len(data))
        return meta, "OK"


class Progress(ctk.CTkToplevel):
    def __init__(self, master, title=""):
        super().__init__(master)
        self.title(title or "working")
        w, h = 340, 112
        self.geometry(f"{w}x{h}")
        self.resizable(False, False)
        self.configure(fg_color="#111")
        self.transient(master)
        self.grab_set()
        self.update_idletasks()
        x = master.winfo_rootx() + (master.winfo_width() - w) // 2
        y = master.winfo_rooty() + (master.winfo_height() - h) // 2
        self.geometry(f"+{x}+{y}")

        self.lbl = ctk.CTkLabel(self, text="...", font=FONT, text_color="#888")
        self.lbl.pack(pady=(18, 8))
        self.bar = ctk.CTkProgressBar(self, height=3, progress_color="#5b8def", fg_color="#222")
        self.bar.set(0)
        self.bar.pack(fill="x", padx=22)
        self.protocol("WM_DELETE_WINDOW", lambda: None)

    def set(self, v, text=None):
        self.bar.set(max(0.0, min(1.0, v)))
        if text:
            self.lbl.configure(text=text)
        self.update_idletasks()

    def close(self):
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()


class RawViewer(ctk.CTkToplevel):
    def __init__(self, master, items):
        super().__init__(master)
        self.items = items
        self.idx = 0
        self.title("raw")
        self.geometry("720x520")
        self.configure(fg_color="#0e0e10")
        self.transient(master)

        self.img_label = ctk.CTkLabel(self, text="")
        self.img_label.pack(expand=True, padx=12, pady=(12, 4))

        nav = ctk.CTkFrame(self, fg_color="transparent")
        nav.pack(pady=(0, 12))

        self.prev_btn = ctk.CTkButton(nav, text="<", width=40, height=30, corner_radius=6,
                                      fg_color="#1e1e24", hover_color="#2a2a32", command=self.prev)
        self.prev_btn.pack(side="left", padx=6)

        self.counter = ctk.CTkLabel(nav, text="", font=FONT, text_color="#666")
        self.counter.pack(side="left", padx=10)

        self.next_btn = ctk.CTkButton(nav, text=">", width=40, height=30, corner_radius=6,
                                      fg_color="#1e1e24", hover_color="#2a2a32", command=self.next)
        self.next_btn.pack(side="left", padx=6)

        self.show()

    def show(self):
        name, data = self.items[self.idx]
        self.counter.configure(text=f"{self.idx + 1} / {len(self.items)}")
        try:
            img = ImageOps.exif_transpose(Image.open(io.BytesIO(data)))
            w, h = img.size
            s = min(680 / max(w, 1), 420 / max(h, 1), 1)
            size = (max(1, int(w * s)), max(1, int(h * s)))
            photo = ctk.CTkImage(light_image=img, dark_image=img, size=size)
            self.img_label.configure(image=photo, text="")
            self.img_label.image = photo
            self.title(name)
        except Exception as e:
            self.img_label.configure(image=None, text=str(e))

        self.prev_btn.configure(state="normal" if self.idx > 0 else "disabled")
        self.next_btn.configure(state="normal" if self.idx < len(self.items) - 1 else "disabled")

    def prev(self):
        if self.idx > 0:
            self.idx -= 1
            self.show()

    def next(self):
        if self.idx < len(self.items) - 1:
            self.idx += 1
            self.show()


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.core = Core()
        self.busy = False
        self.prog = None

        ctk.set_appearance_mode("dark")
        self.title("Quietly")
        self.geometry("300x310")
        self.resizable(False, False)
        self.configure(fg_color="#0e0e10")
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        f = ctk.CTkFrame(self, fg_color="transparent")
        f.pack(fill="both", expand=True, padx=20, pady=14)

        self.p1 = ctk.CTkEntry(f, placeholder_text="alpha", show="•", height=36, justify="center",
                               corner_radius=8, border_width=0, fg_color="#1a1a1e", font=FONT)
        self.p1.pack(fill="x", pady=(0, 8))

        self.p2 = ctk.CTkEntry(f, placeholder_text="beta", show="•", height=36, justify="center",
                               corner_radius=8, border_width=0, fg_color="#1a1a1e", font=FONT)
        self.p2.pack(fill="x", pady=(0, 12))

        self.mode = ctk.CTkOptionMenu(
            f, values=["Lock", "Unlock", "Raw"],
            height=34, corner_radius=8, fg_color="#1a1a1e", button_color="#25252c",
            button_hover_color="#2e2e38", font=FONT, dropdown_font=FONT,
            command=self._on_mode_change,
        )
        self.mode.set("Lock")
        self.mode.pack(fill="x", pady=(0, 8))

        self.src = ctk.CTkSegmentedButton(
            f, values=["Files", "Folder"],
            height=32, font=FONT, corner_radius=8,
            fg_color="#1a1a1e", selected_color="#3a5f8a", selected_hover_color="#4a6f9a",
            unselected_color="#1a1a1e", unselected_hover_color="#25252c",
        )
        self.src.set("Folder")
        self.src.pack(fill="x", pady=(0, 12))

        self.btn = ctk.CTkButton(f, text="Go", height=38, corner_radius=9,
                                 fg_color="#3a5f8a", hover_color="#4a6f9a",
                                 font=FONT, command=self.run)
        self.btn.pack(fill="x")

        ctk.CTkLabel(f, text="v1.0", font=(FONT[0], 11), text_color="#333").pack(side="bottom")

    def _on_mode_change(self, mode):
        try:
            self.src.configure(state="disabled" if mode == "Raw" else "normal")
        except Exception:
            pass

    # no strip() — spaces are valid password chars and the user gets what they typed
    def keys(self):
        a, b = self.p1.get(), self.p2.get()
        if a == "" or b == "":
            messagebox.showwarning("", "both keys are required")
            return None, None
        return a, b

    def ignored(self, p):
        return p.name in IGNORED or p.name.startswith("._") or p.name.endswith(".part")

    def run(self):
        if self.busy:
            return
        mode = self.mode.get()
        p1, p2 = self.keys()
        if p1 is None:
            return

        if mode == "Raw":
            self.raw(p1, p2)
            return

        root = None
        if self.src.get() == "Folder":
            folder = filedialog.askdirectory()
            if not folder:
                return
            root = Path(folder)
            files = [p for p in root.rglob("*") if p.is_file() and not self.ignored(p)]
        else:
            paths = filedialog.askopenfilenames()
            if not paths:
                return
            files = [Path(p) for p in paths if Path(p).is_file() and not self.ignored(Path(p))]

        if not files:
            messagebox.showinfo("", "no files")
            return

        self.busy = True
        self.btn.configure(state="disabled")
        self.mode.configure(state="disabled")
        self.src.configure(state="disabled")
        self.prog = Progress(self, mode)
        threading.Thread(target=self.work, args=(mode, files, root, p1, p2), daemon=True).start()

    def work(self, mode, files, root, p1, p2):
        try:
            self._prog_text("deriving key")
            self.core.master(p1, p2)

            # prescan first — if any file fails auth we abort before touching
            # anything, otherwise a wrong password would leave a half-converted tree
            self._prog_text("scanning")
            items = []
            total_bytes = 0

            if mode == "Lock":
                for fp in files:
                    if self.is_vault(fp):
                        continue
                    try:
                        sz = fp.stat().st_size
                    except OSError:
                        continue
                    items.append({"fp": fp, "size": sz})
                    total_bytes += sz
            else:
                for fp in files:
                    meta = self.core.peek(fp, p1, p2)
                    if meta is None:
                        continue                       # not our container
                    if meta == "AUTH_FAIL":
                        self._fail("wrong key")
                        return
                    if isinstance(meta, str):          # CORRUPT / UNSUPPORTED_*
                        self._fail(meta)
                        return
                    sz = meta.get("s", 0)
                    items.append({"fp": fp, "size": sz, "meta": meta})
                    total_bytes += sz

            if not items:
                self._fail("nothing to do")
                return

            tracker = ProgressTracker(total_bytes)
            last_upd = [0.0]

            def on_progress(delta):
                tracker.add(delta)
                now = time.time()
                if now - last_upd[0] < 0.1:            # don't spam the UI thread
                    return
                last_upd[0] = now
                frac = tracker.done / tracker.total
                text = (
                    f"{fmt_bytes(tracker.done)} / {fmt_bytes(tracker.total)}"
                    f" · {fmt_bytes(int(tracker.speed()))}/s"
                    f" · ETA {fmt_eta(tracker.eta())}"
                )
                self.after(0, lambda f=frac, t=text: self._prog_set(f, t))

            self._prog_text("starting")
            ok = 0
            for it in items:
                fp = it["fp"]
                if mode == "Lock":
                    self.lock(fp, root, p1, p2, on_progress)
                    ok += 1
                else:
                    st = self.unlock(fp, root, p1, p2, it["meta"], on_progress)
                    if st == "AUTH_FAIL":
                        self._fail("wrong key")
                        return
                    if st == "OK":
                        ok += 1

            if mode == "Lock" and root:
                self.clean(root)

            self.after(0, lambda: self._prog_set(1.0, f"done · {ok} files"))
            self.after(500, self.done)

        except Exception as e:
            self.after(0, lambda m=str(e)[:44]: self._fail(m))
        finally:
            self.after(0, self._enable_ui)

    def _prog_text(self, text):
        self.after(0, lambda t=text: self._prog_set(0, t))

    def _prog_set(self, frac, text):
        try:
            if self.prog and self.prog.winfo_exists():
                self.prog.set(frac, text)
        except Exception:
            pass

    def _fail(self, msg):
        m = str(msg)[:44]
        self.after(0, lambda: self._prog_set(0, m))
        self.after(900, self.done)

    def _enable_ui(self):
        try:
            self.btn.configure(state="normal")
            self.mode.configure(state="normal")
            if self.mode.get() != "Raw":
                self.src.configure(state="normal")
        except Exception:
            pass
        self.busy = False

    def done(self):
        if self.prog and self.prog.winfo_exists():
            self.prog.close()
        self.prog = None

    def is_vault(self, fp):
        try:
            with open(fp, "rb") as f:
                return f.read(4) == Core.MAGIC
        except Exception:
            return False

    def lock(self, fp, root, p1, p2, on_progress):
        rel = fp.relative_to(root).as_posix() if root else fp.name
        parent = root if root else fp.parent
        while True:
            name = f"{random.choice(self.core.names)}{secrets.token_hex(4)}{random.choice(self.core.exts)}"
            out = parent / name
            if not out.exists():
                break
        with open(fp, "rb") as f:
            self.core.encrypt(f, fp.stat().st_size, fp.name, rel, out, p1, p2, on_progress)
        self.core.wipe(fp)

    def unlock(self, fp, root, p1, p2, meta, on_progress):
        if not isinstance(meta, dict):
            meta = self.core.peek(fp, p1, p2)
            if meta is None:
                return "SKIP"
            if not isinstance(meta, dict):
                return meta

        base = root if root else fp.parent
        rel = meta.get("r", meta["n"])
        dst = (base / rel).resolve()
        try:
            dst.relative_to(base.resolve())             # refuse ../ escapes
        except ValueError:
            dst = base / Path(meta["n"]).name

        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists():
            dst = dst.with_name("Restored_" + dst.name)

        tmp = dst.with_name(dst.name + ".part")
        with open(tmp, "wb") as f:
            _, st = self.core.decrypt(fp, f, p1, p2, on_progress)
        if st != "OK":
            tmp.unlink(missing_ok=True)
            return st
        os.replace(tmp, dst)
        fp.unlink(missing_ok=True)
        return "OK"

    def clean(self, root):
        # drop empty dirs left behind after all files became vault entries
        for p in sorted(root.rglob("*"), reverse=True):
            if p.is_dir():
                try:
                    p.rmdir()
                except Exception:
                    pass

    def raw(self, p1, p2):
        paths = filedialog.askopenfilenames()
        if not paths:
            return
        items = []
        for p in paths:
            fp = Path(p)
            meta = self.core.peek(fp, p1, p2)
            if not isinstance(meta, dict):
                continue
            if meta.get("s", 0) > 80 * 1024 * 1024:     # don't load huge images into RAM
                continue
            if self.core.category(meta["n"]) != "IMG":
                continue
            buf = io.BytesIO()
            _, st = self.core.decrypt(fp, buf, p1, p2)
            if st == "OK":
                items.append((meta["n"], buf.getvalue()))
        if not items:
            messagebox.showinfo("", "no images")
            return
        RawViewer(self, items)


if __name__ == "__main__":
    App().mainloop()