"""文件加密解密工具（格式 v5）

相对 v4 的改动：
  1. 解密结束后校验总长度，块边界被截断不再被当成「解密成功」
  2. 文件头整体参与 AAD，改任何头部字段都会被识破（算法混淆不再靠运气）
  3. 加密前二次确认密码；加密后回读首块自检，自检通过才允许删源文件
  4. 文件夹改为「打包成临时 zip → 整体 AES-GCM/ChaCha20 加密」，不再用弱 KDF 的 WinZip AES
  5. KDF 迭代次数写进文件头，以后换参数旧文件也能解开
  6. 去掉 XOR 选项（逐字节 Python 异或只有 ~1.6MB/s，且本来就不是加密）
  7. 工作线程不再直接碰控件，统一走 UI 队列
  8. 仍然支持解密 v4 的 .myenc 和旧版加密 zip

格式 v5：
  MAGIC(5) | VERSION(1) | ALGO(1) | FLAGS(1) | ITERATIONS(4,LE) | SALT(16) | TOTAL_SIZE(8,LE)
  之后每块：NONCE(12) | LEN(4,LE) | CIPHERTEXT(LEN)
  AAD = 上面那 36 字节的头部 + IDX(8,LE) + TOTAL_SIZE(8,LE)
  FLAGS bit0 = 载荷是 zip（文件夹加密）
"""

import os
import shutil
import struct
import queue
import base64
import zlib
import hashlib
import zipfile
import tempfile
import threading
import time

import pyzipper
import customtkinter as ctk
from tkinter import filedialog, messagebox
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

ctk.set_appearance_mode("System")
ctk.set_default_color_theme("green")

# ================= 全局常量区 =================
MAGIC_BYTES = b"MYENC"
VERSION = b"\x05"
VERSION_V4 = b"\x04"

ALGO_AES = 1
ALGO_CHACHA = 2
ALGO_B64 = 3
ALGO_XOR = 4          # 仅用于解密旧文件，不再提供加密入口

FLAG_ZIP = 0x01       # 载荷是 zip（文件夹打包后整体加密）

KDF_ITERATIONS = 480_000
KDF_LEN = 32

CHUNK_SIZE = 64 * 1024
AEAD_TAG_LEN = 16
HEADER_FIXED = 5 + 1 + 1 + 1 + 4 + 16 + 8      # 36

MAX_UNCOMPRESSED = 2 * 1024 ** 3
MAX_FILES_COUNT = 10000

# 旧 v4 的 XOR 混淆密钥，只为解密老文件保留
XOR_KEY = b"MYENC_XOR_OBFUSCATION_KEY_v4!!".ljust(32, b"\x00")

# ---- v6：XOR 混淆（新格式，和旧 v4 的 myenc-XOR 不冲突）----
XOR_MAGIC = b"MYX1"      # MAGIC + flags(1) + iterations(4) + salt(16) + 密文
XOR_VER_ITER = 480_000

# 界面上的「算法/模式」-> 实际使用的容器格式
ENCRYPT_FORMATS = {
    "7z (AES-256，标准格式，推荐)": "7z",
    "zip (WinZip AES-256，兼容最好)": "zip",
    "XOR 混淆 (弱，仅防君子)": "xor",
}

# 兼容旧菜单名（老配置/老代码里可能还引用）
ALGO_CHOICES = {
    "AES-256 (标准最安全)": ALGO_AES,
    "ChaCha20 (极速现代)": ALGO_CHACHA,
    "ZIP压缩包加密 (兼容旧版, KDF较弱)": None,
}

# 执行模式（界面上显示的名字）
MODE_AUTO = "智能自动"
MODE_ENCRYPT = "强制加密"
MODE_DECRYPT = "强制解密"
MODE_CONVERT = "转标准格式"
MODE_CHOICES = [MODE_AUTO, MODE_ENCRYPT, MODE_DECRYPT, MODE_CONVERT]

# 转标准格式时的目标格式
FMT_CHOICES = {"7z (推荐)": "7z", "zip": "zip"}
# ==============================================


def _xor_transform(data: bytes, offset: int) -> bytes:
    """旧 v4 的异或混淆（仅解密用）"""
    n = len(XOR_KEY)
    return bytes(b ^ XOR_KEY[(offset + j) % n] for j, b in enumerate(data))


# ---------------- v6：XOR 混淆容器 ----------------
def _xor_keystream(key: bytes, size: int, counter: int) -> bytes:
    """SHA-256 计数器模式生成密钥流"""
    if size <= 0:
        return b""
    blocks = (size + 31) // 32
    buf = bytearray()
    for i in range(counter, counter + blocks):
        buf.extend(hashlib.sha256(key + struct.pack("<Q", i)).digest())
    return bytes(buf[:size])


def xor_encrypt(src, out, password, flags=0, progress=None):
    """XOR 混淆：header + 密文 + CRC32(明文)，用 CRC 检测密码错误"""
    salt = os.urandom(16)
    key = derive_key(password, salt, XOR_VER_ITER)
    header = XOR_MAGIC + bytes([flags]) + struct.pack("<I", XOR_VER_ITER) + salt
    total = os.path.getsize(src)
    crc = 0
    done = 0
    counter = 0
    with open(src, "rb") as fin, open(out, "wb") as fout:
        fout.write(header)
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            ks = _xor_keystream(key, len(chunk), counter)
            fout.write(bytes(a ^ b for a, b in zip(chunk, ks)))
            counter += (len(chunk) + 31) // 32
            crc = zlib.crc32(chunk, crc)
            done += len(chunk)
            if progress:
                progress(done, total)
        fout.write(struct.pack("<I", crc & 0xFFFFFFFF))
    if done != total:
        raise ValueError("加密过程中源文件发生变化，已中止")
    return len(header) + total + 4


def xor_read_header(fin):
    magic = fin.read(4)
    if magic != XOR_MAGIC:
        raise ValueError("不是 XOR 加密文件")
    flags = fin.read(1)[0]
    iters = struct.unpack("<I", fin.read(4))[0]
    salt = fin.read(16)
    return flags, iters, salt


def xor_decrypt(src, out, password, progress=None):
    """返回 flags；密码错（CRC 不符）抛 ValueError，并删掉半成品"""
    try:
        return _xor_decrypt_inner(src, out, password, progress)
    except BaseException:
        try:
            if os.path.exists(out):
                os.remove(out)
        except OSError:
            pass
        raise


def _xor_decrypt_inner(src, out, password, progress=None):
    size = os.path.getsize(src)
    with open(src, "rb") as fin:
        flags, iters, salt = xor_read_header(fin)
        header_len = 25
        payload = size - header_len - 4
        if payload < 0:
            raise ValueError("文件不完整")
        key = derive_key(password, salt, iters)
        crc = 0
        done = 0
        counter = 0
        with open(out, "wb") as fout:
            while done < payload:
                chunk = fin.read(min(CHUNK_SIZE, payload - done))
                if not chunk:
                    break
                ks = _xor_keystream(key, len(chunk), counter)
                plain = bytes(a ^ b for a, b in zip(chunk, ks))
                fout.write(plain)
                counter += (len(chunk) + 31) // 32
                crc = zlib.crc32(plain, crc)
                done += len(chunk)
                if progress:
                    progress(done, payload)
            expect = struct.unpack("<I", fin.read(4))[0]
    if done != payload:
        raise ValueError("文件不完整：密文长度不足")
    if (crc & 0xFFFFFFFF) != expect:
        raise ValueError("密码不对（校验值不符）")
    return flags


def derive_key(password: str, salt: bytes, iterations: int, length: int = KDF_LEN) -> bytes:
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=length, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def build_header(algo: int, flags: int, iterations: int, salt: bytes, total_size: int) -> bytes:
    return (MAGIC_BYTES + VERSION + bytes([algo, flags])
            + struct.pack("<I", iterations) + salt + struct.pack("<Q", total_size))


def read_header(fin):
    """读文件头，返回 dict（raw 是头部的原始字节，用于 AAD）；兼容 v4"""
    magic = fin.read(5)
    if magic != MAGIC_BYTES:
        raise ValueError("不是有效的加密文件")
    ver = fin.read(1)
    if ver == VERSION:
        algo, flags = struct.unpack("<BB", fin.read(2))
        if algo not in (ALGO_AES, ALGO_CHACHA):
            # v5 只写 AEAD；出现别的值说明头部被改过（或文件来自更早的版本）
            raise ValueError("文件头算法标记异常（v5 只支持 AES / ChaCha20）")
        iterations = struct.unpack("<I", fin.read(4))[0]
        salt = fin.read(16)
        total_size = struct.unpack("<Q", fin.read(8))[0]
        if algo not in (ALGO_AES, ALGO_CHACHA, ALGO_B64, ALGO_XOR):
            raise ValueError("未知的加密算法 ID")
        raw = MAGIC_BYTES + ver + bytes([algo, flags]) + struct.pack("<I", iterations) + salt + struct.pack("<Q", total_size)
        return {"version": 5, "algo": algo, "flags": flags, "iterations": iterations,
                "salt": salt, "total_size": total_size, "raw": raw}
    if ver == VERSION_V4:
        algo = struct.unpack("<B", fin.read(1))[0]
        if algo in (ALGO_AES, ALGO_CHACHA):
            salt = fin.read(16)
            total_size = struct.unpack("<Q", fin.read(8))[0]
            return {"version": 4, "algo": algo, "flags": 0, "iterations": 480000,
                    "salt": salt, "total_size": total_size, "raw": b""}
        if algo in (ALGO_B64, ALGO_XOR):
            total_size = struct.unpack("<Q", fin.read(8))[0]
            return {"version": 4, "algo": algo, "flags": 0, "iterations": 0,
                    "salt": b"", "total_size": total_size, "raw": b""}
        raise ValueError("未知的加密算法 ID")
    raise ValueError(f"不支持的版本 (v{ver.hex()})，请使用对应版本的工具")


def make_cipher(algo: int, key: bytes):
    if algo == ALGO_AES:
        return AESGCM(key)
    if algo == ALGO_CHACHA:
        return ChaCha20Poly1305(key)
    raise ValueError("该算法不是 AEAD")


def zip_dir(src_dir: str, zip_path: str):
    """把目录打包成普通 zip（不加密），路径统一用 /"""
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for root, dirs, files in os.walk(src_dir):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            rel_root = os.path.relpath(root, src_dir)
            if rel_root != ".":
                zf.writestr(rel_root.replace(os.sep, "/") + "/", "")
            for name in files:
                full = os.path.join(root, name)
                if os.path.islink(full):
                    continue
                arcname = os.path.relpath(full, src_dir).replace(os.sep, "/")
                zf.write(full, arcname)


def safe_extract(zip_path: str, out_dir: str, log=print):
    """安全解压：ZIP Slip / 数量 / 总大小 都检查，先落到 .part 再改名"""
    out_real = os.path.realpath(out_dir)
    tmp_dir = out_dir + ".part"
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                raise ValueError("压缩包为空")
            if len(infos) > MAX_FILES_COUNT:
                raise ValueError(f"压缩包内文件数量过多 (>{MAX_FILES_COUNT}个)，可能存在风险")

            total = 0
            tmp_real = os.path.realpath(tmp_dir)
            for z in infos:
                total += z.file_size
                # 校验的是「实际解压目标」（tmp_dir），改名后路径一一对应
                target = os.path.realpath(os.path.join(tmp_real, z.filename))
                if target != tmp_real and not target.startswith(tmp_real + os.sep):
                    raise ValueError(f"非法的压缩包路径 (ZIP Slip): {z.filename}")
            if total > MAX_UNCOMPRESSED:
                raise ValueError(f"解压中止：解压后约 {total / 1024**3:.1f}GB，超过 {MAX_UNCOMPRESSED // 1024**3}GB 上限（疑似 ZIP 炸弹）")

            if os.path.isdir(tmp_dir):
                shutil.rmtree(tmp_dir, ignore_errors=True)
            elif os.path.exists(tmp_dir):
                os.remove(tmp_dir)
            os.makedirs(tmp_dir, exist_ok=True)

            log(f"[*] 正在解压到文件夹: {os.path.basename(out_dir)} ...")
            try:
                zf.extractall(tmp_dir)
                os.replace(tmp_dir, out_dir)
            except Exception:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                raise
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def _common_root(names):
    """一堆条目是否都在同一个顶层目录下（例如 folderA/...）"""
    tops = {n.split("/", 1)[0] for n in names if n.strip("/")}
    if len(tops) != 1:
        return None
    top = tops.pop()
    if all(n == top or n.startswith(top + "/") for n in names):
        return top
    return None


def _extract_flat(extract_fn, names, out_dir, log=print):
    """解压到临时目录，再把「唯一的顶层文件夹」搬成 out_dir，避免 folderX/folderX/"""
    root = _common_root(names)
    if root is None:
        extract_fn(out_dir)
        return
    tmp = out_dir + ".tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    os.makedirs(tmp, exist_ok=True)
    try:
        extract_fn(tmp)
        shutil.move(os.path.join(tmp, root), out_dir)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def unique_path(path):
    """同名就加 _1 / _2"""
    if not os.path.exists(path):
        return path
    name, ext = os.path.splitext(path)
    i = 1
    while os.path.exists(f"{name}_{i}{ext}"):
        i += 1
    return f"{name}_{i}{ext}"


# ================= 安全删除相关（删源文件前的几道闸门） =================
def norm_path(path):
    """规范化路径：去掉结尾分隔符，但不会把 'C:\\' 变成 'C:'"""
    absolute = os.path.abspath(path)
    drive, tail = os.path.splitdrive(absolute)
    if tail.strip("\\/") == "":
        return (drive + os.sep) if drive else absolute
    return absolute.rstrip("\\/")


def is_drive_root(path):
    """'C:\\' / 'D:/' 这种整盘路径"""
    drive, tail = os.path.splitdrive(os.path.abspath(path))
    return bool(drive) and tail.strip("\\/") == ""


def is_inside(child, parent):
    """child 是否在 parent 目录内部（不含相等）"""
    try:
        c = os.path.realpath(child)
        p = os.path.realpath(parent)
    except OSError:
        return False
    if c.lower() == p.lower():
        return False
    return c.lower().startswith(p.lower() + os.sep)


def fsync_path(path):
    """把文件内容真正刷到磁盘上；删源文件之前必须先做这一步，否则断电可能两边都没了"""
    try:
        with open(path, "rb") as f:
            os.fsync(f.fileno())
        return True
    except OSError:
        return False


def fsync_tree(root, max_files=2000):
    """解压出来的文件夹：尽力把文件刷盘（数量太多就提前收手，避免卡住）"""
    done = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            if fsync_path(os.path.join(dirpath, name)):
                done += 1
            if done >= max_files:
                return done
    return done


def can_delete_source(src, is_dir, outputs, committed):
    """删源文件前的最后一道闸门，返回 (是否允许, 原因)

    设计原则：任何一项不确定，就**保留源文件**，让用户手动删。
    宁可多留一个文件，也不能把唯一的那份数据删掉。
    """
    if not committed:
        return False, "本次操作没有确认成功，源文件保持不动"
    if not src or not os.path.exists(src):
        return False, "源文件已经不在了"
    if is_drive_root(src):
        return False, "源路径是磁盘根目录，拒绝删除"
    outs = [p for p in (outputs or []) if p]
    if not outs:
        return False, "没有记录到输出文件，拒绝删除"
    for p in outs:
        if not os.path.exists(p):
            return False, "输出不存在：%s" % os.path.basename(p)
        if os.path.isfile(p) and os.path.getsize(p) == 0:
            return False, "输出是空文件：%s" % os.path.basename(p)
        if is_inside(p, src):
            return False, "输出在源文件夹内部，删源会把输出一起删掉"
        if os.path.abspath(p) == os.path.abspath(src):
            return False, "输出路径和源文件相同"
    return True, ""


def decrypt_blocks(fin, h, fout, password, progress=None):
    """把 fin 里剩下的分块解开写进 fout，返回解出的字节数（用于和头部声明的大小比对）"""
    total_size = h["total_size"]
    algo = h["algo"]
    processed = 0
    idx = 0

    if algo in (ALGO_AES, ALGO_CHACHA):
        cipher = make_cipher(algo, derive_key(password, h["salt"], h["iterations"]))
        while True:
            nonce = fin.read(12)
            if not nonce:
                break
            if len(nonce) != 12:
                raise ValueError("文件块不完整")
            len_bytes = fin.read(4)
            if len(len_bytes) != 4:
                raise ValueError("文件块不完整")
            ct_len = struct.unpack("<I", len_bytes)[0]
            if ct_len > CHUNK_SIZE + AEAD_TAG_LEN:
                raise ValueError("chunk 长度异常，文件可能已损坏")
            ct = fin.read(ct_len)
            if len(ct) != ct_len:
                raise ValueError("文件块不完整")

            if h["version"] == 5:
                aad = h["raw"] + struct.pack("<QQ", idx, total_size)
            else:
                aad = struct.pack("<QQ", idx, total_size)

            try:
                plain = cipher.decrypt(nonce, ct, aad)
            except Exception:
                raise ValueError("认证标签校验失败！密码错误、文件损坏或文件头被改动。")
            fout.write(plain)
            processed += len(plain)
            if progress:
                progress(processed, total_size)
            idx += 1

    elif algo == ALGO_B64:
        while True:
            len_bytes = fin.read(4)
            if not len_bytes:
                break
            if len(len_bytes) != 4:
                raise ValueError("文件块不完整")
            enc_len = struct.unpack("<I", len_bytes)[0]
            if enc_len > (CHUNK_SIZE * 4 // 3) + 8:
                raise ValueError("Base64 块长度异常")
            data = fin.read(enc_len)
            plain = base64.b64decode(data)
            fout.write(plain)
            processed += len(plain)
            if progress:
                progress(processed, total_size)

    elif algo == ALGO_XOR:
        if h["version"] != 4:
            raise ValueError("v5 已不再支持 XOR 加密")
        offset = 0
        while True:
            chunk = fin.read(CHUNK_SIZE)
            if not chunk:
                break
            plain = _xor_transform(chunk, offset)
            fout.write(plain)
            processed += len(plain)
            offset += len(chunk)
            if progress:
                progress(processed, total_size)
    else:
        raise ValueError("未知的加密算法 ID")

    return processed


def zip_password_bytes(password):
    """ZIP AES 的密码编码：7-Zip 用的是系统 ANSI 代码页，不是 UTF-8"""
    try:
        return password.encode("mbcs")
    except (LookupError, UnicodeEncodeError):
        return password.encode("utf-8")


def pack_7z(out_path, payload, arcname, is_dir, password, level=5):
    """写标准 7z：AES-256 + LZMA2，文件名也加密（header_encryption）"""
    import lzma
    import py7zr
    filters = [{"id": lzma.FILTER_LZMA2, "preset": level}]
    with py7zr.SevenZipFile(out_path, "w", password=password,
                            header_encryption=bool(password), filters=filters) as z:
        if is_dir:
            z.writeall(payload, arcname)
        else:
            z.write(payload, arcname)


def pack_zip(out_path, payload, arcname, is_dir, password, level=5):
    """写标准 WinZip AES-256 加密 zip"""
    import pyzipper
    comp = zipfile.ZIP_STORED if level == 0 else zipfile.ZIP_DEFLATED
    kw = {"compression": comp}
    if comp == zipfile.ZIP_DEFLATED:
        kw["compresslevel"] = max(1, min(9, level or 6))
    if password:
        kw["encryption"] = pyzipper.WZ_AES
    with pyzipper.AESZipFile(out_path, "w", **kw) as zf:
        if password:
            zf.setpassword(zip_password_bytes(password))
        if is_dir:
            for root, dirs, files in os.walk(payload):
                dirs.sort()
                rel = os.path.relpath(root, payload)
                base = arcname if rel == "." else f"{arcname}/{rel.replace(os.sep, '/')}"
                if rel != ".":
                    zf.writestr(base + "/", b"")
                for name in sorted(files):
                    zf.write(os.path.join(root, name), f"{base}/{name}")
        else:
            zf.write(payload, arcname)


def convert_to_standard(src, password, fmt="7z", out_dir=None, log=print, progress=None):
    """把 .myenc 转成标准加密格式（7z / zip），返回 [(输出路径, 字节数)]

    只解密一次；要两种格式时复用同一份明文。文件夹载荷会自动解包后再打包。
    """
    if fmt not in ("7z", "zip", "both"):
        raise ValueError(f"未知的目标格式: {fmt}")

    with open(src, "rb") as fin:
        h = read_header(fin)
        total_size = h["total_size"]
        base_name = os.path.splitext(os.path.basename(src))[0] or "output"
        is_zip_payload = bool(h["flags"] & FLAG_ZIP)
        target_dir = out_dir or os.path.dirname(os.path.abspath(src))
        os.makedirs(target_dir, exist_ok=True)

        work = tempfile.mkdtemp(prefix="myenc_conv_")
        try:
            raw = os.path.join(work, "payload.bin")
            with open(raw, "wb") as fout:
                processed = decrypt_blocks(fin, h, fout, password, progress)
            if processed != total_size:
                raise ValueError(
                    f"文件不完整：头部声明 {total_size} 字节，实际只解出 {processed} 字节"
                    f"（可能被截断或损坏）")

            if is_zip_payload:
                payload = os.path.join(work, base_name)
                safe_extract(raw, payload, log=log)
                is_dir, arcname = True, base_name
                log("[*] 载荷是文件夹，已解包")
            else:
                payload, is_dir, arcname = raw, False, base_name

            results = []
            for one in (["7z", "zip"] if fmt == "both" else [fmt]):
                out_path = unique_path(os.path.join(target_dir, f"{base_name}.{one}"))
                if one == "7z":
                    pack_7z(out_path, payload, arcname, is_dir, password)
                else:
                    pack_zip(out_path, payload, arcname, is_dir, password)
                results.append((out_path, os.path.getsize(out_path)))
            return results
        finally:
            shutil.rmtree(work, ignore_errors=True)


class PasswordDialog(ctk.CTkToplevel):
    """带掩码的密码确认框（CTkInputDialog 不能遮蔽输入）"""

    def __init__(self, parent, title="确认密码", text="请再次输入密码："):
        super().__init__(parent)
        self.title(title)
        self.geometry("360x170")
        self.resizable(False, False)
        self.result = None
        self.transient(parent)
        self.grab_set()

        ctk.CTkLabel(self, text=text, anchor="w").pack(fill="x", padx=20, pady=(18, 6))
        self.var = ctk.StringVar()
        entry = ctk.CTkEntry(self, textvariable=self.var, show="*", width=300)
        entry.pack(padx=20)
        entry.focus_set()

        row = ctk.CTkFrame(self, fg_color="transparent")
        row.pack(pady=14)
        ctk.CTkButton(row, text="取消", width=90, fg_color="gray", command=self._cancel).pack(side="left", padx=6)
        ctk.CTkButton(row, text="确定", width=90, command=self._ok).pack(side="left", padx=6)

        self.bind("<Return>", lambda e: self._ok())
        self.bind("<Escape>", lambda e: self._cancel())
        self.after(200, lambda: self.grab_set())

    def _ok(self):
        self.result = self.var.get()
        self.destroy()

    def _cancel(self):
        self.result = None
        self.destroy()


class UltimateEncryptorApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("文件加密解密工具 v6.0")
        self.geometry("720x680")
        self.minsize(680, 620)

        self.file_path = ctk.StringVar()
        self.password = ctk.StringVar()
        self.algo_var = ctk.StringVar(value=list(ENCRYPT_FORMATS)[0])
        self.mode_var = ctk.StringVar(value="智能自动")
        self.delete_source = ctk.BooleanVar(value=False)

        self.log_queue = queue.Queue()
        self.ui_queue = queue.Queue()
        self._last_progress_t = 0
        self._reset_timer_id = None
        self._busy = False
        self._last_outputs = []          # 本次任务真正落盘的输出，删源文件要拿它做检查

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(100, self._drain)

    # ---------------- UI ----------------
    def _build_ui(self):
        ctk.CTkLabel(self, text="🛡️ 文件加密解密工具", font=ctk.CTkFont(size=24, weight="bold")
                     ).pack(pady=(15, 4))
        ctk.CTkLabel(self, text="7z / zip 标准加密格式 · AES-256 · 文件与文件夹都支持",
                     text_color="gray", font=ctk.CTkFont(size=12)).pack(pady=(0, 10))

        frame_file = ctk.CTkFrame(self, fg_color="transparent")
        frame_file.pack(fill="x", padx=20, pady=5)
        self.entry_file = ctk.CTkEntry(frame_file, textvariable=self.file_path, width=380,
                                       placeholder_text="请选择文件或文件夹...")
        self.entry_file.pack(side="left", padx=(0, 10))
        ctk.CTkButton(frame_file, text="📁 选文件", width=80, command=self.select_file).pack(side="left", padx=2)
        ctk.CTkButton(frame_file, text="📂 选文件夹", width=80, fg_color="gray",
                      command=self.select_folder).pack(side="left", padx=2)

        frame_settings = ctk.CTkFrame(self, fg_color="transparent")
        frame_settings.pack(fill="x", padx=20, pady=10)

        ctk.CTkLabel(frame_settings, text="密码:").pack(side="left")
        self.entry_pwd = ctk.CTkEntry(frame_settings, textvariable=self.password, width=170,
                                      placeholder_text="输入密码（建议 12 位以上）", show="*")
        self.entry_pwd.pack(side="left", padx=(5, 10))

        self.show_pwd = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(frame_settings, text="显示", width=60, variable=self.show_pwd,
                        command=self._toggle_pwd).pack(side="left", padx=(0, 15))

        ctk.CTkLabel(frame_settings, text="算法/模式:").pack(side="left")
        self.algo_menu = ctk.CTkOptionMenu(
            frame_settings, values=list(ENCRYPT_FORMATS.keys()), variable=self.algo_var,
            width=250, command=self.on_algo_change)
        self.algo_menu.pack(side="left", padx=5)

        frame_options = ctk.CTkFrame(self, fg_color="transparent")
        frame_options.pack(fill="x", padx=20, pady=5)
        ctk.CTkLabel(frame_options, text="执行模式:").pack(side="left")
        ctk.CTkOptionMenu(frame_options, values=list(MODE_CHOICES),
                          variable=self.mode_var, width=118,
                          command=self.on_mode_change).pack(side="left", padx=(5, 10))

        ctk.CTkLabel(frame_options, text="转换目标:").pack(side="left")
        self.target_fmt = ctk.StringVar(value="7z (推荐)")
        self.fmt_menu = ctk.CTkOptionMenu(frame_options, values=list(FMT_CHOICES),
                                          variable=self.target_fmt, width=104,
                                          state="disabled")
        self.fmt_menu.pack(side="left", padx=(5, 16))

        self.chk_delete = ctk.CTkCheckBox(frame_options, text="操作成功后删除源文件",
                                          variable=self.delete_source,
                                          command=self._on_delete_toggle)
        self.chk_delete.pack(side="left")

        self.btn_execute = ctk.CTkButton(self, text="✨ 开始执行", font=ctk.CTkFont(size=16, weight="bold"),
                                         width=300, height=45, command=self.start_task)
        self.btn_execute.pack(pady=10)

        self.progress_bar = ctk.CTkProgressBar(self, width=600)
        self.progress_bar.pack(pady=(0, 10))
        self.progress_bar.set(0)

        self.log_box = ctk.CTkTextbox(self, height=190, font=("Consolas", 12),
                                      text_color="#00FF00", fg_color="#1E1E1E")
        self.log_box.pack(padx=20, pady=(5, 18), fill="both", expand=True)
        self.log("系统就绪。\n"
                 "· 加密默认输出标准格式：7z（AES-256，文件名也加密）或 zip（WinZip AES）\n"
                 "· 7z / zip / xor 都支持文件和文件夹；原来做的 .myenc 仍然能解\n"
                 "· 加密会要求再输一次密码，并做回读自检，通过后才删源文件\n"
                 "· 转标准格式 = 把老的 .myenc 转成 7-Zip / WinRAR 能直接打开的 7z 或 zip\n")

    def _toggle_pwd(self):
        self.entry_pwd.configure(show="" if self.show_pwd.get() else "*")

    def _on_delete_toggle(self):
        """勾选「删除源文件」时再确认一次：这是唯一会动用户数据的选项"""
        if not self.delete_source.get():
            return
        ok = messagebox.askyesno(
            "⚠️ 危险操作确认",
            "开启后，只有【操作成功 + 自检通过】时才会删除源文件。\n\n"
            "但源文件是直接删掉的，不进回收站，也救不回来。\n"
            "密码打错、磁盘异常、误操作都可能让你永久失去数据。\n\n"
            "强烈建议先用一个不重要的文件试一次，确认能解回来再用于重要数据。\n\n"
            "确定要开启吗？")
        if not ok:
            self.delete_source.set(False)
            self.log("[i] 已关闭「删除源文件」，源文件会保留。")

    def _on_close(self):
        if self._busy:
            if not messagebox.askyesno("确认退出", "任务还在进行中，强制退出可能留下不完整的文件。\n确定退出吗？"):
                return
        self.destroy()

    def on_algo_change(self, choice):
        # v5 的加密算法都需要密码（Base64/XOR 已不在菜单里）
        self.entry_pwd.configure(state="normal")

    def on_mode_change(self, choice):
        self.fmt_menu.configure(state="normal" if choice == MODE_CONVERT else "disabled")
        if choice == MODE_CONVERT:
            self.log("[i] 转标准格式：把 .myenc 换成 7-Zip / WinRAR 能直接打开的标准加密包")

    # ---------------- 线程 <-> UI ----------------
    def log(self, msg):
        self.log_queue.put(msg)

    def post(self, fn):
        """工作线程改 UI 只能走这里"""
        self.ui_queue.put(fn)

    def _drain(self):
        while not self.ui_queue.empty():
            try:
                self.ui_queue.get_nowait()()
            except Exception:
                pass
        while not self.log_queue.empty():
            try:
                msg = self.log_queue.get_nowait()
            except Exception:
                break
            self.log_box.insert("end", msg + "\n")
            self.log_box.see("end")
        self.after(100, self._drain)

    def update_progress(self, processed, total):
        if total <= 0:
            return
        now = time.time()
        if now - self._last_progress_t < 0.1:
            return
        self._last_progress_t = now
        val = min(processed / total, 1.0)
        self.post(lambda v=val: self.progress_bar.set(v))

    # ---------------- 选择 ----------------
    def select_file(self):
        path = filedialog.askopenfilename(title="选择文件")
        if path:
            self.file_path.set(path)
            self.log(f"[*] 已选择文件: {os.path.basename(path)}")

    def select_folder(self):
        path = filedialog.askdirectory(title="选择文件夹")
        if path:
            self.file_path.set(path)
            self.log(f"[*] 已选择文件夹: {os.path.basename(path)}（将先打包再加密）")

    # ---------------- 任务入口 ----------------
    def _confirm_password(self, pwd):
        dlg = PasswordDialog(self, "确认密码", "请再次输入密码（防止手滑打错）：")
        self.wait_window(dlg)
        return dlg.result == pwd

    def start_task(self):
        file_path = self.file_path.get()
        pwd = self.password.get()
        algo = self.algo_var.get()
        mode_choice = self.mode_var.get()
        delete_src = self.delete_source.get()

        if not file_path or not os.path.exists(file_path):
            return messagebox.showwarning("提示", "请先选择有效的文件或文件夹！")

        # 规范化路径：去掉结尾的 '\'，否则 "D:\data\" 会算出 "D:\data\.7z"（输出落在源目录里）
        file_path = norm_path(file_path)
        self.file_path.set(file_path)

        if is_drive_root(file_path):
            return messagebox.showwarning(
                "提示", "不能直接对整个磁盘操作。\n请选择具体的文件或文件夹。")

        is_dir = os.path.isdir(file_path)
        fmt = ENCRYPT_FORMATS.get(algo, "7z")
        needs_pwd = True          # 7z / zip / xor 都需要密码

        if is_dir and mode_choice == MODE_DECRYPT:
            return messagebox.showwarning("提示", "文件夹无法直接解密，请选择 .7z / .zip / .xor / .myenc 文件")

        if mode_choice == MODE_CONVERT:
            if is_dir or not file_path.lower().endswith(".myenc"):
                return messagebox.showwarning(
                    "提示", "转标准格式只能处理 .myenc 文件。\n"
                            "（.zip / .7z 本身就是标准格式，不用转）")
            if not pwd:
                return messagebox.showwarning("提示", "解密需要密码！")
            if self._busy:
                return messagebox.showwarning("提示", "还有任务在进行中，请稍候")
            self._busy = True
            self.btn_execute.configure(state="disabled", text="⏳ 处理中...")
            self.progress_bar.set(0)
            if self._reset_timer_id:
                self.after_cancel(self._reset_timer_id)
                self._reset_timer_id = None
            # 目标格式必须在主线程读，工作线程碰 Tk 变量会炸
            fmt = FMT_CHOICES.get(self.target_fmt.get(), "7z")
            threading.Thread(target=self.run_crypto,
                             args=("convert", file_path, pwd, algo, False, is_dir, fmt),
                             daemon=True).start()
            return

        if mode_choice == MODE_DECRYPT and not pwd:
            return messagebox.showwarning("提示", "解密需要密码！")

        if not pwd:
            return messagebox.showwarning("提示", "加密需要密码，密码不能为空！")

        mode = "encrypt"
        if mode_choice == MODE_DECRYPT:
            mode = "decrypt"
        elif mode_choice == MODE_AUTO:
            if not is_dir and file_path.lower().endswith((".zip", ".myenc", ".7z", ".xor")):
                mode = "decrypt"

        if self._busy:
            return messagebox.showwarning("提示", "还有任务在进行中，请稍候")

        # 加密前的安全检查：二次确认 + 强度提示
        if mode == "encrypt" and needs_pwd:
            if len(pwd) < 8:
                self.log("[⚠️] 密码短于 8 位，建议再长一些（口令越长，离线爆破越难）")
            if not self._confirm_password(pwd):
                return messagebox.showwarning("提示", "两次输入的密码不一致，已取消。")

        self._busy = True
        self.btn_execute.configure(state="disabled", text="⏳ 处理中...")
        self.progress_bar.set(0)
        if self._reset_timer_id:
            self.after_cancel(self._reset_timer_id)
            self._reset_timer_id = None

        threading.Thread(target=self.run_crypto,
                         args=(mode, file_path, pwd, algo, delete_src, is_dir),
                         daemon=True).start()

    # ---------------- 主要逻辑（工作线程） ----------------
    def run_crypto(self, mode, file_path, password, algo, delete_src, is_dir,
                   target_fmt="7z"):
        out_path = None
        tmp_zip = None
        committed = False        # 只有「输出已落盘 + 自检通过」才会置 True
        self._last_outputs = []
        try:
            if mode == "convert":
                fmt = target_fmt
                self.log(f"[*] 正在解密并转换成标准 {fmt} 格式（原文件不动）...")
                results = convert_to_standard(
                    file_path, password, fmt, None,
                    log=self.log, progress=self.update_progress)
                for path, size in results:
                    self.log(f"[🎉] 已生成 {os.path.basename(path)}"
                             f"（{size / 1024 / 1024:.2f} MB）")
                self.log("[i] 用 7-Zip / WinRAR 打开，密码就是刚才输入的那个")
                self._last_outputs = [p for p, _s in results]
                self.post(lambda: self.progress_bar.set(1))
                return

            if mode == "encrypt":
                fmt = ENCRYPT_FORMATS.get(algo, "7z")
                base = os.path.basename(file_path.rstrip("\\/")) or "output"

                if fmt == "7z":
                    out_path = self.get_unique_path(file_path + ".7z")
                    self.log("[*] 正在打包并加密成 7z（AES-256 + 加密文件名）...")
                    self.post(lambda: self.progress_bar.configure(mode="indeterminate"))
                    self.post(self.progress_bar.start)
                    # 先写 .part，flush 到磁盘后再改名：中途断电只会剩下 .part，
                    # 不会留下一个"看起来正常、其实是半截"的 7z
                    self._write_atomic(
                        out_path, lambda tmp: pack_7z(tmp, file_path, base, is_dir, password))
                    self.post(self.progress_bar.stop)
                    self.post(lambda: self.progress_bar.configure(mode="determinate"))
                    self._verify_7z(out_path, password)
                    committed = True
                    self._last_outputs = [out_path]
                    self.log(f"[🎉] 加密成功！保存为: {os.path.basename(out_path)}")
                    self.log("[i] 7-Zip / WinRAR 直接打开，密码就是刚才那个")

                elif fmt == "zip":
                    out_path = self.get_unique_path(file_path + ".zip")
                    self.log("[*] 正在打包并加密成 zip（WinZip AES-256）...")
                    self.post(lambda: self.progress_bar.configure(mode="indeterminate"))
                    self.post(self.progress_bar.start)
                    self._write_atomic(
                        out_path, lambda tmp: pack_zip(tmp, file_path, base, is_dir, password))
                    self.post(self.progress_bar.stop)
                    self.post(lambda: self.progress_bar.configure(mode="determinate"))
                    self._verify_zip(out_path, password)
                    committed = True
                    self._last_outputs = [out_path]
                    self.log(f"[🎉] 加密成功！保存为: {os.path.basename(out_path)}")
                    self.log("[i] 7-Zip / WinRAR 直接打开；Windows 自带解压不支持 AES 加密的 zip")

                else:  # xor
                    src_for_xor = file_path
                    if is_dir:
                        self.log("[*] 文件夹：先打包成 zip，再做 XOR 混淆...")
                        self.post(lambda: self.progress_bar.configure(mode="indeterminate"))
                        self.post(self.progress_bar.start)
                        fd, tmp_zip = tempfile.mkstemp(suffix=".zip", prefix="xor_")
                        os.close(fd)
                        zip_dir(file_path, tmp_zip)
                        self.post(self.progress_bar.stop)
                        self.post(lambda: self.progress_bar.configure(mode="determinate"))
                        src_for_xor = tmp_zip
                    out_path = self.get_unique_path(file_path + ".xor")
                    self.log("[!] XOR 是弱混淆（不防篡改），只适合「不想被随手打开」的场合")

                    def _write_xor(tmp, src=src_for_xor):
                        return xor_encrypt(src, tmp, password,
                                           FLAG_ZIP if is_dir else 0, self.update_progress)

                    self._write_atomic(out_path, _write_xor)
                    self._verify_xor(out_path, src_for_xor, password)
                    committed = True
                    self._last_outputs = [out_path]
                    self.log(f"[🎉] XOR 混淆完成！保存为: {os.path.basename(out_path)}"
                             f"（{os.path.getsize(out_path) / 1024 / 1024:.2f} MB）")

            else:  # ---------------- 解密 ----------------
                lower = file_path.lower()
                if lower.endswith(".7z"):
                    self.log("[*] 正在读取 7z 压缩包...")
                    self.post(lambda: self.progress_bar.configure(mode="indeterminate"))
                    self.post(self.progress_bar.start)
                    self._decrypt_7z(file_path, password)
                elif lower.endswith(".zip"):
                    self.log("[*] 正在读取压缩包...")
                    self.post(lambda: self.progress_bar.configure(mode="indeterminate"))
                    self.post(self.progress_bar.start)
                    self._decrypt_zip_auto(file_path, password)
                elif lower.endswith(".xor"):
                    self.log("[*] 正在还原 XOR 混淆文件...")
                    self._decrypt_xor(file_path, password)
                else:
                    self.log("[*] 正在读取加密文件...")
                    self._decrypt_file(file_path, password)
                    self.log("[🎉] 解密成功！")
                # 走到这里说明解压/解密没有抛异常，且输出已经改名到位
                committed = True

            self.post(lambda: self.progress_bar.set(1))
            if delete_src:
                self._maybe_delete_source(file_path, is_dir, committed, out_path)

        except Exception as e:
            self.log(f"[❌] 处理失败: {e}")
            # 只在「没通过自检」时清理半成品；已确认成功的输出绝不动
            if out_path and not committed and os.path.exists(out_path) and not os.path.isdir(out_path):
                try:
                    os.remove(out_path)
                except OSError:
                    pass
        finally:
            if tmp_zip and os.path.exists(tmp_zip):
                try:
                    os.remove(tmp_zip)
                except OSError:
                    pass
            self.post(self.progress_bar.stop)
            self.post(lambda: self.progress_bar.configure(mode="determinate"))
            self.post(lambda: setattr(self, "_reset_timer_id", self.after(300, lambda: self.progress_bar.set(0))))
            self._busy = False
            self.post(lambda: self.btn_execute.configure(state="normal", text="✨ 开始执行"))

    # ---------------- 加密 ----------------
    def _verify_7z(self, out_path, password):
        """自检：能带密码列出内容（7z 的文件名也是加密的）"""
        import py7zr
        try:
            with py7zr.SevenZipFile(out_path, "r", password=password) as z:
                names = z.getnames()
        except Exception as e:
            raise ValueError(f"自检失败：打包后打不开（{e}）")
        if not names:
            raise ValueError("自检失败：压缩包里没有内容")
        self.log(f"[✅] 自检通过（包内 {len(names)} 项，密码可解）")

    def _verify_zip(self, out_path, password):
        """自检：读第一个文件的一个字节，确认密码真的能解开"""
        names = []
        with pyzipper.AESZipFile(out_path, "r") as zf:
            zf.setpassword(password.encode("utf-8"))
            names = [n for n in zf.namelist() if not n.endswith("/")]
            if not names:
                raise ValueError("自检失败：压缩包里没有文件")
            with zf.open(names[0]) as fh:
                fh.read(1)
        self.log(f"[✅] 自检通过（包内 {len(names)} 个文件，密码可解）")

    def _verify_xor(self, out_path, src_path, password):
        """自检：用同样的密码解前 64KB，和源文件逐字节比"""
        size = os.path.getsize(out_path)
        payload = size - 25 - 4          # 头 25 字节 + 末尾 CRC 4 字节
        if payload <= 0:
            raise ValueError("自检失败：加密文件不完整")
        with open(out_path, "rb") as f:
            flags, iters, salt = xor_read_header(f)
            key = derive_key(password, salt, iters)
            data = f.read(min(64 * 1024, payload))
        ks = _xor_keystream(key, len(data), 0)
        plain = bytes(a ^ b for a, b in zip(data, ks))
        with open(src_path, "rb") as f:
            expect = f.read(len(plain))
        if plain != expect:
            raise ValueError("自检失败：回读内容不一致")
        self.log("[✅] 自检通过（能解开，内容一致）")

    def _encrypt_file(self, src, out, password, algo_id, flags):
        if algo_id not in (ALGO_AES, ALGO_CHACHA):
            raise ValueError("v5 只支持 AES / ChaCha20 加密")
        total_size = os.path.getsize(src)
        salt = os.urandom(16)
        iterations = KDF_ITERATIONS
        header = build_header(algo_id, flags, iterations, salt, total_size)

        self.log(f"[*] 正在加密 {os.path.basename(src)}（{total_size/1024/1024:.1f} MB）...")
        cipher = make_cipher(algo_id, derive_key(password, salt, iterations))

        processed = 0
        idx = 0
        with open(src, "rb") as fin, open(out, "wb") as fout:
            fout.write(header)
            while True:
                chunk = fin.read(CHUNK_SIZE)
                if not chunk:
                    break
                nonce = os.urandom(12)
                aad = header + struct.pack("<QQ", idx, total_size)
                ct = cipher.encrypt(nonce, chunk, aad)
                fout.write(nonce)
                fout.write(struct.pack("<I", len(ct)))
                fout.write(ct)

                processed += len(chunk)
                self.update_progress(processed, total_size)
                idx += 1

        if processed != total_size:
            raise ValueError("加密过程中源文件发生变化，已中止")

    def _verify_output(self, out_path, src_path, password):
        """回读加密文件的第一块，确认能解开且内容一致；失败则整体作废"""
        total = os.path.getsize(src_path)
        if total == 0:
            return
        with open(out_path, "rb") as fin:
            h = read_header(fin)
            if h["algo"] not in (ALGO_AES, ALGO_CHACHA):
                return
            key = derive_key(password, h["salt"], h["iterations"])
            cipher = make_cipher(h["algo"], key)
            nonce = fin.read(12)
            if len(nonce) != 12:
                raise ValueError("加密自检失败：文件头异常")
            ct_len = struct.unpack("<I", fin.read(4))[0]
            ct = fin.read(ct_len)
            aad = h["raw"] + struct.pack("<QQ", 0, h["total_size"])
            plain = cipher.decrypt(nonce, ct, aad)

        with open(src_path, "rb") as f:
            expect = f.read(len(plain))
        if plain != expect:
            raise ValueError("加密自检失败：回读内容与原文件不一致")
        self.log("[✅] 自检通过（能解开，内容一致）")

    # ---------------- 解密 ----------------
    def _decrypt_file(self, file_path, password):
        with open(file_path, "rb") as fin:
            h = read_header(fin)
            total_size = h["total_size"]
            base_name = os.path.splitext(file_path)[0]
            is_zip_payload = bool(h["flags"] & FLAG_ZIP)

            if is_zip_payload:
                fd, tmp_zip = tempfile.mkstemp(suffix=".zip", prefix="myenc_out_")
                os.close(fd)
                target = tmp_zip
            else:
                target = self.get_unique_path(base_name)
                tmp_zip = None

            processed = 0
            try:
                with open(target, "wb") as fout:
                    processed = decrypt_blocks(fin, h, fout, password,
                                               self.update_progress)

                # ---- 关键修复：块边界被截断时，这里必须报错 ----
                if processed != total_size:
                    raise ValueError(
                        f"文件不完整：头部声明 {total_size} 字节，实际只解出 {processed} 字节"
                        f"（可能被截断或损坏）")

                if is_zip_payload:
                    out_dir = self.get_unique_path(base_name)
                    self.log("[*] 载荷是文件夹，正在解压...")
                    safe_extract(target, out_dir, log=self.log)
                    fsync_tree(out_dir)
                    self._last_outputs.append(out_dir)
                    self.log(f"[🎉] 已解压到: {os.path.basename(out_dir)}")
                else:
                    fsync_path(target)
                    self._last_outputs.append(target)
                    self.log(f"[🎉] 解密成功！保存为: {os.path.basename(target)}")

            except Exception:
                if os.path.exists(target):
                    try:
                        os.remove(target)
                    except OSError:
                        pass
                raise
            finally:
                if tmp_zip and os.path.exists(tmp_zip):
                    try:
                        os.remove(tmp_zip)
                    except OSError:
                        pass

    def _decrypt_zip(self, zip_path, out_dir, password):
        """旧版加密 zip（WinZip AES）"""
        try:
            with pyzipper.AESZipFile(zip_path, "r") as zf:
                zf.setpassword(password.encode("utf-8"))
                infos = zf.infolist()
                if not infos:
                    raise ValueError("压缩包为空")
                if len(infos) > MAX_FILES_COUNT:
                    raise ValueError(f"压缩包内文件数量过多 (>{MAX_FILES_COUNT}个)，可能存在风险")

                tmp_dir = out_dir + ".part"
                tmp_real = os.path.realpath(tmp_dir)
                total = 0
                for z in infos:
                    total += z.file_size
                    target = os.path.realpath(os.path.join(tmp_real, z.filename))
                    if target != tmp_real and not target.startswith(tmp_real + os.sep):
                        raise ValueError(f"非法的压缩包路径 (ZIP Slip): {z.filename}")
                if total > MAX_UNCOMPRESSED:
                    raise ValueError(f"解压中止：解压后约 {total/1024**3:.1f}GB，超过上限（疑似 ZIP 炸弹）")

                if os.path.isdir(tmp_dir):
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                elif os.path.exists(tmp_dir):
                    os.remove(tmp_dir)
                os.makedirs(tmp_dir, exist_ok=True)

                self.log(f"[*] 正在解压到文件夹: {os.path.basename(out_dir)} ...")
                try:
                    zf.extractall(tmp_dir)
                    os.replace(tmp_dir, out_dir)
                except Exception as e:
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    raise ValueError(f"{e}（密码错误或文件损坏）")
        finally:
            shutil.rmtree(out_dir + ".part", ignore_errors=True)

    def _decrypt_zip_auto(self, zip_path, password):
        """自动判断：包里只有一个文件就解到旁边，否则解成一个文件夹"""
        with pyzipper.AESZipFile(zip_path, "r") as zf:
            zf.setpassword(password.encode("utf-8"))
            names = [n for n in zf.namelist() if not n.endswith("/")]

        parent = os.path.dirname(zip_path)
        if len(names) == 1 and "/" not in names[0]:
            target = self.get_unique_path(os.path.join(parent, names[0]))
            tmp_dir = target + ".part"
            try:
                with pyzipper.AESZipFile(zip_path, "r") as zf:
                    zf.setpassword(password.encode("utf-8"))
                    shutil.rmtree(tmp_dir, ignore_errors=True)
                    os.makedirs(tmp_dir, exist_ok=True)
                    zf.extractall(tmp_dir)
                os.replace(os.path.join(tmp_dir, names[0]), target)
            except Exception as e:
                raise ValueError(f"{e}（密码错误或文件损坏）")
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            fsync_path(target)
            self._last_outputs.append(target)
            self.log(f"[🎉] 解密成功！保存为: {os.path.basename(target)}")
            return

        base_name = os.path.splitext(os.path.basename(zip_path))[0]
        out_dir = self.get_unique_path(os.path.join(parent, base_name))

        def do_extract(dest):
            with pyzipper.AESZipFile(zip_path, "r") as zf:
                zf.setpassword(password.encode("utf-8"))
                zf.extractall(dest)

        try:
            _extract_flat(do_extract, names, out_dir, log=self.log)
        except Exception as e:
            shutil.rmtree(out_dir, ignore_errors=True)
            raise ValueError(f"{e}（密码错误或文件损坏）")
        fsync_tree(out_dir)
        self._last_outputs.append(out_dir)
        self.log(f"[🎉] 解压成功！文件已放入: {os.path.basename(out_dir)}")

    def _decrypt_7z(self, path, password):
        """7z：文件名也加密，密码不对连名单都读不出来"""
        import py7zr
        try:
            with py7zr.SevenZipFile(path, "r", password=password) as z:
                names = z.getnames()
        except Exception as e:
            raise ValueError("密码错误或文件损坏（7z 文件名也加密，密码不对连目录都读不出来）")

        files = [n for n in names if not n.endswith("/")]
        parent = os.path.dirname(path)
        if len(files) == 1 and "/" not in files[0]:
            target = self.get_unique_path(os.path.join(parent, files[0]))
            tmp_dir = target + ".part"
            try:
                shutil.rmtree(tmp_dir, ignore_errors=True)
                os.makedirs(tmp_dir, exist_ok=True)
                with py7zr.SevenZipFile(path, "r", password=password) as z:
                    z.extract(path=tmp_dir, targets=[files[0]])
                os.replace(os.path.join(tmp_dir, files[0]), target)
            except Exception as e:
                raise ValueError(f"{e}（密码错误或文件损坏）")
            finally:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            fsync_path(target)
            self._last_outputs.append(target)
            self.log(f"[🎉] 解密成功！保存为: {os.path.basename(target)}")
            return

        base_name = os.path.splitext(os.path.basename(path))[0]
        out_dir = self.get_unique_path(os.path.join(parent, base_name))

        def do_extract(dest):
            with py7zr.SevenZipFile(path, "r", password=password) as z:
                z.extractall(path=dest)

        try:
            _extract_flat(do_extract, names, out_dir, log=self.log)
        except Exception as e:
            shutil.rmtree(out_dir, ignore_errors=True)
            raise ValueError(f"{e}（密码错误或文件损坏）")
        fsync_tree(out_dir)
        self._last_outputs.append(out_dir)
        self.log(f"[🎉] 解压成功！文件已放入: {os.path.basename(out_dir)}")

    def _decrypt_xor(self, path, password):
        base = os.path.splitext(path)[0]
        fd, tmp = tempfile.mkstemp(prefix="xor_out_")
        os.close(fd)
        try:
            flags = xor_decrypt(path, tmp, password, self.update_progress)
            if flags & FLAG_ZIP:
                out_dir = self.get_unique_path(base)
                self.log("[*] 载荷是文件夹，正在解压...")
                safe_extract(tmp, out_dir, log=self.log)
                fsync_tree(out_dir)
                self._last_outputs.append(out_dir)
                self.log(f"[🎉] 已解压到: {os.path.basename(out_dir)}")
            else:
                target = self.get_unique_path(base)
                shutil.move(tmp, target)
                fsync_path(target)
                self._last_outputs.append(target)
                self.log(f"[🎉] 解密成功！保存为: {os.path.basename(target)}")
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass

    def _write_atomic(self, final_path, writer):
        """先写 <最终名>.part → flush 到磁盘 → 改名为最终文件。

        这样任何中途失败（异常、强退、断电）都只会留下一个明显是临时的 .part，
        不会出现"名字正常、内容半截"的加密包——那种才是真正会骗人的。
        """
        part = final_path + ".part"
        try:
            writer(part)
            fsync_path(part)              # 断电前先把数据真正落到盘上
            os.replace(part, final_path)  # 同盘改名是原子的
        finally:
            if os.path.exists(part):
                try:
                    os.remove(part)
                except OSError:
                    pass

    def _maybe_delete_source(self, src, is_dir, committed, out_path):
        """所有前置检查都通过，才真正去删源文件"""
        outputs = [out_path] if out_path else list(self._last_outputs)
        allowed, reason = can_delete_source(src, is_dir, outputs, committed)
        if not allowed:
            self.log(f"[⚠️] 未删除源文件：{reason}")
            if not committed:
                self.log("[i] 源文件原样保留，请自行确认结果后再决定是否删除。")
            return
        self._try_delete_source(src, is_dir)

    # ---------------- 杂项 ----------------
    def get_unique_path(self, base_path):
        if not os.path.exists(base_path):
            return base_path
        name, ext = os.path.splitext(base_path)
        counter = 1
        while os.path.exists(f"{name}_{counter}{ext}"):
            counter += 1
        return f"{name}_{counter}{ext}"

    def _try_delete_source(self, file_path, is_dir):
        # 再拦一道：盘符根目录无论如何不删（rmtree('D:\\') 是不可挽回的）
        if is_drive_root(file_path):
            self.log("[⚠️] 源路径是磁盘根目录，已拒绝删除")
            return
        try:
            if is_dir and os.path.isdir(file_path):
                shutil.rmtree(file_path)
            else:
                os.remove(file_path)
            self.log("[🗑️] 已删除源文件（输出已落盘且自检通过）")
        except OSError as e:
            self.log(f"[⚠️] 删除源文件失败: {e}（请手动清理）")


if __name__ == "__main__":
    app = UltimateEncryptorApp()
    app.mainloop()
