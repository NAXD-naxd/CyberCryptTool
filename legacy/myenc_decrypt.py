#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
myenc_decrypt.py —— .myenc 独立解密器（不依赖本工具，只需要 cryptography）

用途：万一哪天这个 exe 丢了 / 打不开了 / 换电脑了，用它照样能把 .myenc 解开。
     格式完全按工具源码实现，支持 v5（AES-256-GCM / ChaCha20-Poly1305）
     和 v4 老文件（含 Base64 / XOR 混淆）。

用法：
    python myenc_decrypt.py 文件.myenc
    python myenc_decrypt.py 文件.myenc -o 输出路径
    python myenc_decrypt.py 文件.myenc -p 密码          # 不写 -p 会交互式询问
    python myenc_decrypt.py 文件夹.myenc -o 输出文件夹   # 文件夹加密的文件

安装依赖：pip install cryptography

如果想转成 7-Zip / WinRAR 能直接打开的格式，用同目录的 myenc_convert.py。
"""
import argparse
import base64
import getpass
import os
import struct
import sys
import tempfile
import zipfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"MYENC"
V5 = b"\x05"
V4 = b"\x04"

ALGO_AES, ALGO_CHACHA, ALGO_B64, ALGO_XOR = 1, 2, 3, 4
FLAG_ZIP = 0x01

CHUNK_SIZE = 64 * 1024
AEAD_TAG_LEN = 16
ITER_V4 = 480_000
XOR_KEY = b"MYENC_XOR_OBFUSCATION_KEY_v4!!".ljust(32, b"\x00")

MAX_UNCOMPRESSED = 2 * 1024 ** 3
MAX_FILES = 10000


class MyencError(Exception):
    """解密过程中的所有可预期错误"""


def die(msg, code=1):
    print(f"[x] {msg}", file=sys.stderr)
    sys.exit(code)


def read_header(fin):
    magic = fin.read(5)
    if magic != MAGIC:
        raise MyencError("不是 .myenc 文件（开头没有 MYENC 标记）")
    ver = fin.read(1)
    if len(ver) != 1:
        raise MyencError("文件太短，不是有效的加密文件")

    if ver == V5:
        algo, flags = struct.unpack("<BB", fin.read(2))
        it = struct.unpack("<I", fin.read(4))[0]
        salt = fin.read(16)
        total = struct.unpack("<Q", fin.read(8))[0]
        raw = (MAGIC + ver + bytes([algo, flags]) + struct.pack("<I", it)
               + salt + struct.pack("<Q", total))
        return {"ver": 5, "algo": algo, "flags": flags, "it": it,
                "salt": salt, "total": total, "raw": raw}

    if ver == V4:
        algo = struct.unpack("<B", fin.read(1))[0]
        if algo in (ALGO_AES, ALGO_CHACHA):
            salt = fin.read(16)
            total = struct.unpack("<Q", fin.read(8))[0]
            return {"ver": 4, "algo": algo, "flags": 0, "it": ITER_V4,
                    "salt": salt, "total": total, "raw": b""}
        if algo in (ALGO_B64, ALGO_XOR):
            total = struct.unpack("<Q", fin.read(8))[0]
            return {"ver": 4, "algo": algo, "flags": 0, "it": 0,
                    "salt": b"", "total": total, "raw": b""}
        raise MyencError(f"v4 文件里的算法 ID 未知：{algo}")

    raise MyencError(f"不支持的文件版本 v{ver.hex()}（本脚本支持 v4 / v5）")


def derive_key(password, salt, iterations):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32,
                      salt=salt, iterations=iterations).derive(password.encode("utf-8"))


def xor_transform(data, offset):
    n = len(XOR_KEY)
    return bytes(b ^ XOR_KEY[(offset + j) % n] for j, b in enumerate(data))


def decrypt_payload(src, password, out_path, progress=None):
    """解密到 out_path（普通文件），返回 header dict。

    不管载荷是不是 zip，都只负责解出原始字节；要不要再解压由调用方决定。
    """
    with open(src, "rb") as fin:
        h = read_header(fin)
        algo, flags, total = h["algo"], h["flags"], h["total"]
        processed = 0
        idx = 0

        try:
            with open(out_path, "wb") as fout:
                if algo in (ALGO_AES, ALGO_CHACHA):
                    key = derive_key(password, h["salt"], h["it"])
                    cipher = AESGCM(key) if algo == ALGO_AES else ChaCha20Poly1305(key)
                    while True:
                        nonce = fin.read(12)
                        if not nonce:
                            break
                        if len(nonce) != 12:
                            raise MyencError("文件块不完整（末尾被截断）")
                        lb = fin.read(4)
                        if len(lb) != 4:
                            raise MyencError("文件块不完整（末尾被截断）")
                        n = struct.unpack("<I", lb)[0]
                        if n > CHUNK_SIZE + AEAD_TAG_LEN:
                            raise MyencError("块长度异常，文件可能已损坏")
                        ct = fin.read(n)
                        if len(ct) != n:
                            raise MyencError("文件块不完整（末尾被截断）")
                        aad = (h["raw"] if h["ver"] == 5 else b"") + \
                              struct.pack("<QQ", idx, total)
                        try:
                            plain = cipher.decrypt(nonce, ct, aad)
                        except Exception:
                            raise MyencError("认证失败：密码错误、文件损坏，或文件头被改动过")
                        fout.write(plain)
                        processed += len(plain)
                        idx += 1
                        if progress:
                            progress(processed, total)

                elif algo == ALGO_B64:
                    while True:
                        lb = fin.read(4)
                        if not lb:
                            break
                        if len(lb) != 4:
                            raise MyencError("文件块不完整")
                        n = struct.unpack("<I", lb)[0]
                        if n > (CHUNK_SIZE * 4 // 3) + 8:
                            raise MyencError("Base64 块长度异常")
                        data = fin.read(n)
                        try:
                            plain = base64.b64decode(data)
                        except Exception:
                            raise MyencError("Base64 解码失败，文件可能损坏")
                        fout.write(plain)
                        processed += len(plain)
                        if progress:
                            progress(processed, total)

                elif algo == ALGO_XOR:
                    if h["ver"] != 4:
                        raise MyencError("v5 已不支持 XOR 混淆")
                    offset = 0
                    while True:
                        chunk = fin.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        plain = xor_transform(chunk, offset)
                        fout.write(plain)
                        processed += len(plain)
                        offset += len(chunk)
                        if progress:
                            progress(processed, total)
                else:
                    raise MyencError(f"未知算法 ID：{algo}")

            if processed != total:
                raise MyencError(
                    f"文件不完整：头部声明 {total} 字节，实际解出 {processed} 字节"
                    f"（被截断或损坏）")
        except BaseException:
            if os.path.exists(out_path):
                try:
                    os.remove(out_path)
                except OSError:
                    pass
            raise

    return h


def extract_zip_payload(zip_path, out_dir):
    """解压文件夹载荷，带 ZIP Slip / 数量 / 总大小检查；返回条目数"""
    out_real = os.path.realpath(out_dir)
    with zipfile.ZipFile(zip_path, "r") as zf:
        infos = zf.infolist()
        if not infos:
            raise MyencError("压缩包是空的")
        if len(infos) > MAX_FILES:
            raise MyencError("压缩包内文件过多，已中止")
        total = 0
        for z in infos:
            total += z.file_size
            target = os.path.realpath(os.path.join(out_real, z.filename))
            if target != out_real and not target.startswith(out_real + os.sep):
                raise MyencError(f"压缩包路径非法（ZIP Slip）：{z.filename}")
        if total > MAX_UNCOMPRESSED:
            raise MyencError("解压后超过 2GB，疑似 ZIP 炸弹，已中止")

    if os.path.exists(out_dir):
        raise MyencError(f"输出目录已存在：{out_dir}")
    os.makedirs(out_dir, exist_ok=True)
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(out_dir)
    except Exception as e:
        raise MyencError(f"解压失败：{e}")
    return len(infos)


def unique_path(p):
    """同名就加 _1 / _2，和工具本身的行为一致"""
    if not os.path.exists(p):
        return p
    name, ext = os.path.splitext(p)
    i = 1
    while os.path.exists(f"{name}_{i}{ext}"):
        i += 1
    return f"{name}_{i}{ext}"


def decrypt_file(src, password, out=None, progress=None):
    """命令行用：按 .myenc 文件名自动决定输出名，文件夹载荷自动解压"""
    h = read_header(open(src, "rb"))
    base = os.path.splitext(src)[0]
    is_zip = bool(h["flags"] & FLAG_ZIP)

    if is_zip:
        final_dir = out or unique_path(base)
        fd, tmp = tempfile.mkstemp(suffix=".zip", prefix="myenc_out_")
        os.close(fd)
        try:
            decrypt_payload(src, password, tmp, progress)
            n = extract_zip_payload(tmp, final_dir)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
        print(f"[ok] 已解压出 {n} 个条目 -> {final_dir}")
    else:
        if out and os.path.exists(out):
            raise MyencError(f"输出文件已存在：{out}")
        target = out or unique_path(base)
        decrypt_payload(src, password, target, progress)
        print(f"[ok] 解密完成 -> {target}")


_last_pct = [-1]


def _progress(done, total):
    if total <= 0:
        return
    pct = min(done * 100 // total, 99)
    if pct // 5 == _last_pct[0] // 5 and done != total:
        return
    _last_pct[0] = pct
    sys.stderr.write(f"\r    解密中 {pct:3d}%  ({done}/{total} 字节)")
    sys.stderr.flush()


def main():
    ap = argparse.ArgumentParser(
        description="独立解密 .myenc 文件（只需 cryptography）")
    ap.add_argument("src", help="要解密的 .myenc 文件")
    ap.add_argument("-o", "--out", default=None,
                    help="输出文件/文件夹路径（默认：去掉 .myenc 后缀）")
    ap.add_argument("-p", "--password", default=None,
                    help="密码（不填则交互式输入）")
    args = ap.parse_args()

    if not os.path.isfile(args.src):
        die(f"文件不存在：{args.src}")

    pwd = args.password
    if pwd is None:
        pwd = getpass.getpass("密码: ")
    if not pwd:
        die("密码不能为空")

    try:
        decrypt_file(args.src, pwd, args.out, progress=_progress)
    except MyencError as e:
        sys.stderr.write("\n")
        die(str(e))
    except OSError as e:
        sys.stderr.write("\n")
        die(f"读写失败：{e}")
    sys.stderr.write("\n")


if __name__ == "__main__":
    main()
