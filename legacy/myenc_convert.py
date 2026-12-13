#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
myenc_convert.py —— 把 .myenc 转成「别的软件也能打开」的标准加密格式

输出两种标准格式，7-Zip / WinRAR / p7zip 都直接认：
    7z  —— AES-256 + LZMA2，并且加密文件名（推荐）
    zip —— WinZip AES-256（兼容性最好，老版本 WinRAR 也认）

用法：
    python myenc_convert.py                            # 双击/无参数 = 弹出选择框
    python myenc_convert.py 文件.myenc
    python myenc_convert.py 文件.myenc -o D:\\输出目录 --to 7z
    python myenc_convert.py C:\\某个目录 -o D:\\输出目录          # 目录里所有 .myenc
    python myenc_convert.py a.myenc b.myenc -p 密码 --to both

依赖：pip install cryptography py7zr pyzipper
"""
import argparse
import getpass
import lzma
import os
import shutil
import sys
import tempfile
import zipfile

import myenc_decrypt as D

try:
    import py7zr
except ImportError:  # pragma: no cover
    py7zr = None
try:
    import pyzipper
except ImportError:  # pragma: no cover
    pyzipper = None


def collect_inputs(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for name in sorted(files):
                    if name.lower().endswith(".myenc"):
                        out.append(os.path.join(root, name))
        elif os.path.isfile(p):
            out.append(p)
        else:
            raise D.MyencError(f"路径不存在：{p}")
    if not out:
        raise D.MyencError("没有找到任何 .myenc 文件")
    return out


def add_dir_to_7z(z, root_dir, arc_root):
    """把目录整棵写进 7z，保留相对路径"""
    z.writeall(root_dir, arc_root)


def add_dir_to_zip(zf, root_dir, arc_root):
    for root, dirs, files in os.walk(root_dir):
        dirs.sort()
        rel = os.path.relpath(root, root_dir)
        base = arc_root if rel == "." else f"{arc_root}/{rel.replace(os.sep, '/')}"
        if rel != ".":
            zf.writestr(base + "/", b"")
        for name in sorted(files):
            full = os.path.join(root, name)
            zf.write(full, f"{base}/{name}")


def make_7z(out_path, payload, arcname, is_dir, password, level):
    if py7zr is None:
        raise D.MyencError("缺少 py7zr：pip install py7zr")
    filters = [{"id": lzma.FILTER_LZMA2, "preset": level}]
    with py7zr.SevenZipFile(out_path, "w", password=password,
                            header_encryption=bool(password),
                            filters=filters) as z:
        if is_dir:
            add_dir_to_7z(z, payload, arcname)
        else:
            z.write(payload, arcname)


def zip_password_bytes(password, enc="mbcs"):
    """ZIP AES 的密码编码各家不统一：7-Zip 用系统 ANSI 代码页，部分工具用 UTF-8"""
    try:
        return password.encode(enc)
    except (LookupError, UnicodeEncodeError):
        return password.encode("utf-8")


def make_zip(out_path, payload, arcname, is_dir, password, level, zip_enc="mbcs"):
    if pyzipper is None:
        raise D.MyencError("缺少 pyzipper：pip install pyzipper")
    comp = zipfile.ZIP_STORED if level == 0 else zipfile.ZIP_DEFLATED
    kw = {"compression": comp}
    if comp == zipfile.ZIP_DEFLATED:
        kw["compresslevel"] = max(1, min(9, level or 6))
    if password:
        kw["encryption"] = pyzipper.WZ_AES
    with pyzipper.AESZipFile(out_path, "w", **kw) as zf:
        if password:
            zf.setpassword(zip_password_bytes(password, zip_enc))
        if is_dir:
            add_dir_to_zip(zf, payload, arcname)
        else:
            zf.write(payload, arcname)


def convert_one(src, out_dir, fmt, password, level, zip_enc="mbcs"):
    with open(src, "rb") as f:
        h = D.read_header(f)
    is_zip_payload = bool(h["flags"] & D.FLAG_ZIP)
    stem = os.path.basename(os.path.splitext(src)[0])
    if not stem:
        stem = "output"

    target_dir = out_dir or os.path.dirname(os.path.abspath(src))
    os.makedirs(target_dir, exist_ok=True)

    tmpdir = tempfile.mkdtemp(prefix="myenc_conv_")
    try:
        raw = os.path.join(tmpdir, "payload.bin")
        D.decrypt_payload(src, password, raw)

        if is_zip_payload:
            payload = os.path.join(tmpdir, stem)
            D.extract_zip_payload(raw, payload)
            is_dir = True
            arcname = stem
        else:
            payload = raw
            is_dir = False
            arcname = stem

        results = []
        for one_fmt in (["7z", "zip"] if fmt == "both" else [fmt]):
            out_path = D.unique_path(os.path.join(target_dir, f"{stem}.{one_fmt}"))
            if one_fmt == "7z":
                make_7z(out_path, payload, arcname, is_dir, password, level)
            else:
                make_zip(out_path, payload, arcname, is_dir, password, level, zip_enc)
            size = os.path.getsize(out_path)
            results.append((out_path, size))
        return results
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{n:.0f} B"
        n /= 1024


def gui_mode():
    """双击运行（不带参数）时的图形界面：选文件 -> 输密码 -> 选格式 -> 转换"""
    import tkinter as tk
    from tkinter import filedialog, messagebox, simpledialog

    root = tk.Tk()
    root.withdraw()
    root.attributes("-topmost", True)

    paths = filedialog.askopenfilenames(
        title="选择要转换的 .myenc 文件（可多选）",
        filetypes=[("加密文件", "*.myenc"), ("所有文件", "*.*")])
    if not paths:
        return 0

    pwd = simpledialog.askstring(
        "密码", f"解密密码（共 {len(paths)} 个文件）:", show="*", parent=root)
    if not pwd:
        return 0

    use_7z = messagebox.askyesno(
        "输出格式",
        "输出成 .7z（AES-256，文件名也加密，推荐）？\n\n"
        "点「是」→ .7z，7-Zip 直接打开\n"
        "点「否」→ .zip，WinRAR / 7-Zip 都能打开",
        parent=root)
    fmt = "7z" if use_7z else "zip"

    out_dir = filedialog.askdirectory(
        title="选择输出目录（点取消 = 和原文件放一起）", parent=root) or None

    lines, ok, fail = [], 0, 0
    for src in paths:
        try:
            results = convert_one(src, out_dir, fmt, pwd, 5)
            for path, size in results:
                lines.append(f"✔ {os.path.basename(path)}  ({human(size)})")
            ok += 1
        except (D.MyencError, OSError) as e:
            lines.append(f"✘ {os.path.basename(src)}：{e}")
            fail += 1

    messagebox.showinfo(
        "转换结果",
        "\n".join(lines) + f"\n\n成功 {ok} 个，失败 {fail} 个",
        parent=root)
    return 0 if fail == 0 else 1


def main():
    ap = argparse.ArgumentParser(
        description=".myenc -> 标准加密格式（7z / zip），7-Zip、WinRAR 可直接打开")
    ap.add_argument("inputs", nargs="+", help=".myenc 文件，或包含它们的目录")
    ap.add_argument("-o", "--out-dir", default=None,
                    help="输出目录（默认：和源文件同目录）")
    ap.add_argument("--to", default="7z", choices=["7z", "zip", "both"],
                    help="目标格式，默认 7z")
    ap.add_argument("-p", "--password", default=None,
                    help="解密密码（不填则交互式输入）")
    ap.add_argument("--level", type=int, default=5,
                    help="压缩级别 0-9，默认 5（0=不压缩）")
    ap.add_argument("--zip-enc", default="mbcs", choices=["mbcs", "utf8"],
                    help="zip 密码的编码方式，默认 mbcs（跟随系统代码页，7-Zip 认这个）")
    args = ap.parse_args()

    try:
        files = collect_inputs(args.inputs)
    except D.MyencError as e:
        D.die(str(e))

    pwd = args.password
    if pwd is None:
        pwd = getpass.getpass(f"解密密码（共 {len(files)} 个文件）: ")
    if not pwd:
        D.die("密码不能为空")

    if args.to in ("zip", "both") and not pwd.isascii():
        print("[!] 密码含非 ASCII 字符：zip 的密码编码各家实现不统一"
              "（7-Zip 用系统代码页，部分工具用 UTF-8），换到别的解压软件可能提示密码错误。"
              "要跨工具稳妥，zip 请用纯英文密码；7z 没这个问题。")

    ok, fail = 0, 0
    for i, src in enumerate(files, 1):
        name = os.path.basename(src)
        print(f"\n[{i}/{len(files)}] {name}")
        try:
            results = convert_one(src, args.out_dir, args.to, pwd, args.level,
                                  args.zip_enc)
        except D.MyencError as e:
            print(f"  [x] {e}")
            fail += 1
            continue
        except OSError as e:
            print(f"  [x] 读写失败：{e}")
            fail += 1
            continue
        for path, size in results:
            print(f"  [ok] {os.path.basename(path)}  ({human(size)})")
        ok += 1

    print(f"\n=== 完成：成功 {ok} 个，失败 {fail} 个 ===")
    if ok:
        print("提示：7-Zip / WinRAR 打开时输入同一个密码即可。")
        if args.to == "7z":
            print("      7z 文件名也是加密的（-mhe），没密码连里面有哪些文件都看不到。")
    return 0 if fail == 0 else 1


if __name__ == "__main__":
    if len(sys.argv) == 1:
        sys.exit(gui_mode())
    sys.exit(main())
