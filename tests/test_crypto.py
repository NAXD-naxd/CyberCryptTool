"""加密/解密核心自测

不依赖 GUI，素材都在临时目录里现造。
用法：python tests\\test_crypto.py
"""

import os
import shutil
import struct
import sys
import tempfile

PROJ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJ)

# CI 的 Windows 控制台默认是 cp1252，直接 print 中文会 UnicodeEncodeError
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import AESEncryptor as M
import py7zr
import pyzipper
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

failures = []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond else "  -> " + str(extra)))
    if not cond:
        failures.append(name)


def expect_error(name, fn, *words):
    """调用应当抛异常，且信息里包含 words 里任意一个词"""
    try:
        fn()
    except Exception as e:
        msg = str(e)
        if not words or any(w in msg for w in words):
            print("  ok   " + name)
            return
        print("  FAIL " + name + "  -> 异常信息不符: " + msg)
        failures.append(name)
        return
    print("  FAIL " + name + "  -> 没有报错")
    failures.append(name)


def make_file(path, size=200 * 1024):
    data = bytes((i * 37 + 11) & 0xFF for i in range(size))
    with open(path, "wb") as f:
        f.write(data)
    return data


def read_file(path):
    with open(path, "rb") as f:
        return f.read()


def write_myenc(path, data, password, version=5, algo=M.ALGO_AES, flags=0):
    """按格式说明造一个 .myenc（v5 或 v4），用来测兼容/转换"""
    salt = os.urandom(16)
    # v4 的文件头里没有迭代次数字段，读取端固定按 480000 次派生，所以必须一致
    iterations = M.KDF_ITERATIONS if version == 4 else 50_000
    total = len(data)
    cipher = M.make_cipher(algo, M.derive_key(password, salt, iterations))
    if version == 5:
        header = M.build_header(algo, flags, iterations, salt, total)
    else:
        header = M.MAGIC_BYTES + M.VERSION_V4 + bytes([algo]) + salt + struct.pack("<Q", total)

    with open(path, "wb") as f:
        f.write(header)
        idx = 0
        for off in range(0, total, M.CHUNK_SIZE):
            chunk = data[off:off + M.CHUNK_SIZE]
            nonce = os.urandom(12)
            aad = header + struct.pack("<QQ", idx, total) if version == 5 \
                else struct.pack("<QQ", idx, total)
            ct = cipher.encrypt(nonce, chunk, aad)
            f.write(nonce + struct.pack("<I", len(ct)) + ct)
            idx += 1
    return path


tmp = tempfile.mkdtemp(prefix="crypto_test_")
try:
    src_dir = os.path.join(tmp, "src")
    os.makedirs(src_dir)
    plain = make_file(os.path.join(src_dir, "data.bin"))
    src = os.path.join(src_dir, "data.bin")

    print("== 1. 7z（AES-256，文件名也加密）==")
    z7 = os.path.join(tmp, "out.7z")
    M.pack_7z(z7, src, "data.bin", False, "correct horse")
    check("7z 文件已生成", os.path.exists(z7) and os.path.getsize(z7) > 0)
    with py7zr.SevenZipFile(z7, "r", password="correct horse") as z:
        check("密码能列出文件", z.getnames() == ["data.bin"], z.getnames())
    expect_error("7z 没有密码读不出目录", lambda: py7zr.SevenZipFile(z7, "r").getnames())
    expect_error("7z 错密码被拒绝",
                 lambda: py7zr.SevenZipFile(z7, "r", password="wrong").getnames())

    out_dir = os.path.join(tmp, "x7")
    with py7zr.SevenZipFile(z7, "r", password="correct horse") as z:
        z.extractall(path=out_dir)
    got = read_file(os.path.join(out_dir, "data.bin"))
    check("7z 解出来内容一致", got == plain, (len(got), len(plain)))

    print("== 2. zip（WinZip AES-256）==")
    zp = os.path.join(tmp, "out.zip")
    M.pack_zip(zp, src, "data.bin", False, "correct horse")
    check("zip 文件已生成", os.path.getsize(zp) > 0)

    def read_zip(pwd):
        with pyzipper.AESZipFile(zp, "r") as zf:
            zf.setpassword(pwd.encode("utf-8"))
            return zf.read("data.bin")

    check("zip 密码正确能读", read_zip("correct horse") == plain)
    expect_error("zip 错密码被拒绝", lambda: read_zip("wrong"), "Bad password", "password")

    print("== 3. XOR 混淆（MYX1 容器）==")
    xo = os.path.join(tmp, "out.xor")
    M.xor_encrypt(src, xo, "correct horse", 0, None)
    check("xor 文件已生成", os.path.getsize(xo) > 0)
    back = os.path.join(tmp, "xor_back.bin")
    flags = M.xor_decrypt(xo, back, "correct horse", None)
    check("xor 往返一致", read_file(back) == plain and flags == 0)
    bad = os.path.join(tmp, "xor_bad.bin")
    expect_error("xor 错密码报校验失败",
                 lambda: M.xor_decrypt(xo, bad, "wrong", None), "密码不对")
    check("错密码不留半成品", not os.path.exists(bad))

    print("== 4. 旧版 .myenc → 标准格式（转换）==")
    v5 = write_myenc(os.path.join(tmp, "v5.myenc"), plain, "pw123456")
    results = M.convert_to_standard(v5, "pw123456", "7z", None, log=lambda *_: None)
    check("转换产出 1 个文件", len(results) == 1, results)
    conv = results[0][0]
    check("转换产物是 7z", conv.endswith(".7z"))
    with py7zr.SevenZipFile(conv, "r", password="pw123456") as z:
        names = z.getnames()
    check("转换后的 7z 能列出内容", names == ["v5"], names)
    with py7zr.SevenZipFile(conv, "r", password="pw123456") as z:
        out_dir2 = os.path.join(tmp, "conv")
        z.extractall(path=out_dir2)
    check("转换后内容一致", read_file(os.path.join(out_dir2, "v5")) == plain)

    results_zip = M.convert_to_standard(v5, "pw123456", "zip", None, log=lambda *_: None)
    with pyzipper.AESZipFile(results_zip[0][0], "r") as zf:
        zf.setpassword(b"pw123456")
        check("转换后的 zip 内容一致", zf.read("v5") == plain)

    expect_error("转换时错密码被拒绝",
                 lambda: M.convert_to_standard(v5, "wrong", "7z", None, log=lambda *_: None),
                 "认证标签校验失败", "密码")

    print("== 5. 更老的 v4 .myenc 也能转 ==")
    v4 = write_myenc(os.path.join(tmp, "v4.myenc"), plain, "pw123456", version=4)
    res4 = M.convert_to_standard(v4, "pw123456", "7z", None, log=lambda *_: None)
    with py7zr.SevenZipFile(res4[0][0], "r", password="pw123456") as z:
        out_dir3 = os.path.join(tmp, "conv4")
        z.extractall(path=out_dir3)
    check("v4 老文件转换后内容一致", read_file(os.path.join(out_dir3, "v4")) == plain)

    print("== 6. 被截断的 .myenc 必须拒绝 ==")
    cut = os.path.join(tmp, "cut.myenc")
    raw = read_file(v5)
    with open(cut, "wb") as f:
        f.write(raw[:len(raw) - M.CHUNK_SIZE])          # 砍掉最后一块
    expect_error("截断文件不报成功",
                 lambda: M.convert_to_standard(cut, "pw123456", "7z", None, log=lambda *_: None),
                 "文件不完整", "文件块不完整", "认证标签")

    print("== 7. 删源文件前的安全闸门 ==")
    check("norm_path 去掉结尾反斜杠", M.norm_path(tmp + "\\") == tmp, M.norm_path(tmp + "\\"))
    check("norm_path 不动盘符根", M.norm_path("D:\\") == "D:\\", M.norm_path("D:\\"))
    check("is_drive_root 认盘符根", M.is_drive_root("D:\\") is True)
    check("is_drive_root 不误判目录", M.is_drive_root(tmp) is False)
    check("is_inside 认子目录", M.is_inside(os.path.join(src_dir, "data.bin"), src_dir) is True)
    check("is_inside 不认兄弟", M.is_inside(os.path.join(tmp, "out.7z"), src_dir) is False)

    out_file = os.path.join(tmp, "ok.7z")
    open(out_file, "wb").write(b"x")
    ok, why = M.can_delete_source(src, False, [out_file], True)
    check("正常情况允许删除", ok, why)
    ok, why = M.can_delete_source(src, False, [out_file], False)
    check("没确认成功就不删", not ok and "没有确认成功" in why, why)
    ok, why = M.can_delete_source("D:\\", True, [out_file], True)
    check("磁盘根目录拒绝删除", not ok and "根目录" in why, why)
    ok, why = M.can_delete_source(src, False, [], True)
    check("没有输出记录拒绝删除", not ok, why)
    ok, why = M.can_delete_source(src, False, [os.path.join(tmp, "nope.7z")], True)
    check("输出不存在拒绝删除", not ok and "输出不存在" in why, why)
    empty = os.path.join(tmp, "empty.7z")
    open(empty, "wb").close()
    ok, why = M.can_delete_source(src, False, [empty], True)
    check("输出是空文件拒绝删除", not ok and "空文件" in why, why)
    # 典型的翻车场景：选文件夹时路径带结尾反斜杠，输出会落进源目录里
    inside_out = os.path.join(src_dir, "data.bin.7z")
    open(inside_out, "wb").write(b"x")
    ok, why = M.can_delete_source(src_dir, True, [inside_out], True)
    check("输出在源目录内拒绝删除", not ok and "内部" in why, why)

    print("== 8. 文件名与路径工具 ==")
    check("unique_path 不覆盖", M.unique_path(out_file).endswith("ok_1.7z"), M.unique_path(out_file))
    check("zip 密码走 ANSI 代码页", isinstance(M.zip_password_bytes("abc"), bytes))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print()
if failures:
    print("FAILED %d: %s" % (len(failures), failures))
    sys.exit(1)
print("ALL PASSED")
