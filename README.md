<p align="center">
  <img src="https://img.shields.io/badge/%E2%9A%A0%EF%B8%8F_%E6%95%B0%E6%8D%AE%E5%AE%89%E5%85%A8-%E6%9C%AC%E5%B7%A5%E5%85%B7%E4%BC%9A%E5%88%A0%E9%99%A4%E6%96%87%E4%BB%B6-dc2626?style=for-the-badge&labelColor=7f1d1d" alt="数据安全">
  <img src="https://img.shields.io/badge/%E6%A0%BC%E5%BC%8F-7z%20%2F%20zip%20%E6%A0%87%E5%87%86%E5%8A%A0%E5%AF%86-1e40af?style=for-the-badge" alt="标准格式">
</p>

> ## ⚠️ 数据安全提示 · 使用前必读
>
> **本工具操作涉及文件删除，首次使用请务必用不重要的文件测试。**
>
> **因忘记密码或误操作导致的数据丢失，作者概不负责。**
>
> 「操作成功后删除源文件」是**直接删除，不进回收站，无法撤销**。密码忘了没有任何找回手段——没有后门，也没有备用密钥。请自己做好备份。

# CyberCryptTool · 文件加密解密工具

把文件或文件夹加密成 **7z / zip 标准格式**，用 7-Zip、WinRAR、Bandizip 都能直接打开；也能解密本工具早期版本的 `.myenc` 并转成标准格式。纯 Python + CustomTkinter，打包成单个 exe，双击即用。

[![release](https://img.shields.io/github/v/release/NAXD-naxd/CyberCryptTool?sort=semver&label=release)](https://github.com/NAXD-naxd/CyberCryptTool/releases)
[![license](https://img.shields.io/github/license/NAXD-naxd/CyberCryptTool)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](AESEncryptor.py)
[![platform](https://img.shields.io/badge/platform-Windows-lightgrey)](#)

<p align="center">
  <img src="docs/01-main.png" width="720" alt="主界面">
</p>

## 目录

- [功能](#功能)
- [截图](#截图)
- [快速开始](#快速开始)
- [怎么用](#怎么用)
- [为什么是 7z / zip，而不是自定义格式](#为什么是-7z--zip而不是自定义格式)
- [关于「弱 XOR」的说明](#关于弱-xor的说明)
- [删源文件的安全设计](#删源文件的安全设计)
- [FAQ / 防杀软误报](#faq--防杀软误报)
- [旧版 .myenc 与兼容性](#旧版-myenc-与兼容性)
- [构建与测试](#构建与测试)
- [项目结构](#项目结构)
- [第三方组件](#第三方组件)
- [License](#license)
- [English](#english)

## 功能

| 功能 | 说明 |
|---|---|
| **7z 加密**（默认） | 7z + AES-256 + LZMA2，`header_encryption` 开启，**连文件名一起加密** |
| **zip 加密** | WinZip AES-256，兼容性最好（注意：Windows 自带解压不支持 AES 加密的 zip） |
| **XOR 混淆** | 自定义容器，只防「随手打开」，**不是加密**，见下方专节 |
| **文件夹支持** | 整个目录一次性打包加密，解密自动还原目录结构 |
| **解密** | 7z / zip / xor / 早期 `.myenc` 全支持，自动识别 |
| **转标准格式** | 把旧 `.myenc` 转成 7z / zip，原文件不动 |
| **删除源文件** | 可选，默认关闭；只有自检通过才会删，删前还有 6 道检查 |

## 截图

| 主界面 | 转标准格式 | 加密完成 |
|---|---|---|
| ![](docs/01-main.png) | ![](docs/02-convert.png) | ![](docs/03-result.png) |

## 快速开始

### 方式一：下载 exe

到 [Releases](https://github.com/NAXD-naxd/CyberCryptTool/releases) 下载 `CyberCryptTool.exe`（约 27 MB，不需要装 Python），双击运行。窗口标题是「文件加密解密工具」。

### 方式二：从源码运行

```powershell
python -m pip install customtkinter cryptography py7zr pyzipper
python AESEncryptor.py
```

需要 Python 3.10+。

## 怎么用

**加密一个文件**

1. 选文件（或选文件夹）
2. 输密码（会要求输第二遍，防止手滑）
3. 算法/模式选 `7z`（推荐）或 `zip`
4. 点「开始执行」→ 同目录生成 `文件名.7z`

**解密**

直接把 `.7z` / `.zip` / `.xor` / `.myenc` 丢进来，模式选「智能自动」就会自动判断方向；或者手动选「强制解密」。

**转标准格式**

执行模式选「转标准格式」→ 选一个 `.myenc` → 输密码 → 选目标格式。原 `.myenc` **不会**被删除，转换是「另存一份」。

**删除源文件**

默认不勾。勾上时会先弹一次警告确认；即使勾了，也只有「加密/解密成功 + 自检通过 + 输出确认存在」之后才会真正删。

## 为什么是 7z / zip，而不是自定义格式

早期版本输出 `.myenc`，只有本工具能解——**工具丢了，数据就成砖**。v6 起默认直接产出标准格式，理由很实在：

| 维度 | 7z / zip 标准格式 | 自定义 `.myenc` |
|---|---|---|
| 换台电脑 | 装个 7-Zip 就行 | 必须有这个 exe |
| 工具没了 | 十年后照样能解 | 永久打不开 |
| 密码学实现 | 交给被全世界审过的 7-Zip / WinZip AES | 自己写的，只能自己担保 |
| KDF 强度 | 7z：AES-256 + 强化 KDF；zip：格式所限较弱 | 可调，48 万次 PBKDF2 |

需要注意的是，**zip 的 KDF 是格式本身的短板**（WinZip AES 规定 1000 次），所以：

- 要安全 → 选 **7z**
- 要兼容老软件 → 选 zip，但密码请给足长度

`.myenc` 仍然能解，只是不再是默认输出；`legacy/` 里还留了两个独立脚本（`myenc_decrypt.py` / `myenc_convert.py`），只依赖 `cryptography`，即使这个 exe 丢了也能把老文件救出来。

## 关于「弱 XOR」的说明

菜单里的 `XOR 混淆 (弱，仅防君子)` 是**故意打得这么显眼**的。它的真实强度：

```
MYX1(4) | flags(1) | iterations(4) | salt(16) | 密文 | CRC32(4)
```

- 密钥：PBKDF2-HMAC-SHA256 48 万次（这部分不弱）
- 密钥流：SHA-256 计数器模式，不是「拿密码循环异或」那种玩具
- 末尾 4 字节 CRC32 只是**检错**：密码错了立刻报错，不会给你一个解错的乱码文件

但它**没有认证、不防篡改、不防分析**：改掉任意一段密文，CRC 可能对不上也可能对得上；有心的分析者能看出这是 DIY 容器。所以：

> **XOR 只适合「不想被随手打开」的场合。真正需要保密的内容，请用 7z。**

## 删源文件的安全设计

这是整个工具唯一会**动用户数据**的地方，所以做了六道闸门（v6.0 补强）：

1. **默认关闭**，勾选时弹出警告确认，取消即自动取消勾选
2. **加密要输两次密码**（`PasswordDialog`，带掩码），防手滑
3. **自检通过才算成功**：7z 用密码列目录、zip 读第一个文件、xor 回读 64 KB 逐字节比对，`.myenc` 校验解出的总长度
4. **输出先写 `.part`，`fsync` 刷盘后再原子改名**——中途断电/强退只会留下一个明显是临时的 `.part`，不会出现「名字正常、内容半截」的假货
5. **删前再检查一遍**（`can_delete_source`）：输出必须存在、非空、不在源目录内部、源路径不能是盘符根目录（`rmtree("D:\\")` 是不可挽回的）
6. **任何一项不满足就保留源文件**，并在日志里写清楚为什么没删

源文件本身从头到尾**只读不写**。最坏的情况是：任务中断 → 源文件还在，旁边多一个 `.part`，删掉它重来即可。

想自己验证这套逻辑，`tests/test_crypto.py` 第 7 节专门测了这些闸门（包括「输出落在源目录里」这个真实翻车场景）。

## FAQ / 防杀软误报

<details>
<summary><b>为什么 Windows Defender / 360 会报毒？</b></summary>

三个原因叠加，都是「行为特征」而不是真有恶意代码：

1. **PyInstaller 单文件 exe**——解压自身到临时目录再执行，是恶意软件常见行为
2. **捆绑了加密库**（cryptography / py7zr / pycryptodomex）——高熵代码，容易被判加壳
3. **代码里包含「删除文件」的逻辑**——启发式引擎对 `os.remove` / `shutil.rmtree` 很敏感

**推荐做法（按稳妥程度排序）**：

| 做法 | 说明 |
|---|---|
| **在虚拟机里跑** | 最稳，快照随便造 |
| **加白名单/排除项** | 把 exe 目录加进 Defender 排除 |
| **直接跑源码** | `python AESEncryptor.py`，不涉及新编译的未知 exe |
| **自己构建** | `git clone` 后照 README 打一遍，产物是你自己编译的 |
| **核对哈希** | Release 页面给了 SHA256，对不上就别用 |

</details>

<details>
<summary><b>密码忘了怎么办？</b></summary>

没办法。7z/zip 是标准格式，密码学上是真加密，没有后门也没有后门密钥。任何声称能「破解」的服务基本都是在骗钱或骗数据。

</details>

<details>
<summary><b>加密后的 7z 用 Windows 自带解压打不开？</b></summary>

Windows 资源管理器只认普通 zip，**不认 AES 加密的 zip，也不认 7z**。装 7-Zip / WinRAR / Bandizip 即可。

</details>

<details>
<summary><b>zip 密码里有中文，换个软件就提示密码错误？</b></summary>

WinZip AES 规范说密码按 UTF-8，但 7-Zip 实际按系统 ANSI 代码页（中文 Windows 是 GBK）解 zip 密码。本工具按系统代码页写（`zip_password_bytes`），所以在本机 7-Zip 上没问题，但换个工具可能不认。

**要跨工具稳妥：zip 用纯英文密码，或者直接用 7z**（7z 的密码按 UTF-16 处理，没有这个坑）。

</details>

<details>
<summary><b>能加密整个磁盘 / 系统盘吗？</b></summary>

不能，也不该拿这个工具干这事——它没有全盘加密、没有增量、没有开机预启动认证。全盘加密请用 BitLocker / VeraCrypt。

</details>

<details>
<summary><b>加密大文件会不会很慢？</b></summary>

7z 的瓶颈在 LZMA2 压缩，不是加密。几百 MB 一般是分钟级；想快可以把压缩级别调低（`pack_7z(level=...)`）。

</details>

## 旧版 .myenc 与兼容性

`.myenc` 是本工具 v1–v5 的自定义容器（`MYENC` 魔数 + 分块 AEAD），**只有本工具能解**。v6 仍然完整支持：

| 文件 | v6 能否处理 |
|---|---|
| v5 `.myenc`（AES-256-GCM / ChaCha20-Poly1305） | ✅ 解密 + 转 7z/zip |
| v4 `.myenc`（含 Base64 / XOR 老算法） | ✅ 解密 + 转 7z/zip |
| v4 加密的 `.zip` | ✅ 解密 |
| v6 输出的 7z / zip | 7-Zip / WinRAR 直接打开，不依赖本工具 |

`legacy/myenc_decrypt.py` 和 `legacy/myenc_convert.py` 是独立脚本，只依赖 `cryptography`（转换脚本额外要 `py7zr`、`pyzipper`），可以在没有这个 exe 的机器上救回老文件：

```powershell
python legacy/myenc_decrypt.py 文件.myenc            # 交互式输密码
python legacy/myenc_convert.py 文件.myenc --to 7z    # 转成标准 7z
```

## 构建与测试

```powershell
python -m pip install pyinstaller customtkinter cryptography py7zr pyzipper
python -m PyInstaller CyberCryptTool.spec --noconfirm --clean
# 产物：dist\CyberCryptTool.exe
```

`CyberCryptTool.spec` 的关键点：

- 不写死任何本机路径（customtkinter 的数据文件用 `collect_data_files` 收集）
- `py7zr` 的后端是**动态导入**，PyInstaller 抓不全，必须在 `hiddenimports` 里手动补 `pybcj / pyppmd / inflate64 / brotli / multivolumefile / texttable / Cryptodome`——漏了不会构建报错，而是运行时 `ModuleNotFoundError`
- 排除 `numpy`（`setuptools` 的 hook 会硬塞进来，白占 20 MB）

测试（不需要 GUI，素材当场生成，35 项）：

```powershell
python tests\test_crypto.py
```

覆盖：7z/zip/xor 三种格式的加解密往返、无密码/错密码拒绝、`.myenc`(v5/v4) 转标准格式、截断文件拒绝、以及删源文件的全部安全闸门。

## 项目结构

```
AESEncryptor.py         主程序（单文件，约 1370 行）
CyberCryptTool.spec     PyInstaller 配置（路径无关、含 py7zr 动态后端）
version_info.txt        exe 版本信息资源
favicon.ico             图标（版权见 LICENSE，不在 MIT 范围内）
docs/                   界面截图
tests/test_crypto.py    核心功能 + 安全闸门自测
legacy/                 独立的老文件救援脚本（不依赖本 exe）
.github/workflows/      ci.yml（push 跑测试）+ release.yml（tag 自动发版）
CHANGELOG.md            版本改动记录
```

## 发版流程（CI/CD）

推一个 `v*` 标签，GitHub Actions 会全自动完成：**跑测试 → 打包 → 算 SHA256 → 建/更新 Release → 上传产物**。测试不过就不会发版。

```powershell
git tag -a v6.0.1 -m "v6.0.1"
git push origin v6.0.1
```

工作流定义见 [.github/workflows/release.yml](.github/workflows/release.yml)。产物由 CI 的 Python 3.12 环境构建，和本机用 Python 3.14 构建的体积会有差异（依赖集合不同），功能一致。

## 第三方组件

| 组件 | 用途 | 许可证 |
|---|---|---|
| [CustomTkinter](https://github.com/TomSchimansky/CustomTkinter) | GUI 控件 | MIT |
| [cryptography](https://cryptography.io/) | AES-GCM / ChaCha20 / PBKDF2 | Apache-2.0 / BSD |
| [py7zr](https://github.com/miurahr/py7zr) | 7z + AES-256 打包 | LGPL-2.1 |
| [pyzipper](https://github.com/danifus/pyzipper) | WinZip AES zip | MIT |
| [pycryptodomex](https://www.pycryptodome.org/) | py7zr 的加密后端 | BSD / Public Domain |

## License

代码与文档以 [MIT](LICENSE) 授权，署名 NAXD-naxd。

**图标 `favicon.ico` 不在 MIT 范围内**：它是网络上的二次元头像（《蔚蓝档案》角色 砂狼白子），版权归 NEXON / Yostar 及原画作者。要再分发或商用，请换成你有权使用的图。详见 [LICENSE](LICENSE) 末尾。

---

## English

**CyberCryptTool** encrypts files and folders into **standard 7z (AES-256, encrypted filenames) or WinZip-AES zip**, so you can open them with any 7-Zip / WinRAR fifteen years from now without this tool. It can also decrypt and convert the legacy `.myenc` container. A deliberately weak "XOR obfuscation" mode exists for casual use only.

> ⚠️ **This tool can permanently delete source files** (opt-in, only after a self-check passes). Test with disposable files first. **The author is not liable for any data loss caused by a forgotten password, misuse or disk failure.** There is no password recovery — by design.

Safety design: outputs are written to `.part`, `fsync`ed, then atomically renamed; deletion runs only after six independent checks (including refusing drive roots and outputs inside the source directory). See the "删源文件的安全设计" section above.

MIT licensed (code only; the icon is third-party art).
