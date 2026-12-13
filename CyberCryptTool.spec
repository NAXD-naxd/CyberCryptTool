# -*- mode: python ; coding: utf-8 -*-
# 构建：python -m PyInstaller CyberCryptTool.spec --noconfirm --clean
#
# 相对 PyInstaller 自动生成版本的改动：
#   1. customtkinter 的数据文件用 collect_data_files 收集，不写死任何本机路径
#   2. 显式排除 numpy —— setuptools 的 hook 写死了 hiddenimports += ['numpy']，
#      不排会白带 20 MB OpenBLAS DLL
#   3. upx=False —— 省不了多少体积，反而更容易被杀软误报
#   4. 补上版本信息资源，文件属性页不再是空白
#   5. py7zr 的后端是动态导入，PyInstaller 抓不全，必须在这里手动补 hiddenimports，
#      漏了会在运行时 ModuleNotFoundError（不是构建时报错，所以特别隐蔽）
#   6. 产物用英文名 CyberCryptTool.exe（GitHub Release 会丢弃非 ASCII 的资源名）

from PyInstaller.utils.hooks import collect_data_files

a = Analysis(
    ['AESEncryptor.py'],
    pathex=[],
    binaries=[],
    datas=collect_data_files('customtkinter'),
    hiddenimports=[
        'cryptography', 'pyzipper',
        'py7zr', 'py7zr.compressor', 'py7zr.io', 'py7zr.properties',
        'Cryptodome', 'Cryptodome.Cipher.AES', 'Cryptodome.Random',
        # 注意：py7zr 依赖的这些包，**导入名和 pip 包名不一样**
        #   pip 名 pybcj       → import bcj
        #   pip 名 pyppmd      → import pyppmd
        #   pip 名 inflate64   → import inflate64
        # 写成 'pybcj' 是无效的（PyInstaller 只会静静跳过，然后运行时报 ModuleNotFoundError）
        'bcj', 'pyppmd', 'inflate64', 'multivolumefile', 'texttable', 'psutil',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['numpy', 'setuptools', 'pkg_resources', 'pytest', 'pip', 'PIL.ImageQt'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='CyberCryptTool',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=['favicon.ico'],
    version='version_info.txt',
)
