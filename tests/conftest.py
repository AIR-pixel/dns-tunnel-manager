# -*- coding: utf-8 -*-
"""测试环境准备。

- 强制覆盖 DNS_TUNNEL_MANAGER_CONFIG 到全新的空临时目录（退出时恢复原环境变量并清理），
  避免开发者本机已设置的环境变量或本地 config.json 污染测试。
- 把 src/ 加进 sys.path。
- 本机没有 tkinter 时（例如部分 Linux CI / 精简 Python），用空模块占位，
  这样仍能导入 tunnel_gui 检查模块级逻辑；GUI 本身只在 Windows 上运行。
"""
import atexit
import os
import shutil
import sys
import tempfile
import types

_ORIG_CFG_ENV = os.environ.get("DNS_TUNNEL_MANAGER_CONFIG")
_TEST_CFG_DIR = tempfile.mkdtemp(prefix="dtm_test_cfg_")
os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = os.path.join(_TEST_CFG_DIR, "nonexistent_config.json")


def _restore_test_env():
    if _ORIG_CFG_ENV is None:
        os.environ.pop("DNS_TUNNEL_MANAGER_CONFIG", None)
    else:
        os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = _ORIG_CFG_ENV
    shutil.rmtree(_TEST_CFG_DIR, ignore_errors=True)


atexit.register(_restore_test_env)

SRC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

try:
    import tkinter  # noqa: F401
except ImportError:
    tk = types.ModuleType("tkinter")
    ttk = types.ModuleType("tkinter.ttk")
    messagebox = types.ModuleType("tkinter.messagebox")
    tk.ttk = ttk
    tk.messagebox = messagebox
    sys.modules.setdefault("tkinter", tk)
    sys.modules.setdefault("tkinter.ttk", ttk)
    sys.modules.setdefault("tkinter.messagebox", messagebox)
