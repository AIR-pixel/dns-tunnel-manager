# -*- coding: utf-8 -*-
"""测试环境准备。

- 隔离 DNS_TUNNEL_MANAGER_CONFIG 到不存在的临时路径，避免用户本地 config.json 污染测试。
- 把 src/ 加进 sys.path。
- 本机没有 tkinter 时（例如部分 Linux CI / 精简 Python），用空模块占位，
  这样仍能导入 tunnel_gui 检查模块级逻辑；GUI 本身只在 Windows 上运行。
"""
import os
import sys
import tempfile
import types

os.environ.setdefault(
    "DNS_TUNNEL_MANAGER_CONFIG",
    os.path.join(tempfile.gettempdir(), "dns_tunnel_manager_test_nonexistent_config.json"),
)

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
