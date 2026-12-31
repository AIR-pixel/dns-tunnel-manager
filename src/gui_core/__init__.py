# -*- coding: utf-8 -*-
"""GUI 核心包。入口是 src/tunnel_gui.py，本包不启动 Tk。

模块分工：
    config.py          读取 config.json，定位外部程序和证书
    resolver_bench.py  给 DNS 解析器测速并排序
    tunnel.py          启动、停止、重建多条隧道及其子进程
    probes.py          检查端口、SOCKS5 和真实出网是否正常
    proc.py            启动隐藏窗口的子进程，查询进程状态
    tun.py             可选的 sing-box TUN 全局模式
导入这个包不会创建窗口，测试和命令行组件可以直接使用其中的逻辑。
"""
