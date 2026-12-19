# -*- coding: utf-8 -*-
"""GUI 生命周期行为测试（无需真实 Tk 显示器，覆盖 PR-01 全部 12 项契约）：
1. 用户取消退出 -> _closing 为 False 且 _closing_ev.is_set() 为 False，未销毁，UI 恢复，Monitor 重启；
2. 重复点击关闭 -> 去重为单一 shutdown_worker；
3. 关闭时有在途 _op_workers -> 不提前销毁，等待任务结束后再继续；
4. 在途 worker 排空超时 -> 安全取消退出并同时恢复 _closing 与 _closing_ev；
5. Thread.start() 抛出异常 -> 线程从 _workers 与 _op_workers 中同时撤销登记；
6. TUN 状态查询异常 -> UI 从 busy 恢复并展示 UNKNOWN；
7. 清理失败 -> 不销毁窗口且不盲目置为 IDLE（保留 RUNNING 或 ERROR）；
8. UI 回调抛异常 -> 同批次 _pump() 后续回调仍继续执行；
9. 第一个回调销毁窗口 -> 同批次 _pump() 后续回调不再执行；
10. 确认事件未送达或窗口已销毁 -> shutdown_worker 不永久挂起且默认取消退出；
11. 取消退出与旧 Monitor 延迟退出交错 -> 通过 _ui_q 安全补启且至多保留 1 个活动 Monitor；
12. 连续两次取消退出 -> 两次均恢复一致的干净状态。
"""
from __future__ import annotations

import atexit
import os
import shutil
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

_ORIG_CFG_ENV = os.environ.get("DNS_TUNNEL_MANAGER_CONFIG")
_TEST_CFG_DIR = tempfile.mkdtemp(prefix="dtm_gui_test_cfg_")
os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = os.path.join(_TEST_CFG_DIR, "nonexistent_config.json")


def _restore_test_env():
    if _ORIG_CFG_ENV is None:
        os.environ.pop("DNS_TUNNEL_MANAGER_CONFIG", None)
    else:
        os.environ["DNS_TUNNEL_MANAGER_CONFIG"] = _ORIG_CFG_ENV
    shutil.rmtree(_TEST_CFG_DIR, ignore_errors=True)


atexit.register(_restore_test_env)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

try:
    import tkinter as _real_tk  # noqa: F401
except ImportError:
    _stub_tk = types.ModuleType("tkinter")
    _stub_ttk = types.ModuleType("tkinter.ttk")
    _stub_mb = types.ModuleType("tkinter.messagebox")
    _stub_tk.ttk = _stub_ttk
    _stub_tk.messagebox = _stub_mb
    sys.modules.setdefault("tkinter", _stub_tk)
    sys.modules.setdefault("tkinter.ttk", _stub_ttk)
    sys.modules.setdefault("tkinter.messagebox", _stub_mb)

import tunnel_gui  # noqa: E402
from gui_core.proc import Ownership, ResourceState  # noqa: E402


class FakeTclError(Exception):
    pass


class FakeVar:
    def __init__(self, value=None):
        self._v = value

    def get(self):
        return self._v

    def set(self, v):
        self._v = v


class FakeWidget:
    def __init__(self, *_a, **kw):
        self.cfg = dict(kw)
        self.lines = []
        self.fail_insert = False

    def pack(self, *_a, **_kw):
        return self

    def grid(self, *_a, **_kw):
        return self

    def configure(self, **kw):
        self.cfg.update(kw)

    def insert(self, _pos, text):
        if self.fail_insert:
            raise FakeTclError("widget destroyed")
        self.lines.append(text)

    def see(self, _pos):
        pass

    def index(self, _spec):
        return "%d.0" % (len(self.lines) + 1)

    def delete(self, *_a):
        self.lines.clear()

    def yview(self, *_a):
        pass

    def set(self, *_a):
        pass


class FakeRoot:
    def __init__(self):
        self.destroyed = False
        self.after_calls = []
        self.protocols = {}

    def title(self, _t):
        pass

    def geometry(self, _g):
        pass

    def minsize(self, _w, _h):
        pass

    def protocol(self, name, fn):
        self.protocols[name] = fn

    def after(self, ms, fn):
        self.after_calls.append((ms, fn))
        return len(self.after_calls)

    def destroy(self):
        self.destroyed = True


class FakeTunnel:
    def __init__(self, live=False, stop_ok=True):
        self.live = live
        self.stop_ok = stop_ok
        self.threads = 2 if live else 0
        self.resolver = "1.1.1.1:53"
        self.generation = 1
        self.stop_calls = 0

    def has_live_children(self):
        return self.live

    def running(self):
        return self.live

    def is_current_generation(self, gen):
        return int(gen) == self.generation

    def stop(self, quiet=False):
        self.stop_calls += 1
        if self.stop_ok:
            self.live = False
            self.threads = 0
            return True, "已停止"
        return False, "子进程未确认退出"


class FakeTun:
    def __init__(self, owned=False, state=(ResourceState.ABSENT, Ownership.ABSENT), off_ok=True):
        self.owned = owned
        self._state = state
        self.off_ok = off_ok
        self.state_error = None
        self.off_calls = 0

    def has_owned_process(self):
        return self.owned

    def state(self):
        if self.state_error is not None:
            raise self.state_error
        return self._state

    def singbox_pids_state(self):
        return ResourceState.ABSENT, []

    def tun_adapter_state(self):
        return ResourceState.ABSENT

    def off_elevated(self):
        self.off_calls += 1
        if self.off_ok:
            self.owned = False
            self._state = (ResourceState.ABSENT, Ownership.ABSENT)
            return True, "TUN 已关闭"
        return False, "stop-tun 失败"

    def on(self):
        self.owned = True
        self._state = (ResourceState.PRESENT, Ownership.OWNED)
        return True, "TUN 已启动"


class FakeMessageBox:
    def __init__(self, ask_result=False):
        self.ask_result = ask_result
        self.ask_calls = 0
        self.errors = []

    def askokcancel(self, title, msg):
        self.ask_calls += 1
        if callable(self.ask_result):
            return self.ask_result(title, msg)
        return self.ask_result

    def showerror(self, title, msg):
        self.errors.append((title, msg))


def _make_fake_tk_ns():
    tk_ns = types.SimpleNamespace(
        TclError=FakeTclError,
        BooleanVar=FakeVar,
        IntVar=FakeVar,
        Text=FakeWidget,
    )
    ttk_ns = types.SimpleNamespace(
        LabelFrame=FakeWidget,
        Frame=FakeWidget,
        Label=FakeWidget,
        Spinbox=FakeWidget,
        Button=FakeWidget,
        Checkbutton=FakeWidget,
        Scrollbar=FakeWidget,
    )
    return tk_ns, ttk_ns


class GuiLifecycleTests(unittest.TestCase):
    def _create_app(self, fake_tunnel=None, fake_tun=None, ask_result=False, start_monitor=False):
        tk_ns, ttk_ns = _make_fake_tk_ns()
        mb = FakeMessageBox(ask_result=ask_result)
        root = FakeRoot()
        ft = fake_tunnel if fake_tunnel is not None else FakeTunnel()
        ftun = fake_tun if fake_tun is not None else FakeTun()

        patches = [
            mock.patch.object(tunnel_gui, "tk", tk_ns),
            mock.patch.object(tunnel_gui, "ttk", ttk_ns),
            mock.patch.object(tunnel_gui, "messagebox", mb),
            mock.patch.object(tunnel_gui, "Tunnel", return_value=ft),
            mock.patch.object(tunnel_gui, "Tun", return_value=ftun),
            mock.patch.object(tunnel_gui, "diagnose_leftovers", return_value=[]),
        ]
        if not start_monitor:
            patches.append(mock.patch.object(tunnel_gui.App, "_start_monitor", return_value=None))

        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        app = tunnel_gui.App(root)
        app._drain_timeout = 0.6
        app._confirm_timeout = 0.6
        return app, root, ft, ftun, mb

    def _pump_until(self, app, pred, timeout=2.5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            app._pump()
            if pred():
                return True
            time.sleep(0.01)
        app._pump()
        return pred()

    def test_01_cancel_close_clears_both_closing_and_closing_ev(self):
        ft = FakeTunnel(live=True)
        app, root, _ft, _ftun, mb = self._create_app(fake_tunnel=ft, ask_result=False)
        app._start_monitor.reset_mock()

        app.on_close()
        self.assertTrue(app._closing)
        self.assertTrue(app._closing_ev.is_set())

        ok = self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set())
        self.assertTrue(ok, "cancel_close must clear BOTH _closing and _closing_ev")
        self.assertEqual(mb.ask_calls, 1)
        self.assertFalse(app._destroyed)
        self.assertFalse(root.destroyed)
        self.assertFalse(app.busy)
        self.assertEqual(app.btn_start.cfg.get("state"), "normal")
        self.assertEqual(app.btn_bench.cfg.get("state"), "normal")
        self.assertEqual(app._lifecycle, tunnel_gui.LifecycleState.RUNNING)
        self.assertGreaterEqual(app._start_monitor.call_count, 1)

    def test_02_repeated_close_clicks_deduplicated_to_single_worker(self):
        ft = FakeTunnel(live=True)
        gate = threading.Event()

        def slow_ask(_title, _msg):
            gate.wait(timeout=1.0)
            return False

        app, _root, _ft, _ftun, mb = self._create_app(fake_tunnel=ft, ask_result=slow_ask)
        spawn_count = [0]
        orig_spawn = app._spawn_worker

        def counting_spawn(target, daemon=True, track_for_shutdown=False):
            spawn_count[0] += 1
            return orig_spawn(target, daemon=daemon, track_for_shutdown=track_for_shutdown)

        app._spawn_worker = counting_spawn
        app.on_close()
        app.on_close()
        app.on_close()
        self.assertEqual(spawn_count[0], 1)

        gate.set()
        self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
        self.assertEqual(mb.ask_calls, 1)

    def test_03_inflight_op_worker_drains_before_destroy(self):
        app, root, _ft, _ftun, _mb = self._create_app()
        release = threading.Event()
        worker_done = threading.Event()

        def op():
            release.wait(timeout=2.0)
            worker_done.set()

        app._spawn_worker(op, daemon=False, track_for_shutdown=True)
        app.on_close()
        time.sleep(0.08)
        app._pump()
        self.assertFalse(app._destroyed, "must not destroy while _op_workers is still running")
        self.assertFalse(root.destroyed)

        release.set()
        self.assertTrue(worker_done.wait(timeout=1.0))
        self.assertTrue(self._pump_until(app, lambda: app._destroyed and root.destroyed))

    def test_04_inflight_worker_drain_timeout_cancels_close_cleanly(self):
        app, root, _ft, _ftun, mb = self._create_app()
        app._drain_timeout = 0.12
        release = threading.Event()

        def stuck_op():
            release.wait(timeout=2.0)

        t = app._spawn_worker(stuck_op, daemon=True, track_for_shutdown=True)
        try:
            app.on_close()
            self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
            self.assertFalse(app._destroyed)
            self.assertFalse(root.destroyed)
            self.assertEqual(len(mb.errors), 1)
            self.assertEqual(app._lifecycle, tunnel_gui.LifecycleState.ERROR)
        finally:
            release.set()
            t.join(timeout=1.0)

    def test_05_thread_start_failure_discards_worker_registration(self):
        app, _root, _ft, _ftun, _mb = self._create_app()
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("cannot start thread")):
            with self.assertRaises(RuntimeError):
                app._spawn_worker(lambda: None, daemon=False, track_for_shutdown=True)
        with app._workers_lock:
            self.assertEqual(len(app._workers), 0)
            self.assertEqual(len(app._op_workers), 0)

    def test_06_tun_state_query_exception_recovers_busy_and_shows_unknown(self):
        ftun = FakeTun()
        ftun.state_error = RuntimeError("tasklist boom")
        app, _root, _ft, _ftun, _mb = self._create_app(fake_tun=ftun)

        app.on_tun_toggle()
        self.assertTrue(self._pump_until(app, lambda: not app._tun_busy))
        self.assertEqual(app._tun_state, (ResourceState.UNKNOWN, Ownership.UNKNOWN))
        self.assertEqual(app.lbl_tun.cfg.get("text"), "状态未知")
        self.assertEqual(app.btn_tun.cfg.get("state"), "normal")

    def test_07_cleanup_failure_preserves_window_and_does_not_set_blind_idle(self):
        ft = FakeTunnel(live=True, stop_ok=False)
        app, root, _ft, _ftun, mb = self._create_app(fake_tunnel=ft, ask_result=True)

        app.on_close()
        self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
        self.assertFalse(app._destroyed)
        self.assertFalse(root.destroyed)
        self.assertEqual(len(mb.errors), 1)
        self.assertNotEqual(app._lifecycle, tunnel_gui.LifecycleState.IDLE)
        self.assertEqual(app._lifecycle, tunnel_gui.LifecycleState.RUNNING)

        # Also test TUN cleanup failure when tunnel is off -> ERROR (never IDLE)
        ft2 = FakeTunnel(live=False)
        ftun2 = FakeTun(owned=True, state=(ResourceState.PRESENT, Ownership.OWNED), off_ok=False)
        app2, root2, _ft2, _ftun2, mb2 = self._create_app(fake_tunnel=ft2, fake_tun=ftun2, ask_result=True)
        app2.on_close()
        self.assertTrue(self._pump_until(app2, lambda: not app2._closing and not app2._closing_ev.is_set()))
        self.assertFalse(app2._destroyed)
        self.assertFalse(root2.destroyed)
        self.assertEqual(len(mb2.errors), 1)
        self.assertEqual(app2._lifecycle, tunnel_gui.LifecycleState.ERROR)

    def test_08_ui_callback_exception_does_not_block_subsequent_callbacks(self):
        app, _root, _ft, _ftun, _mb = self._create_app()
        ran = []

        def bad():
            raise ValueError("boom in ui callback")

        def good():
            ran.append("ok")

        app._post_ui(bad)
        app._post_ui(good)
        app._pump()
        self.assertEqual(ran, ["ok"])

        # Also verify widget TclError on txt.insert does not kill _ui_q consumption
        app.txt.fail_insert = True
        app.log("will fail insert")
        app._post_ui(lambda: ran.append("after_txt_err"))
        app._pump()
        self.assertEqual(ran, ["ok", "after_txt_err"])

    def test_09_callback_destroying_window_stops_remaining_batch_callbacks(self):
        app, root, _ft, _ftun, _mb = self._create_app()
        ran = []

        def destroy_it():
            ran.append("destroy")
            app._destroy_root()

        def after_destroy():
            ran.append("should_not_run")

        app._post_ui(destroy_it)
        app._post_ui(after_destroy)
        app._pump()
        self.assertEqual(ran, ["destroy"])
        self.assertTrue(app._destroyed)
        self.assertTrue(root.destroyed)

    def test_10_undelivered_confirm_or_destroyed_root_exits_without_hanging(self):
        ft = FakeTunnel(live=True)
        app, _root, _ft, _ftun, _mb = self._create_app(fake_tunnel=ft, ask_result=True)
        app._confirm_timeout = 0.12

        # Do NOT pump ask_user -> confirm_timeout expires and defaults to cancel (NEVER default-yes)
        app.on_close()
        time.sleep(0.22)
        self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
        self.assertFalse(app._destroyed)
        self.assertEqual(ft.stop_calls, 0, "timeout must default to cancel, never stop tunnel")

        # Now test root destroyed while waiting -> worker exits promptly without hanging
        app2, _root2, ft2, _ftun2, _mb2 = self._create_app(fake_tunnel=FakeTunnel(live=True), ask_result=True)
        app2._confirm_timeout = 5.0
        app2.on_close()
        time.sleep(0.05)
        app2._destroyed = True
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            with app2._workers_lock:
                alive = [t for t in app2._workers if t.is_alive()]
            if not alive:
                break
            time.sleep(0.02)
        with app2._workers_lock:
            self.assertEqual([t for t in app2._workers if t.is_alive()], [])
        self.assertEqual(ft2.stop_calls, 0)

    def test_11_cancel_close_interleaved_with_delayed_old_monitor_exit(self):
        orig_start_monitor = tunnel_gui.App._start_monitor
        ft = FakeTunnel(live=True)
        app, _root, _ft, _ftun, _mb = self._create_app(fake_tunnel=ft, ask_result=False, start_monitor=False)

        # Simulate a slow old monitor thread that finishes AFTER cancel_close calls _start_monitor
        old_exit_gate = threading.Event()
        old_exited = threading.Event()
        new_started = threading.Event()
        active_monitors = []

        def fake_old_monitor():
            try:
                old_exit_gate.wait(timeout=2.0)
            finally:
                with app._mon_lock:
                    if app._mon_thread is threading.current_thread():
                        app._mon_thread = None
                    need_restart = (
                        app._want_monitor
                        and not app._closing
                        and not app._closing_ev.is_set()
                        and not app._destroyed
                    )
                if need_restart:
                    app._post_ui(app._start_monitor)
                old_exited.set()

        def stub_wait_mon(_self, _sec, stop_ev):
            new_started.set()
            return stop_ev.wait(timeout=2.0)

        with mock.patch.object(tunnel_gui.App, "_start_monitor", orig_start_monitor),              mock.patch.object(tunnel_gui.App, "_wait_mon", stub_wait_mon),              mock.patch.object(tunnel_gui, "count_conns", return_value=0),              mock.patch.object(tunnel_gui, "http_via_socks", return_value=(True, 10)),              mock.patch.object(tunnel_gui, "probe_all_routes", return_value=([], {})):
            t_old = threading.Thread(target=fake_old_monitor, daemon=True)
            with app._mon_lock:
                app._mon_thread = t_old
                app._mon_stop = threading.Event()
                app._want_monitor = True
            t_old.start()

            app.on_close()
            self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
            # At this point old monitor is still alive, so _start_monitor recorded _want_monitor=True and returned
            self.assertTrue(app._want_monitor)

            # Now let old monitor exit -> it posts _start_monitor via _ui_q (NOT root.after from bg thread)
            old_exit_gate.set()
            self.assertTrue(old_exited.wait(timeout=1.0))
            self.assertTrue(self._pump_until(app, lambda: new_started.is_set()))

            with app._mon_lock:
                if app._mon_thread is not None and app._mon_thread.is_alive():
                    active_monitors.append(app._mon_thread)
            self.assertEqual(len(active_monitors), 1)
            app._stop_monitor()
            active_monitors[0].join(timeout=1.0)

    def test_12_consecutive_cancel_close_twice_stays_consistent(self):
        ft = FakeTunnel(live=True)
        app, root, _ft, _ftun, mb = self._create_app(fake_tunnel=ft, ask_result=False)

        for expected_calls in (1, 2):
            app.on_close()
            self.assertTrue(self._pump_until(app, lambda: not app._closing and not app._closing_ev.is_set()))
            self.assertEqual(mb.ask_calls, expected_calls)
            self.assertFalse(app._closing)
            self.assertFalse(app._closing_ev.is_set())
            self.assertFalse(app._destroyed)
            self.assertFalse(root.destroyed)
            self.assertFalse(app.busy)
            self.assertEqual(app._lifecycle, tunnel_gui.LifecycleState.RUNNING)


if __name__ == "__main__":
    unittest.main()
