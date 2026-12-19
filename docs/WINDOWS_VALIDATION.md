# Windows Native Validation Record

This document records actual native Windows validation runs alongside their exact scope and boundaries.

## Environment Matrix

| Date (UTC+8) | Commit | OS / Locale | PowerShell | Python | Scope | Result |
|---|---|---|---|---|---|---|
| 2026-12-19 | `136d8f3` | Windows 11 (`zh-CN`) | Windows PowerShell `5.1.26100.10248` (`Desktop`) | `3.13.11` | Read-only precheck + non-elevated `unittest` | **PASS** (`75/75` passed, `2` skipped prior to PS 5.1 fallback) |
| 2026-12-19 | `fd01cbb` | Windows 11 (`zh-CN`) | Windows PowerShell `5.1.26100.10248` (`Desktop`) | `3.13.11` | Full non-elevated `unittest` suite including native PS 5.1 behavioral & fault-injection tests | **PASS** (`77/77` passed, `0` skipped, `22.959s`) |

## Verified Native Findings (Windows 11 `zh-CN`, PowerShell 5.1)

1. **PowerShell 5.1 AST Parsing & UTF-8 BOM**:
   - `src/scripts/stop-tun.ps1`: `BOM=True`, `ParseErrors=0`
   - `extras/dual-nic/dual_nic_router.ps1`: `BOM=True`, `ParseErrors=0`
2. **Native CIM Object Types (caught & fixed in `136d8f3`)**:
   - `Get-NetAdapter.InterfaceGuid`: `System.String`
   - `Get-NetIPInterface.AutomaticMetric`: `Microsoft.PowerShell.Cmdletization.GeneratedTypes.NetIPInterface.AutomaticMetric` (`Enabled` / `Disabled` when stringified)
   - `Get-NetIPInterface.InterfaceMetric`: `System.UInt32` (unsigned 32-bit integer) — `Test-StrictInt` and `Test-StrictPositiveInt` were updated in `136d8f3` to accept native CIM unsigned integer types (`UInt16`/`UInt32`/`UInt64`) while still rejecting `bool`, floats, strings, and out-of-range values.
3. **Dual-NIC Read-Only Fail-Closed Behavior**:
   - Running `dual_nic_router.ps1 status` without `dual_nic_config.json` returned `[ERROR] Config file not found` with exit code `1`, matching the documented `0`/`1`/`2` exit-code contract.
4. **Full Native Windows Python + PowerShell 5.1 Test Suite (`fd01cbb`)**:
   - `77/77` tests passed with `0` skipped in `22.959s` on Windows 11 `zh-CN` (`powershell.exe` `5.1.26100.10248`, Python `3.13.11`), including:
     - `test_dual_nic.DualNicConfigTests.test_powershell_syntax_and_persistent_state_fault_injection` (native PS 5.1 execution of dual-NIC `v3` snapshot, lock, and fault-injection contract)
     - `test_stop_tun.StopTunBehavioralTests.test_stop_tun_behavioral_contract` (native PS 5.1 execution of TUN `v2` ownership, lock, and fail-closed cleanup contract)
     - Windows `msvcrt.locking` OS-held file lock paths
     - All 12 GUI lifecycle behavioral tests (`tests/test_gui_lifecycle.py`)

## Still Pending (Not Yet Claimed)

- Isolated snapshot VM testing of **elevated** `dual_nic_router.ps1 apply` / `rollback` across `ActiveStore` and `PersistentStore` (including reboot persistence).
- Isolated snapshot VM testing of **elevated** `sing-box` TUN launch, abnormal termination, and `stop-tun.ps1` cleanup.
- Interactive real-Tk modal close-dialog verification on Windows 10/11.
