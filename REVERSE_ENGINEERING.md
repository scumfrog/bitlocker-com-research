# Reverse Engineering Notes (FVE/BitLocker COM Elevation)

This document is a practical runbook to answer:

- Which binary implements the COM class `{A7A63E5C-3877-4840-8727-C1EA9D7A4D50}`?
- Where does the elevated COM server run (`dllhost.exe` AppID surrogate vs service)?
- What is the call chain from `IDispatch::Invoke` to BitLocker/FVE code paths (and ultimately to kernel / services)?

Everything here should be performed only in an authorized test VM with snapshots. Some DISPIDs can change disk encryption state.

---

## 1) Identify COM Registration (CLSID -> AppID -> Server)

Goal: map CLSID to AppID and the activation mechanism.

On a Windows VM, run:

- `tools\\dump-fve-com.ps1 -Clsid "{A7A63E5C-3877-4840-8727-C1EA9D7A4D50}"`

Key artifacts to extract:

- `HKCR\\CLSID\\{CLSID}`:
  - `AppID` (often present if the class is hosted out-of-proc / surrogate)
  - `LocalServer32`, `LocalService`, `InprocServer32`, `TreatAs`
- `HKCR\\AppID\\{AppID}`:
  - `DllSurrogate` (COM surrogate / `dllhost.exe`)
  - `LaunchPermission` / `AccessPermission` (DCOM security)
  - `RunAs` (identity)
- Elevation enablement (varies by build):
  - `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\EnableLUA`
  - `HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\ConsentPromptBehaviorAdmin`

If the class uses an AppID surrogate, you should see a `dllhost.exe` instance whose command line includes `/Processid:{APPID}` after activation.

---

## 2) Confirm Activation Behavior and Find the Hosting Process

Goal: correlate your client process -> COM activation -> elevated server process.

Procedure:

1. Start Procmon (Process Monitor).
2. Add filters:
   - `Process Name is <your_poc>.exe` Include
   - `Process Name is dllhost.exe` Include
   - `Operation is Process Create` Include
   - `Path contains \\CLSID\\{A7A63E5C-3877-4840-8727-C1EA9D7A4D50}` Include
3. Run the PoC once (preferably with a non-destructive DISPID first).
4. In Procmon:
   - Identify the `dllhost.exe` created around the same timestamp
   - Capture its PID and command line

PowerShell shortcut (after activation):

- `tools\\dump-fve-com.ps1 -Clsid "{A7A63E5C-3877-4840-8727-C1EA9D7A4D50}" -ListDllhost`

Expected:

- One or more `dllhost.exe` instances
- At least one with `/Processid:{APPID}` matching the CLSID's AppID

---

## 3) Identify Loaded Modules (Which DLL Actually Implements It)

Goal: figure out the DLL(s) inside the surrogate/service that implement `IDispatch::Invoke` targets.

Options:

- Process Explorer: select the relevant `dllhost.exe` PID, then view DLLs.
- Procmon: filter `Operation is Load Image` for that PID.
- WinDbg: attach to the `dllhost.exe` PID and list modules.

What you’re looking for:

- A module that looks like the COM server implementation (not just `ole32.dll`, `oleaut32.dll`, etc.)
- Likely BitLocker/FVE-related modules or control panel integration modules (varies by build)

Once you find a candidate module, the rest of the work is classic:

- Strings / exports / RTTI
- Cross-references from a dispatch stub to internal handlers

---

## 4) Breakpoints to Catch the Dispatch Path

Goal: turn "DISPID 791" into “function X called, which calls Y, which RPCs/IOCTLs to Z”.

In WinDbg (user-mode) attached to the hosting `dllhost.exe`:

1. Break on the COM automation invoke entry points:
   - `oleaut32!DispInvoke`
   - `oleaut32!IDispatch::Invoke` (symbol names may vary; use `x oleaut32!*Invoke*`)
2. When the breakpoint hits:
   - capture stack trace
   - inspect the `DISPID` argument
   - step out / identify the server module frame(s) above oleaut/ole32

If symbols are limited:

- Use stack traces and module boundaries as the primary “map”
- Focus on the first frames that are not `ole32/oleaut/rpcrt4/combase`

---

## 5) Follow the Side Effects (Services, RPC, IOCTL)

BitLocker operations frequently cross boundaries:

- RPC to a service (commonly the BitLocker Drive Encryption service)
- Calls into `fveapi.dll` / related user-mode layers
- IOCTLs to volume / storage stack

Good “pivot” observations:

- Which `svchost.exe` (service host) becomes active at the same time
- New named pipes, RPC endpoints, registry touches
- `IRP_MJ_DEVICE_CONTROL` traffic (Procmon can show device I/O at a high level)

Practical workflow:

1. Run one method call.
2. Snapshot:
   - spawned processes
   - loaded images for the `dllhost.exe` PID
   - service activity around the same time
3. Repeat with a second DISPID and diff the results.

---

## 6) Make the PoC RE-Friendly (Low-Risk Changes)

Suggested changes to the C PoC to support RE work without making it more “weaponizable”:

- Print `EXCEPINFO` details when `Invoke` fails (source/description/scode).
- Log `Variant.vt` and (if scalar) the value returned.
- Add a `--dispid` option so you can call a benign ID without editing/recompiling.
- Add a "no-op by default" mode and require `--dangerous` to call encryption-changing methods.

---

## 7) What “Done” Looks Like

Deliverables that typically close this phase:

- A table: CLSID -> AppID -> host process -> server module(s)
- A small call graph for 2-3 DISPIDs with:
  - stack traces showing the first server-module frame(s)
  - the service/RPC/IOCTL boundary involved
- Notes on build-to-build variation (Windows 10 vs 11)

