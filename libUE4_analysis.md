# 🎮 `libUE4.so` Static Analysis Reference

![Format](https://img.shields.io/badge/Format-ELF32%20ARM-blue?style=flat-square)
![Engine](https://img.shields.io/badge/Unreal%20Engine-4.18.1-blueviolet?style=flat-square)
![Functions](https://img.shields.io/badge/Functions-340%2C072-informational?style=flat-square)
![Exports](https://img.shields.io/badge/Exports-65-success?style=flat-square)

**Target File:** `c:\Temp\TxGameDownload\MobileGamePCShared\lib\libUE4.so`  
**Partner Security SDK:** [libanogs.so](file:///c:/Temp/TxGameDownload/MobileGamePCShared/lib/libanogs_analysis.md) (`EMULATOR_CHECKS.md` for deep emulator rules)  
**Analyzed With:** REA (`inspect_native_exports`, `inspect_elf_notes`) and IDA Pro (`ida-mcp` headless `idat` on `libUE4.so.i64`)

---

## 📦 1. Binary Identity & ELF Metadata

- **Format:** ELF32 shared object (`ET_DYN`, little-endian)
- **Architecture:** `arm` (32-bit ARM)
- **File Size:** `174,436,632` bytes (~166.36 MiB)
- **SHA-256:** `7783983ae4f0d40b9e73851982024bd05577a03a2ddc5bce1f49cada28332bae`
- **ELF Notes:** No `PT_NOTE` program header or `SHT_NOTE` section declared.
- **IDA Inventory:** `340,072` functions, `131,259` strings, `643` dynamic imports (`.dynsym`), `65` exported symbols
- **Engine / Source Branch:** Unreal Engine 4.18.1 (`D:\Release4.7.0\AS\UE4181\Engine\Source\...`), Game Client (`D:\Release4.7.0\AS\Survive\Source\...`, `ShadowTrackerExtra`, `Basic`, `Client`, `com.krafton.bgmilite` / BGMI)

### Segment Layout
| Segment | Start | End | Size | Permissions |
| :--- | :--- | :--- | :--- | :--- |
| `LOAD` | `0x00000000` | `0x0103a78c` | `0x103a78c` | `R` (4) |
| `.ARM.exidx` | `0x0103a78c` | `0x0120cc7c` | `0x1d24f0` | `R` (4) |
| `.ARM.extab` | `0x0120df1c` | `0x01a8ddac` | `0x87fe90` | `R` (4) |
| `.rodata` | `0x01a8ddc0` | `0x0268bb3a` | `0xbfdd7a` | `R` (4) |
| `.text` | `0x0268c000` | `0x095c71a4` | `0x6f3b1a4` | `R X` (5) |
| `.plt` | `0x095c71b0` | `0x095c9710` | `0x2560` | `R X` (5) |
| `.data.rel.ro` | `0x095ca000` | `0x0a4b3338` | `0xee9338` | `R W` (6) |
| `.got` | `0x0a4b4cd8` | `0x0a4bd294` | `0x85bc` | `R W` (6) |
| `.got.plt` | `0x0a4bd294` | `0x0a4bdbf0` | `0x95c` | `R W` (6) |
| `.data` | `0x0a4be000` | `0x0a6514f0` | `0x1934f0` | `R W` (6) |

---

## 2. Exported Surface (65 Exports)

All 65 exports are Android/UE4 lifecycle and JNI bindings:
- **Core UE4 / Android:** `JNI_OnLoad` (`0x0269b620`), `ANativeActivity_onCreate` (`0x026c22c8`), `Java_com_epicgames_ue4_GameActivity_*`, `Java_com_epicgames_ue4_AppStartupTracker_*`, `Java_com_epicgames_ue4_HeadsetReceiver_stateChanged`, `Java_com_epicgames_ue4_VolumeReceiver_volumeChanged`, `Java_com_epicgames_ue4_BatteryReceiver_dispatchEvent`, `Java_com_epicgames_ue4_MediaPlayer14_nativeClearCachedAttributeState`
- **Third-Party SDK JNI:** `Java_com_centauri_oversea_api_CocosPayHelper_*`, `Java_com_helpshift_HelpshiftBridge_*`, `Java_com_blue_studio_*`, `Java_com_google_vr_sdk_samples_permission_PermissionHelper_onAcquirePermissions`

---

## 3. End-to-End Pipeline: `libUE4.so` <-> `libanogs.so`

`libUE4.so` does **not** contain its own x86/emulator signature tables. Instead, it combines a Java-supplied **Android Simulator tier** (`dword_A4C7694`) with synchronous and periodic **IOCTL queries to `libanogs.so`** (`D:\Release4.7.0\AS\Survive\Source\Client\Private\TssManager.cpp`, gated by `byte_A4BF634`).

```mermaid
flowchart TD
    Java["Android Java (GameActivity / AndroidApplication)"] -->|"Sets emulator tier (-1, 0, 1, 2)"| Tier["dword_A4C7694 (0x026a9ad4)"]
    Tier -->|"!= -1 -> Simulator_Low / Mid / High"| Settings["Device Profile & Graphics (sub_706CAB0, sub_707C240)"]
    Tier -->|"!= -1 -> immediate true"| InitCheck["IsEmulatorWhenInit (sub_46AA7B4)"]
    Tier -->|"== -1 -> fallback query"| Query["sub_4673490(out_name, out_len)"]

    Tick["Game Client Tick (sub_4619EC8, every 15.0s)"] -->|"sub_4675268(TssManager*)"| Cmd23["AnoSDKIoctlOld(23, files_dir)"]
    Cmd23 -->|"Parses root / malware / flags -> *(TssManager+68)"| Query
    LuaUE4["Lua & UE4 UFunction (IsEmulator / GetEmulatorName)"] -->|"sub_46AA3F0 / sub_46AA410"| Query

    Query -->|"AnoSDKIoctlOld(10, files_dir|wait=1)"| Anogs10["libanogs.so: loc_E38F0(10) -> retval & emulator_name"]
    Anogs10 -->|"Returns name (e.g. ChromeBook) or 0 -> NoEmulator"| LuaUE4
    TssInit["TssManager Init / Scans"] -->|"AnoSDKIoctlOld(18, ...)"| Anogs18["libanogs.so: EmulatorScaner (13-table engine)"]
    Anogs18 -->|"Queues encrypted telemetry"| Report["AnoSDKGetReportData / GetReportData2 -> Server"]
```

---

## 4. Every Emulator Check & Function in `libUE4.so`

### A. Core `libanogs.so` Emulator Query (`sub_4673490` @ `0x04673490`)
- **Signature:** `int sub_4673490(char *out_name, size_t out_len)`
- **Behavior:**
  1. Checks `byte_A4BF634 != 0` (`TssManager` initialized).
  2. When `loc_44CEEB8() < 0x3E8`:
     - Resolves package name (`"com.krafton.bgmilite"` when `sub_43FC7CC() == 6`, else `unk_23A05D4`).
     - Formats `"files_dir=/data/data/%s/files|wait=1"`.
     - Calls `j_AnoSDKIoctlOld(10, &v22, out_name, out_len)` (`0x03665c80` -> `libanogs.so` `loc_E38F0` `cmd == 10`).
  3. Otherwise (config override branch): reads a config flag via `sub_54CC4F0`; if `"1"`, reads the configured override string into `out_name` (or `"Unknown"`).

### B. Game-Facing Lua & UE4 `UFunction` Bindings
Exposed in both Lua (`sub_365E2C8` / `sub_365E2B8`) and UE4 reflection (`UFunction` exec handlers):

| API Name | Lua Binding | UE4 `UFunction` Exec | C++ Implementation | Behavior |
| :--- | :--- | :--- | :--- | :--- |
| `IsEmulator` (`0x02463b9e`) | `sub_45D8654` (`0x045d8654`) | `sub_480BAB8` (`0x0480bab8`) | `sub_46AA3F0` (`0x046aa3f0`) | Calls `sub_4673490(0, 0)` and returns boolean status (`IsEmulator[ReturnValue:%d]`). |
| `GetEmulatorName` (`0x02333941`) | `sub_45D8400` (`0x045d8400`) | `sub_48042C0` (`0x048042c0`) | `sub_46AA410` (`0x046aa410`) + `sub_46AA43C` (`0x046aa43c`) | Allocates 100-byte buffer, calls `sub_4673490(buf, 100)`. If non-zero, `sub_46AA43C` converts to UTF-16 `FString` and logs `"GetEmulatorName() emulatorName = %s"`. If `0`, returns `L"NoEmulator"` (`"NoEmulat"` + `"or"`). |
| `IsEmulatorWhenInit` (`0x0206832a`) | `sub_45D8348` (`0x045d8348`) | `sub_480BAE0` (`0x0480bae0`) | `sub_46AA7B4` (`0x046aa7b4`) | Fast-paths to `true` if `dword_A4C7694 != -1`. Otherwise calls `sub_4673490(s, 100)`; if non-zero, checks `sub_54F60BC(&dest, L"ChromeBook", 1, 0, -1)` and returns `true` only if the name is **not** `"ChromeBook"`. |

### C. Periodic 15-Second Security & Emulator Tick (`sub_4619EC8` -> `sub_4675268`)
- **`sub_4619EC8` (`0x04619ec8`):** Main client tick decrements timer `*(a1 + 2120)` by delta time `v8`. When `< 0.0`, resets it to `15.0f` (`1097859072` / `0x41700000`) and calls `sub_4675268(*(a1 + 1092))` (`TssManager*`).
- **`sub_4675268` (`0x04675268`):**
  1. Formats `"files_dir=/data/data/%s/files"` and calls `j_AnoSDKIoctlOld(23, v23, s, 100)`.
  2. If `cmd == 23` succeeds (`>= 0`), scans the returned string for `L"root"`, `L"malware"`, and two additional flags, updating the bitmask at `*(TssManager + 68)` (`| 1`, `| 2`, `| 4`, `| 8`/`| 16`).
  3. **Always** calls `sub_4673490(nullptr, 0)` (`AnoSDKIoctlOld(10, ...)`), whether `cmd == 23` succeeded or failed, keeping `libanogs.so` emulator detection active every 15 seconds.

### D. Java-Supplied Android Simulator Tier (`dword_A4C7694`)
- **Writer (`0x026a9ad4`):** During Android startup (`UE4181` line `0x812`), parses an integer via `sub_365C2F8` (`strtol(..., 10)`) and stores it in `dword_A4C7694` (default `-1` for non-simulator mobile devices).
- **Consumers:**
  - **`sub_706CAB0` (`0x0706cab0`):** Maps `dword_A4C7694` to graphics/device profile strings: `0` -> `"Simulator_Low"`, `1` -> `"Simulator_Mid"`, `2` -> `"Simulator_High"` / `"Simulator_UltralHigh"`.
  - **`sub_707C240` (`0x0707c240`):** Logs `"[Settings]: Hit Android Simulator, ..."` when applying simulator-specific settings.
  - **`sub_26B7BE0` (`0x026b7be0`):** Uses `dword_A4C7694 != -1` to branch touch-coordinate normalization (`AMotionEvent_getX` / `getY`).
  - **`sub_330DDC8` (`0x0330ddc8`):** Inline helper `return dword_A4C7694 != -1;`.
  - **`sub_46AA7B4` (`IsEmulatorWhenInit`):** Uses `dword_A4C7694 != -1` as an immediate `true` check before falling back to `sub_4673490`.

---

## 5. Complete `AnoSDK` Import & `TssManager` Surface

`libUE4.so` registers `TssManager` to Lua via `sub_4606E30` (`0x04606e30`, table `off_9B8ACFC` with `New`, `Destroy`, `Class`, `SaveSendEigeninfoCode`, `GetDeviceFeature`, `OnRecvData`, `SendSkdData`, `SendEigeninfoData`) and wraps all 12 `libanogs.so` imports:

| `AnoSDK` Import | Thunk | Callers in `libUE4.so` | Role |
| :--- | :--- | :--- | :--- |
| `AnoSDKSetUserInfo` | `0x0366b0b4` | `sub_4673204` <- `sub_462D49C` | User info setup (`TssManager.cpp:156`) |
| `AnoSDKOnResume` | `0x0366b0d4` | `sub_4673AE4` | App resume lifecycle (`TssManager.cpp:405`) |
| `AnoSDKOnPause` | `0x0366b0e4` | `sub_4673B7C` | App pause lifecycle (`TssManager.cpp:423`) |
| `AnoSDKOnRecvSignature` | `0x0366b0f4` | `sub_4673C14` | Receives server signature payload |
| `AnoSDKGetReportData` | `0x0366b104` | `sub_4673D70` | Polls report data and pushes to Lua (`sub_366AAD4`) |
| `AnoSDKDelReportData` | `0x0366b114` | `sub_4673D70` | Acknowledges/frees report data |
| `AnoSDKOnRecvData` | `0x0366b124` | `sub_4673DF4` | Delivers server data to `libanogs.so` |
| `AnoSDKGetReportData2` | `0x03662b50` | `sub_2F7BD28`, `sub_46755A0` (`sub_4624DD0`), `sub_4675748` (`sub_4624DE8`) | Alternate report data getter (capped at `0x400` bytes in `sub_4675748`) |
| `AnoSDKIoctl` | `0x0366b134` | `sub_4674FD4` <- `sub_4839584` | Generic IOCTL wrapper; frees result with `j_AnoSDKFree` (`0x0366b144`) |
| `AnoSDKIoctlOld` | `0x03665c80` | `sub_4672B1C`, `sub_4672B48` (`cmd 18`); `sub_4673490` (`cmd 10`); `sub_4673E80`, `sub_4675140`, `sub_4675268` (`cmd 23`); `sub_359CE8C`, `sub_3AAC558` (`cmd 37`); `sub_38F4044` | Primary IOCTL channel to `libanogs.so` (`loc_E38F0`) |

### Non-Anti-Cheat `/system/lib/libhoudini.so` Reference
- `sub_26C37F8` (`0x026c37f8`, size `0xf14`) references `/system/lib/libhoudini.so`, `/proc/cpuinfo`, `/sys/devices/system/cpu/possible`, and `getauxval`. This is standard Android NDK `cpufeatures` (`android_getCpuFamily` / `android_getCpuFeatures`), not an anti-cheat emulator scanner.
