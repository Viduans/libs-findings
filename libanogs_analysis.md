# 🛡️ `libanogs.so` Static Analysis Reference

![Format](https://img.shields.io/badge/Format-ELF32%20ARM-blue?style=flat-square)
![SDK](https://img.shields.io/badge/ACE%20SDK-8.0.46.39829-blueviolet?style=flat-square)
![Functions](https://img.shields.io/badge/Functions-23%2C902-informational?style=flat-square)
![Exports](https://img.shields.io/badge/Exports-21-success?style=flat-square)

**Target File:** `c:\Temp\TxGameDownload\MobileGamePCShared\lib\libanogs.so`  
**Analyzed With:** REA (`inspect_native_exports`, `inspect_elf_notes`) and IDA Pro (`ida-mcp` headless `idat`)

> [!NOTE]
> For a dedicated deep-dive into PC/x86 emulator and cloud-phone detection, see [EMULATOR_CHECKS.md](file:///c:/Temp/TxGameDownload/MobileGamePCShared/lib/EMULATOR_CHECKS.md).

---

## 📦 1. Binary Identity & ELF Metadata

- **Format:** ELF32 shared object (`ET_DYN`, little-endian)
- **Architecture:** `arm` (32-bit ARM / Thumb-2)
- **File Size:** `4,040,876` bytes
- **SHA-256:** `6debeb004cbd1a245ecc8ab6656324b6a4ef133166dfde5256a35a8978c21b9a`
- **GNU Build-ID:** `c44e2336209748d1efa302e57e46f709c8f5a198` (`.note.gnu.build-id` at file offset `492`, size `36`)
- **Android Ident Note:** `.note.android.ident` at file offset `340`, size `152`
- **IDA Inventory:** `23,902` functions, `8,948` strings, `227` dynamic imports, `21` exported symbols (`ANO` symbol version)
- **Embedded Third-Party Libraries:** `libjpeg`, `libunwind`, `TinyXML` (`TiXmlDocument`)

### 🏷️ Build Profile & Feature Flags (`sub_38B904` @ `0x38b904`)
`sub_38B904` formats the SDK build/runtime banner:
- **Version String:** `XCLOUD_VERSION_ACE_8.0.46.39829` (`8.0.46.39829`, `so:arm32`)
- **Compile-Time Flags:** `__ACE_EXPORT__`, `__ACE_PRIVATE__`, `__ENABLE_DATA_ENC__`, `__ENABLE_MPRCS__`, `__ENABLE_TPSTL__`, `__ENABLE_TPLIBC__`, `__USE_NEW_QOS_ONLY__`
- **Module Slots:** Iterates `128` module slots (`a1[i + 1] == 57` → `" %d:%d"`).

---

## 🔌 2. Exported API & Game Integration

All 20 `AnoSDK*` exports (plus `JNI_OnLoad`) are control-flow-flattened wrappers that forward to internal handlers in `0xe0000–0xf0000`:

| Export | Address | Size | Internal Target / Behavior |
| :--- | :--- | :---: | :--- |
| `JNI_OnLoad` | `0xf92b0` | 364 | JVM load entrypoint; references `sub_1B8A30`, `sub_140AFC`, `sub_140D28`, `sub_FB3DC`, `sub_FBBD4`, `sub_39045C`, `sub_390F84` |
| `AnoSDKInit` | `0xf1234` | 692 | Calls `sub_E7AE4(a1)` → `sub_E5DB0`, and `sub_37596C(a1 > -1, 0)` |
| `AnoSDKInitEx` | `0xf14e8` | 2036 | Calls `sub_E80B8` → `sub_E5DB0` |
| `AnoSDKSetUserInfo` | `0xf1cdc` | 812 | Calls `sub_E497C` and `sub_37596C` |
| `AnoSDKSetUserInfoWithLicense` | `0xf2008` | 1892 | Calls `sub_E8A38` and `sub_37596C` |
| `AnoSDKOnPause` | `0xf276c` | 696 | Game pause lifecycle hook |
| `AnoSDKOnResume` | `0xf2a24` | 1366 | Game resume lifecycle hook |
| `AnoSDKGetReportData` | `0xf2f7a` | 2262 | Calls `sub_E0A00` → `sub_1173D4` |
| `AnoSDKDelReportData` | `0xf3850` | 2082 | Frees/acknowledges report data |
| `AnoSDKOnRecvData` | `0xf4072` | 796 | Calls `sub_E1220` → `sub_126100` / `sub_1263F4` |
| `AnoSDKIoctlOld` | `0xf438e` | 2534 | Legacy IOCTL handler |
| `AnoSDKIoctl` | `0xf4d74` | 2010 | Calls `sub_E69A0` (dispatches to `loc_E38F0` pipe/IPC and formats `\|emulator_name=`, `retval=%d`) |
| `AnoSDKFree` | `0xf554e` | 1830 | Frees SDK-allocated buffers |
| `AnoSDKGetReportData2` | `0xf5c74` | 70 | Variant report getter |
| `AnoSDKGetReportData3` | `0xf5cba` | 70 | Variant report getter (`"hello getreportdata3"`) |
| `AnoSDKDelReportData3` | `0xf5d00` | 1812 | Variant report deleter |
| `AnoSDKGetReportData4` | `0xf6414` | 670 | Variant report getter |
| `AnoSDKDelReportData4` | `0xf66b2` | 1812 | Variant report deleter |
| `AnoSDKOnRecvSignature` | `0xf6dc6` | 682 | Calls `sub_EAEAA` → `loc_E38F0` |
| `AnoSDKRegistInfoListener` | `0xf7070` | 780 | Allocates 8-byte listener struct (`sub_3A3AD4(8)`) and registers via `sub_E67A0` (`EmulatorScaner`) |
| `AnoSDKForExport` | `0xf737c` | 70 | Exported stub |

### 🧩 `AnoSDKInitEx` Initialization Struct (`sub_38BBA0` @ `0x38bba0`)
`sub_38BBA0` logs the `init_info` struct fields:
- `init_info->size_` (`*a2`, expected `12` bytes on 32-bit)
- `init_info->game_id_` (`a2[1]`)
- `init_info->tss_sdk_send_data_to_svr` (`a2[2]`, callback pointer for sending SDK data to the game server)

---

## 🔐 3. Obfuscation & String Encryption Architecture

1. **Control-Flow Flattening (CFF) & Opaque Predicates:**
   - Exported wrappers and sensitive functions use OLLVM-style state-variable `for`/`while` loops with MBA opaque predicates (e.g., `(v7 ^ *v19) + 2 * *v19 - 2 * (*v19 & ~v7) == v7 + *v19`).
   - Indirect branches (`MOV PC, R2`, `MOV PC, R3`, `MOV PC, R0`) via jump tables in `.data`/`.rodata` (`off_3BE120`, `off_3C1820`, `off_3C1910`).
2. **Central Encrypted String Blob (`0xCF008–0xDF4DC`, ~66 KB):**
   - `sub_38B3B8` (`0x38b3b8`) returns `&unk_CF008`; `sub_38B3CC` (`0x38b3cc`) returns the BSS cache buffer.
   - Over 100 generated decryptor functions (`sub_38C4A0`–`sub_391380`) decode strings on demand with per-entry rolling XOR/add keys and a trailing checksum byte (`byte[2+length] ^ xor(plaintext) ^ 0xFF ^ k0 == 0xFF`).
3. **Rule-Table Repeating-Key XOR (`sub_1492E0` @ `0x1492e0`):**
   - Used for the 13 emulator signature tables (`0xC29E8–0xCE438`), XORed with `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` (`sub_38FDFC(30872)`).
4. **Inline Stack XOR:**
   - Example: `sub_1A7FB0` (`0x1a7fb0`) XORs 14 stack bytes against `unk_B13CF + 14` to reconstruct `"ro.debuggable\0"`.

---

## ⚙️ 4. Core Subsystems

```mermaid
flowchart TD
    SDK["🛡️ libanogs.so (ACE 8.0.46.39829)"]
    SDK --> MRPCS["📡 MRPCS / ms_* (sub_258BAC)"]
    SDK --> AntiDbg["🐞 Anti-Debug (sub_1687C8 + sub_168AD4)"]
    SDK --> Watch["👁️ Tamper Watch (sub_263878 inotify)"]
    SDK --> Tel["📊 Telemetry & QoS (sub_3756C4 / sub_378B40)"]
    SDK --> IPC["🔗 Host Pipe IPC (loc_E38F0 / sub_373830)"]
```

- **Dynamic Rule & Memory Scanning (`MRPCS` / `ms_*`, `sub_258BAC` @ `0x258bac`):**
  - Spawns threads for rule/data download (`mrpcs_download_data_thread_start_failed!`), scanning (`mrpcs_scan_thread_start_failed!`, `ms_scan_start`, `ms_fc_start`), and reporting (`mrpcs_send_data_thread_start_failed!`).
  - Executes server-pushed scan scripts (`Invalid scan script at entry %d`, `ms_rule_exe_fail`, `ms_rule_op_is_change`, `ms_common_match`, `ms_single_match`), checks CRCs (`mrpcs_data_crc_error`), inspects loaded shared objects (`dl_iterate_phdr` in `sub_1B03CC`, `mincore` in `sub_3223F8`, `mprotect`), and checks for inline hooks (`inline_hook_opcode_dismatch`, `ms_set_inlie_hook`, `set_inline_hook_error`).
- **Anti-Debugging (`fork` + `ptrace`):**
  - `sub_1687C8` (`0x1687c8`) calls `getpid()` and `fork()`.
  - `sub_168AD4` (`0x168ad4`) and `0x168c3a–0x16eeea` call `ptrace(PTRACE_ATTACH, ...)` in a loop, calling `abort()` on failure.
- **Filesystem Tamper Watchers (`inotify`):**
  - `sub_263878` (`0x263878`) calls `inotify_init()`, `fcntl(fd, 4, 2048)` (`O_NONBLOCK`), and `inotify_add_watch(fd, path, mask)`. Called from `sub_1FB9DC`, `sub_2125C8`, and `sub_308638`.
- **Telemetry, QoS & IPC:**
  - `sub_3756C4` (`tdm_report`, `COREREPORT`) and `sub_375020` (`tdm_dev_info`).
  - `sub_378B40` / `sub_378CBC` (`tcj_flow_ctl`, `tcj_flow:%dM`, `qos_%d`).
  - `sub_15A0BC` (`socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)`).
  - `loc_E38F0` (`ilc_open_pipe`, `ctl:ilc_open_pipe`, `ilc_recv_pipe`, `ilc_close_pipe`) and `sub_373830` (`foo_game_ipc`, `FooGameClientIPC`).

---

## 📱 5. Device & Hardware Fingerprinting

- **Full Android Property Enumeration (`sub_383044` @ `0x383044`, called by `sub_1AE3E0` @ `0x1ae3e0`):** Iterates all system properties via `__system_property_find_nth` and `__system_property_read`.
- **Direct Property & Shell Probes:** `sub_1A7FB0` checks `ro.debuggable == 1`; `sub_15A534` executes `popen("ip route get 8.8.8.8 2>&1", "r")` and parses `"8.8.8.8 via %s dev"`.
- **Observed Fingerprint Keys/Paths:** `ro.build.fingerprint`, `ro.product.odm.name`, `ro.product.vendor.name`, `ro.dalvik.vm.isa.arm`, `android.hardware.strongbox_keystore`, `/proc/self/environ`, `/proc/self/task`, `/proc/%d/task/%d/status`, `/proc/%d/comm`, `/proc/self/attr/prev`, `/proc/self/root/proc/self/fd`, `/proc/meminfo`, `/proc/net/tcp6`, `/proc/sys/fs/inotify/max_user_instances`, `imei:`, `imei_ex`, `MacAddress`, `MODEL`, `cpu_model_contains`, `TotalMem:%d;FreeSpaceTDM:%d`.

---

## 🔓 6. Root & Hooking Framework Detection

- **Root Scanner Pipeline (`ScanRoot`):** `sub_180614` → `sub_180780` → `sub_18084C` → `sub_195734` / `sub_195FC4`, filtering entries with `i[130] & 0x80`, logging via `sub_1BEEC8`, and formatting via `sub_37BB64` (`name=%s|rate=%.2f|is_root=%d`).
- **Decoded Root & Hook Indicators:** `su`, `/system/sd/xbin`, `root_path_%d`, `root_process_exists`, `/data/data/com.kingroot.kinguser`, `/data/data/com.kingo.root`, `/data/data/com.smedialink.oneclickroot`, `com.speedsoftware.rootexplorer`, `ksu_mounts`, `zygisk_module_entry` (`sub_196888`), `VMOS_ROOT_DIR`, `/vmos.prop`, `gp3_xposed`, `META-INF/EXPOSED.VERSION`, `/usr/sbin/frida-server`, `anti_frida`, `libsubstrate-dvm.so`, `root=%d|x86=%d|apk_cnt=%d|adb=%d|machine=%s|sys_ver=%s|root_record=%d`.

---

## ☁️ 7. Cloud-Phone, KVM & Rockchip Server Detection

`sub_1A4D08` (`0x1a4d08`) + `sub_1A4B40` (`0x1a4b40`) and `0xCF008` (`56172–59000`) detect:
- **Cloud-Phone Providers & Engines:** `LeiDianYun`, `ShuangZiXinYun`, `UnKnownYun`, `ro.vendor.platform: cloudmatrix3`, `ro.boottime.cloudAppEngine`, `ro.com.cph.vpn.changed`, `com.cph.media_engine.version`, `com.cph.disable_fb_permission`, `/system/lib/libCPHVideoEngine.so`, `/system/lib/libCPHVmiAudioRecord.so`, `libweshoothd.so`, `/dev/qqgame-socket`.
- **KVM & Rockchip Virtualization:** `/sys/module/kvm/parameters/halt_poll_ns`, `/sys/module/rockchip_charger_manager`, `/system/lib64/librockit.so`, `/sys/class/misc/rga`, `ro.rk.bt_enable`, `ro.rk.flash_enable`, `ro.rk.hdmi_enable`, `ro.rksdk.version`.

---

## 💻 8. PC / x86 Emulator Detection (Summary)

> [!TIP]
> Full function-level details, call chains, descriptor layouts, and all 928 signature rules are documented in [EMULATOR_CHECKS.md](file:///c:/Temp/TxGameDownload/MobileGamePCShared/lib/EMULATOR_CHECKS.md).

- **Synchronous Query:** `AnoSDKIoctl` (`0xf4d74` → `sub_E69A0` → `loc_E38F0`, `cmd == 10`) returns `retval=%d|emulator_name=%s`.
- **Signature Engine:** `sub_388304` + `sub_3883CC` + `sub_1492E0` + `sub_37D934` (`access` / `stat`) + `sub_18E3B8` (`sub_110DDC(124, ...)`).
- **Coverage:** `builtin_emu` (73 multi-signal rules) + 12 per-emulator tables (`LeiDianX86`, `OurPlayX86`, `BlueStacksX86`, `NeteaseX86`, `TencentX86`, `TianTianX86`, `LuDaShiX86`, `XiaoYaoX86`, `TencentAoYYB`, `NoxX86`, `Win11X86`/`GoogleX86`) totaling **855** file/kernel-module paths.
