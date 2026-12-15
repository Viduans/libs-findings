# `libanogs.so` Static Analysis Reference

**Target File:** `c:\Temp\TxGameDownload\MobileGamePCShared\lib\libanogs.so`  
**Analyzed With:** REA (`inspect_native_exports`, `inspect_elf_notes`) and IDA Pro (`ida-mcp` headless `idat`)

---

## 1. Binary Identity & ELF Metadata

- **Format:** ELF32 shared object (`ET_DYN`, little-endian)
- **Architecture:** `arm` (32-bit ARM / Thumb-2)
- **File Size:** `4,040,876` bytes
- **SHA-256:** `6debeb004cbd1a245ecc8ab6656324b6a4ef133166dfde5256a35a8978c21b9a`
- **GNU Build-ID:** `c44e2336209748d1efa302e57e46f709c8f5a198` (`.note.gnu.build-id` at file offset `492`, size `36`)
- **Android Ident Note:** `.note.android.ident` at file offset `340`, size `152`
- **IDA Inventory:** `23,902` functions, `8,948` strings, `227` dynamic imports, `21` exported symbols (`ANO` symbol version)
- **Embedded Third-Party Libraries:** `libjpeg`, `libunwind`, `TinyXML` (`TiXmlDocument`)

### Build Profile & Feature Flags (`sub_38B904` @ `0x38b904`)
`sub_38B904` formats the SDK build/runtime banner:
- **Version String:** `XCLOUD_VERSION_ACE_8.0.46.39829` (`8.0.46.39829`, `so:arm32`)
- **Compile-Time Flags:**
  - `__ACE_EXPORT__`
  - `__ACE_PRIVATE__`
  - `__ENABLE_DATA_ENC__`
  - `__ENABLE_MPRCS__`
  - `__ENABLE_TPSTL__`
  - `__ENABLE_TPLIBC__`
  - `__USE_NEW_QOS_ONLY__`
- **Module Slots:** Iterates `128` module slots (`a1[i + 1] == 57` -> `" %d:%d"`).

---

## 2. Exported API & Game Integration

All 20 `AnoSDK*` exports (plus `JNI_OnLoad`) are control-flow-flattened wrappers that forward to internal handlers in `0xe0000–0xf0000`:

| Export | Address | Size | Internal Target / Behavior |
| :--- | :--- | :--- | :--- |
| `JNI_OnLoad` | `0xf92b0` | 364 | JVM load entrypoint; references `sub_1B8A30`, `sub_140AFC`, `sub_140D28`, `sub_FB3DC`, `sub_FBBD4`, `sub_39045C`, `sub_390F84` |
| `AnoSDKInit` | `0xf1234` | 692 | Calls `sub_E7AE4(a1)` -> `sub_E5DB0`, and `sub_37596C(a1 > -1, 0)` |
| `AnoSDKInitEx` | `0xf14e8` | 2036 | Calls `sub_E80B8` -> `sub_E5DB0` |
| `AnoSDKSetUserInfo` | `0xf1cdc` | 812 | Calls `sub_E497C` and `sub_37596C` |
| `AnoSDKSetUserInfoWithLicense` | `0xf2008` | 1892 | Calls `sub_E8A38` and `sub_37596C` |
| `AnoSDKOnPause` | `0xf276c` | 696 | Game pause lifecycle hook |
| `AnoSDKOnResume` | `0xf2a24` | 1366 | Game resume lifecycle hook |
| `AnoSDKGetReportData` | `0xf2f7a` | 2262 | Calls `sub_E0A00` -> `sub_1173D4` |
| `AnoSDKDelReportData` | `0xf3850` | 2082 | Frees/acknowledges report data |
| `AnoSDKOnRecvData` | `0xf4072` | 796 | Calls `sub_E1220` -> `sub_126100` / `sub_1263F4` |
| `AnoSDKIoctlOld` | `0xf438e` | 2534 | Legacy IOCTL handler |
| `AnoSDKIoctl` | `0xf4d74` | 2010 | Calls `sub_E69A0` (dispatches to `loc_E38F0` pipe/IPC and formats `\|emulator_name=`, `retval=%d`) |
| `AnoSDKFree` | `0xf554e` | 1830 | Frees SDK-allocated buffers |
| `AnoSDKGetReportData2` | `0xf5c74` | 70 | Variant report getter |
| `AnoSDKGetReportData3` | `0xf5cba` | 70 | Variant report getter (`"hello getreportdata3"`) |
| `AnoSDKDelReportData3` | `0xf5d00` | 1812 | Variant report deleter |
| `AnoSDKGetReportData4` | `0xf6414` | 670 | Variant report getter |
| `AnoSDKDelReportData4` | `0xf66b2` | 1812 | Variant report deleter |
| `AnoSDKOnRecvSignature` | `0xf6dc6` | 682 | Calls `sub_EAEAA` -> `loc_E38F0` |
| `AnoSDKRegistInfoListener` | `0xf7070` | 780 | Allocates 8-byte listener struct (`sub_3A3AD4(8)`) and registers via `sub_E67A0` (`EmulatorScaner`) |
| `AnoSDKForExport` | `0xf737c` | 70 | Exported stub |

### `AnoSDKInitEx` Initialization Struct (`sub_38BBA0` @ `0x38bba0`)
`sub_38BBA0` logs the `init_info` struct fields:
- `init_info->size_` (`*a2`, expected `12` bytes on 32-bit)
- `init_info->game_id_` (`a2[1]`)
- `init_info->tss_sdk_send_data_to_svr` (`a2[2]`, callback pointer for sending SDK data to the game server)

---

## 3. Obfuscation & String Encryption Architecture

1. **Control-Flow Flattening (CFF) & Opaque Predicates:**
   - Exported wrappers and sensitive functions use OLLVM-style state-variable `for`/`while` loops with MBA opaque predicates (e.g., `(v7 ^ *v19) + 2 * *v19 - 2 * (*v19 & ~v7) == v7 + *v19`).
   - Indirect branches (`MOV PC, R2`, `MOV PC, R3`, `MOV PC, R0`) via jump tables in `.data`/`.rodata` (e.g., `off_3BE120`, `off_3C1820`, `off_3C1910`).
2. **Central Encrypted String Blob (`0xCF008–0xDF4DC`, ~66 KB):**
   - `sub_38B3B8` (`0x38b3b8`) returns `&unk_CF008`.
   - `sub_38B3CC` (`0x38b3cc`) returns the BSS cache buffer.
   - Over 100 generated decryptor functions (`sub_38C4A0`–`sub_391380`) decode strings on demand.
   - **Entry layout at `0xCF008 + offset`:**
     - `byte[0] = k0` (initial key)
     - `byte[1] = length ^ k0`
     - `byte[2..2+length-1]` = encrypted bytes, XORed with rolling `v11` (e.g., `sub_38C4A0`: `v11 = (v11 + idx + 7) & 0xFF`; `sub_38E7AC`: `v11 = (((v11 + idx) ^ 0x2C) + 5) & 0xFF`; `sub_38FDFC`: `v11 = (((v11 + idx) ^ 0x48) + 5) & 0xFF`; `sub_390390`: `v11 = (((v11 + idx) ^ 0x4F) + 5) & 0xFF`).
     - `byte[2+length]` = checksum byte (`byte[2+length] ^ xor(plaintext) ^ 0xFF ^ k0 == 0xFF`).
3. **Rule-Table Repeating-Key XOR (`sub_1492E0` @ `0x1492e0`):**
   - Used for the 13 emulator signature tables (`0xC29E8–0xCE438`).
   - Entry layout: `byte[0] = length`, `byte[1] = flag/seed`, `byte[2..2+length-1]` XORed with the 36-byte repeating key `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` (decoded via `sub_38FDFC(30872)`).
4. **Inline Stack XOR:**
   - Example: `sub_1A7FB0` (`0x1a7fb0`) XORs 14 stack bytes (`739838165, -438899748, -126869724, 11480`) against `unk_B13CF + 14` to reconstruct `"ro.debuggable\0"`.

---

## 4. Core Subsystems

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

## 5. Device & Hardware Fingerprinting

- **Full Android Property Enumeration (`sub_383044` @ `0x383044`, called by `sub_1AE3E0` @ `0x1ae3e0`):**
  - Iterates all system properties via `__system_property_find_nth` and `__system_property_read`, copying `(name, value)` pairs into buffers (`32`-byte name, `92`-byte value).
- **Direct Property & Shell Probes:**
  - `sub_1A7FB0` (`0x1a7fb0`): Checks `ro.debuggable == 1` via `__system_property_get`.
  - `sub_15A534` (`0x15a534`): Executes `popen("ip route get 8.8.8.8 2>&1", "r")` (`sub_38E7AC(43944)`, `sub_38C4A0(0)`) and parses `"8.8.8.8 via %s dev"` (`sub_38FDFC(43972)`) via `sscanf`.
- **Observed Fingerprint Keys/Paths in `0xCF008` & `.rodata`:**
  - Properties: `ro.build.fingerprint`, `ro.product.odm.name`, `ro.product.vendor.name`, `ro.dalvik.vm.isa.arm`, `android.hardware.strongbox_keystore`
  - Procfs/Sysfs: `/proc/self/environ`, `/proc/self/task`, `/proc/%d/task/%d/status`, `/proc/%d/comm`, `/proc/self/attr/prev`, `/proc/self/root/proc/self/fd`, `/proc/meminfo`, `/proc/net/tcp6`, `/proc/sys/fs/inotify/max_user_instances`
  - Identifiers: `imei:`, `imei_ex`, `MacAddress`, `MODEL`, `cpu_model_contains`, `TotalMem:%d;FreeSpaceTDM:%d`

---

## 6. Root & Hooking Framework Detection

- **Root Scanner Pipeline (`ScanRoot`):**
  - `sub_180614` (`0x180614`) -> `sub_180780` (`0x180780`) -> `sub_18084C` (`0x18084c`).
  - `sub_18084C` invokes `sub_193D58` / `sub_195734` (`0x195734`) / `sub_195FC4` (`0x195fc4`), filtering entries with `i[130] & 0x80` and logging via `sub_1BEEC8`.
  - `sub_37BB64` (`0x37bb64`) formats results as `name=%s|rate=%.2f|is_root=%d`.
- **Decoded Root & Hook Indicators in `0xCF008`:**
  - Root binaries/paths/apps: `su`, `/system/sd/xbin`, `root_path_%d`, `root_process_exists`, `/data/data/com.kingroot.kinguser`, `/data/data/com.kingo.root`, `/data/data/com.smedialink.oneclickroot`, `com.speedsoftware.rootexplorer`
  - KernelSU / Zygisk / Virtual Root: `ksu_mounts`, `zygisk_module_entry` (referenced in `sub_196888`), `VMOS_ROOT_DIR`, `/vmos.prop`
  - Hook frameworks: `gp3_xposed`, `META-INF/EXPOSED.VERSION`, `/usr/sbin/frida-server`, `anti_frida`, `libsubstrate-dvm.so`
  - Combined telemetry string: `root=%d|x86=%d|apk_cnt=%d|adb=%d|machine=%s|sys_ver=%s|root_record=%d` (offset `32751`)

---

## 7. Cloud-Phone, KVM & Rockchip Server Detection

`sub_1A4D08` (`0x1a4d08`) and entries `56172–59000` in `0xCF008` target ARM cloud-phone platforms and virtualization hosts:
- **Cloud-Phone Vendors & Services:**
  - `LeiDianYun`, `ShuangZiXinYun`, `UnKnownYun`
  - `ro.vendor.platform: cloudmatrix3`
  - `ro.boottime.cloudAppEngine`
  - `ro.com.cph.vpn.changed`, `com.cph.media_engine.version`, `com.cph.disable_fb_permission`
  - `/system/lib/libCPHVideoEngine.so`, `/system/lib/libCPHVmiAudioRecord.so`
  - `libweshoothd.so`, `/dev/qqgame-socket`
- **KVM & Rockchip Hardware Artifacts:**
  - `/sys/module/kvm/parameters/halt_poll_ns`
  - `/sys/module/rockchip_charger_manager`, `/system/lib64/librockit.so`, `/sys/class/misc/rga`
  - `ro.rk.bt_enable`, `ro.rk.flash_enable`, `ro.rk.hdmi_enable`, `ro.rksdk.version`

---

## 8. PC / x86 Emulator Detection

### Execution Flow
1. `0x18e080` calls `sub_388304` (`0x388304`), which builds a linked list (`sub_3887E0`) of enabled emulator descriptors via `sub_3883CC` (`0x3883cc`).
2. `0x18e122` calls `sub_1492E0` to decrypt each rule string using the 36-byte key `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` (`sub_38FDFC(30872)`).
3. `0x18e144` / `0x18e372` call `sub_37D934` (`0x37d934`), which tests file/path existence via `access(path, 0) == 0 || stat(path, &st) == 0` (`sub_36CA8E` / `sub_36CA8A`).
4. `sub_18E3B8` (`0x18e3b8`) aggregates per-emulator hit counts and reports them via `sub_110DDC(124, v12)`.
5. `AnoSDKIoctl` (`sub_E69A0`) and `IsEmulator2` (`0xCF008` offset `54286`) format `|emulator_name=` and `retval=%d|emulator_name=%s`.

### Tier 1: `builtin_emu` Multi-Signal Rules (`unk_C29E8` / `unk_C5890`, 73 Rules)
Structured `name=<Emu>|type_0=<T>|data_0=<Val>|...` rules (`type=1` file, `type=2` system property, `type=3` package):
- **Netease (MuMu):** `/system/bin/nemuVM-prop`, `/x86.prop`, `init.svc.nemu-service`, `/data/data/com.netease.nemu_android_launcher.nemu`
- **XiaoYao (MEmu):** `/system/bin/microvirt-prop`, `/system/lib/libmicrovirt.so`, `init.svc.vbox86-setup`, `init.svc.microvirtd`, `/data/data/com.microvirt.launcher`
- **Nox:** `/system/lib/libnoxd.so`, `/system/bin/nox-prop`, `init.svc.noxd`
- **51 / KaopuTianTian / KaopuBlueStacks / Sina / StartLight / 9981 / DuoWan / QingTing / YZZ / ChangWan / LeiDian / TianTian:** `/init.x86.rc`, `/system/bin/ttVM-prop`, `/init.ttVM_x86.rc`, `/system/lib/libKaopuSdk.so`, `/system/lib/libc_malloc_debug_qemu.so`, `/system/bin/droid4x-prop`, `/system/lib/libdroid4x.so`, `/init.vbox86.rc`, `/system/lib/libdroidbox-ril.so`, `/system/bin/droidbox-prop`, `/init.droidbox.rc`, `/system/bin/androVM-prop`, `/dev/socket/genyd`, `/init.vbox86p.rc`, `/system/lib/libldutils.so`, `/init.android_x86.rc`, `init.svc.ldinit`, `com.android.flysilkworm`

### Tier 2: Per-Emulator Signature Tables (`0xC59B4–0xCE438`, 12 Tables)

| Emulator Name | Blob / Index | Count | Sample Decoded Paths |
| :--- | :--- | :---: | :--- |
| `LeiDianX86` (LDPlayer) | `0xC59B4` / `0xC6E80` | 130 | `/sys/module/ablk_helper/*`, `/sys/module/aes_i586/*`, `/sys/module/aesni_intel/*`, `/sys/module/binfmt_misc/*` |
| `OurPlayX86` | `0xCC1A8` / `0xCD9D0` | 117 | `/system/app/TencentIME/oat/x86_64/*`, `/system/app/TencentLauncher/oat/x86_64/*`, `/apex/com.android.art@319999900/javalib/x86/*` |
| `BlueStacksX86` | `0xCB1AC` / `0xCBFE4` | 113 | `/data/.propfile`, `/data/.abipropfile`, `/data/.bhdpropfile`, `/system/bin/OpenglService`, `/system/bin/enableArmBinFormat`, `/system/bin/bindmount` |
| `NeteaseX86` (MuMu) | `0xC77D4` / `0xC88D4` | 112 | `/fstab.cancro*`, `/init.cancro*.rc`, `/ueventd.cancro*.rc`, `/sys/module/nemuguest/*` |
| `TencentX86` (GameLoop) | `0xCA3D0` / `0xCB034` | 94 | `/sbin/v86d`, `/system/app/LauncherEx.apk`, `/system/app/tinput.apk`, `/system/bin/genyd`, `/system/lib/hw/gralloc.emulation.so`, `/system/lib/zvm/qkim.so`, `/system/usr/idc/androVM_Virtual_Input.idc` |
| `TianTianX86` | `0xC90DC` / `0xC9A8C` | 74 | `/ueventd.ttVM_x86.rc`, `/sys/devices/virtual/misc/ttipc_*`, `/sys/devices/virtual/misc/vboxpci/`, `/sys/module/b43legacy/*`, `/sys/module/pch_dma/*` |
| `LuDaShiX86` | `0xC9BB4` / `0xCA2F8` | 54 | `/fstab.ludashi`, `/ueventd.ludashi.rc`, `/sys/module/vboxvideo/*`, `/system/app/LudashiAccount/*` |
| `XiaoYaoX86` (MEmu) | `0xC8A94` / `0xC900C` | 52 | `/fstab.intel`, `/sys/devices/virtual/misc/ttyS4/`, `/sys/module/mg/*` |
| `TencentAoYYB` (WSA) | `0xCDBA4` / `0xCE390` | 42 | `/system_ext/apex/com.microsoft.windows.framework/*`, `/system_ext/etc/permissions/privapp-permissions-windows.xml`, `/vendor/lib/hw/audio.primary.windows.so` |
| `NoxX86` (NoxPlayer) | `0xC7088` / `0xC7730` | 41 | `/system/app/Launcher/lib/x86/`, `/system/framework/oat/x86_64/com.google.android.maps.odex`, `/system/lib/libvphone_xl_thunder_iface.so`, `/system/vendor/etc/lib/libhoudini.so` |
| `Win11X86` / `GoogleX86` | `0xCE438` / `0xCE4F4` | 5 | `/system/lib/libplayevents.so`, `/system/lib/play_events_aidl-V1-ndk_platform.so`, `/vendor/lib/libkll.so`, `/vendor/lib/libplayevents.so`, `/vendor/lib/play_events_aidl-V1-ndk_platform.so` |
