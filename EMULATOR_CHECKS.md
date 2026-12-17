# 🛡️ `libanogs.so` — Deep Analysis of Emulator Detection

![Arch](https://img.shields.io/badge/Arch-ARM32%20(Thumb--2)-blue?style=flat-square)
![SDK](https://img.shields.io/badge/ACE%20SDK-8.0.46.39829-blueviolet?style=flat-square)
![Rules](https://img.shields.io/badge/Signature%20Rules-928%20Total-success?style=flat-square)
![Tables](https://img.shields.io/badge/Emulator%20Tables-13-orange?style=flat-square)

**Target:** `c:\Temp\TxGameDownload\MobileGamePCShared\lib\libanogs.so` (`elf32`, `arm`, SHA-256 `6debeb004cbd1a245ecc8ab6656324b6a4ef133166dfde5256a35a8978c21b9a`)  
**SDK Version:** `XCLOUD_VERSION_ACE_8.0.46.39829` (`8.0.46.39829`, `so:arm32`)

---

## 🧭 1. Architecture Overview: One Main Query + Multiple Background Scanners

> [!IMPORTANT]
> `libanogs.so` does **not** directly terminate or crash the process when an emulator is detected. Instead, it acts as a detection and telemetry layer with two parallel paths:
> 1. **Synchronous Game-Facing Query (`AnoSDKIoctl`):** The game client calls `AnoSDKIoctl` (command `10`) to receive `retval` and `emulator_name` before routing the player (e.g., to an emulator matchmaking pool or blocking access).
> 2. **Asynchronous Background & Server-Verified Scanners:** Multiple independent subsystems scan files, kernel modules, properties, and cloud-phone/KVM artifacts, queuing encrypted telemetry (`sub_110DDC` → `sub_10FDCA` → `AnoSDKGetReportData` / `tss_sdk_send_data_to_svr`) and notifying registered listeners (`AnoSDKRegistInfoListener`).

```mermaid
flowchart LR
    Game["🎮 Game Client"] -->|"AnoSDKIoctl (cmd 10)"| Ioctl["sub_E69A0 → loc_E38F0"]
    Ioctl -->|"retval=%d | emulator_name=%s"| Game

    Listener["🔔 AnoSDKRegistInfoListener"] -->|"sub_E67A0 (EmulatorScaner)"| Ioctl18["sub_E69A0 (cmd 18)"]
    Ioctl18 -->|"loc_E75B8"| Game

    Bg["⚙️ 0x18e080 Background Scan"] -->|"sub_388304 / sub_3883CC"| Rules["📦 13 Signature Tables (928 Rules)"]
    Rules -->|"sub_1492E0 + sub_37D934"| Eval["🔍 access / stat / prop checks"]
    Eval -->|"sub_18E3B8 → sub_110DDC(124)"| Queue["📡 sub_10FDCA Telemetry Queue"]
    Eval -->|"sub_1BEEC8 → sub_3497DC"| Store["🔒 sub_1BE128 + 1764"]
    Queue -->|"AnoSDKGetReportData / callback"| Server["☁️ ACE Backend Server"]
```

---

## 🎮 2. Synchronous Game-Facing & Listener Entrypoints

### 🔹 `AnoSDKIoctl` (`0xf4d74`) → `sub_E69A0` (`0xe69a0`)
`AnoSDKIoctl` is a control-flow-flattened wrapper forwarding to `sub_E69A0(cmd, arg)`. Inside `sub_E69A0`, emulator-related commands dispatch to `loc_E38F0` (`0xe38f0`):
- **`cmd == 10`:** Calls `loc_E38F0(10, v27, v34, 64, 0)`.
  - Returns integer status `v13` (`retval=%d`) and writes the detected emulator name into the 64-byte buffer `v34` (`|emulator_name=`).
  - Formatted output: `retval=%d|emulator_name=%s` (also associated with `IsEmulator2` at `0xCF008` offset `54286` / `54300`).
- **`cmd == 18`:** Calls `loc_E38F0(18, ...)` (used by `EmulatorScaner` / `sub_E67A0`).
- **`cmd == 45`:** Calls `loc_E38F0(45, v27, 0, 0, 0)`.

### 🔹 `AnoSDKRegistInfoListener` (`0xf7070`) → `sub_E67A0` (`0xe67a0`)
1. `AnoSDKRegistInfoListener` allocates an 8-byte listener object (`sub_3A3AD4(8)`), stores the callback pointer at offset `+4`, and passes it to `sub_E67A0`.
2. `sub_E67A0` (which references `EmulatorScaner` at `0xCF008` offset `60365`) formats the argument using `sub_38E614(30842)`, invokes `sub_E69A0` with `cmd == 18`, and dispatches the result to `loc_E75B8`.

### 🔹 `loc_E38F0` (`0xe38f0`)
Core IOCTL/pipe dispatcher called by `sub_E69A0` and `sub_EAEAA` (`AnoSDKOnRecvSignature`). Reads global state from `sub_1BE128() + 0x46C` and handles host/emulator pipe operations (`ilc_open_pipe`, `ctl:ilc_open_pipe`, `ilc_recv_pipe`, `ilc_close_pipe`).

---

## ⚙️ 3. 13-Table PC / x86 Emulator Signature Engine

### 📋 Call Chain & Function Roles

| Function | Address | Size | Role |
| :--- | :--- | :---: | :--- |
| Caller block | `0x18e080` | — | Allocates list header at `[SP+0x138]`, calls `sub_388304`, then iterates entries |
| `sub_388304` | `0x388304` | — | Clears list (`sub_3883AA`), decrypts 10 emulator names, calls `sub_3883CC`, appends enabled descriptors via `sub_3887E0` |
| `sub_3883AA` | `0x3883aa` | — | Frees any existing linked-list nodes (`sub_33C320`) and zeroes list head/tail/count |
| `sub_3883CC` | `0x3883cc` | — | Matches emulator name (`sub_35D306`), checks if enabled (`sub_140AFC` + `sub_140D28`), populates `0x4C`-byte descriptor |
| `sub_3887E0` | `0x3887e0` | — | Allocates `84`-byte list node (`sub_33C24C(84)`), copies `0x4C`-byte descriptor into `node + 8`, links into list |
| `sub_1492E0` | `0x1492e0` | — | Decrypts individual signature strings from `.rodata` blobs using a 36-byte repeating XOR key |
| `sub_37D934` | `0x37d934` | — | Evaluates decrypted path existence via `sub_36CA8E(path, 0) == 0 \|\| sub_36CA8A(path, &st) == 0` (`access` / `stat`) |
| `sub_18E3B8` | `0x18e3b8` | 200 | Iterates matched rule lists (`v11[18]`), sums hits per emulator, formats summary, reports via `sub_110DDC(124, v12)` |
| `sub_18D8A4` | `0x18d8a4` | 120 | Calls `sub_3883CC` for `builtin_emu` (`sub_39045C(16380)`) |
| `sub_1AE372` | `0x1ae372` | 42 | Wrapper calling `sub_3883CC` with arguments from `sub_10D0FA` and returning via `sub_10D126` |
| `sub_18FE44` | `0x18fe44` | — | Cleans up `84`-byte nodes (`sub_38882A` + `sub_33C320(v1, 84)`) |

### 🧩 `0x4C`-Byte Emulator Descriptor Layout (`sub_3883CC`)
Populated into `R4` when `sub_140D28(sub_140AFC(), name, 1, 1) != 0`:
- **`+0x00 .. +0x3F` (64 bytes):** Emulator name string (copied via `sub_35D57A`)
- **`+0x40` (4 bytes):** Pointer to encrypted signature blob in `.rodata` (`R9`)
- **`+0x44` (4 bytes):** Pointer to `uint32_t` offset index table in `.rodata` (`R8`)
- **`+0x48` (4 bytes):** Number of signature rules (`R6`)

### 🔑 Rule Decryption (`sub_1492E0` @ `0x1492e0`)
> [!NOTE]
> Every signature entry across all 13 emulator tables is encrypted with the same 36-byte repeating XOR key:  
> `"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"` (decoded via `sub_38FDFC(30872)`).

Entry format at `blob + index[i]`:
- `byte[0]` = `length`
- `byte[1]` = flag/seed byte
- `byte[2 .. 2+length-1]` XORed with `key[j % 36]`

### 📡 Post-Detection Reporting (`sub_18E3B8`, `sub_110DDC`, `sub_1BEEC8`)
- `sub_18E3B8` (`0x18e3b8`): Checks `*(a1 + 145) == 0` and `sub_14898C(10) != 0`, sums `sub_37D934(v10[2])` across `v11[18]`, formats hit counts, and calls `sub_110DDC(124, v12)`.
- `sub_110DDC` (`0x110ddc`): Validates `1 <= report_id <= 152` and calls `sub_10FDCA` (`0x10fdca`), which queues the encrypted report into `sub_1BE128` / `sub_1BE5EC` for `AnoSDKGetReportData` / `tss_sdk_send_data_to_svr`.
- `sub_1BEEC8` (`0x1beec8`, called at `0x18e390`): Encodes/hashes the detection string (`sub_3497DC`) and stores it in `sub_1BE128() + 1764` under mutex (`sub_37C944`).

---

## 📦 4. Tier 1: `builtin_emu` Multi-Signal Rules (`unk_C29E8` / `unk_C5890`, 73 Rules)

`builtin_emu` stores structured multi-signal rules in the format:  
`name=<Emulator>|type_0=<T>|data_0=<Value>|type_1=<T>|data_1=<Value>|...`

- **`type=1`:** File, socket, or init `.rc` path existence
- **`type=2`:** Android system property (`__system_property_get`)
- **`type=3`:** Installed package / app identifier

| Emulator | Observed Indicators in `unk_C29E8` |
| :--- | :--- |
| **Netease (MuMu)** | `/system/bin/nemuVM-prop`, `/x86.prop`, `init.svc.nemu-service: `, `/data/data/com.netease.nemu_android_launcher.nemu` |
| **XiaoYao (MEmu)** | `/system/bin/microvirt-prop`, `/system/lib/libmicrovirt.so`, `init.svc.vbox86-setup: `, `init.svc.microvirtd: `, `/data/data/com.microvirt.launcher` |
| **Nox** | `/system/lib/libnoxd.so`, `/system/bin/nox-prop`, `init.svc.noxd: ` |
| **51** | `/x86.prop`, `/init.x86.rc`, `ro.product.oem: 51mnq`, `/data/data/com.anddoes.launcher` |
| **KaopuTianTian** | `/system/bin/ttVM-prop`, `/init.ttVM_x86.rc`, `/system/lib/libKaopuSdk.so`, `init.svc.ttVM_x86-setup: `, `/data/data/com.kapou.launcher` |
| **KaopuBlueStacks** | `/system/lib/libKaopuSdk.so`, `/init.x86.rc`, `/x86.prop`, `/data/data/com.kapou.launcher` |
| **Sina** | `/system/lib/libc_malloc_debug_qemu.so`, `/init.x86.rc`, `/x86.prop`, `/data/data/org.adwfreak.launcher` |
| **StartLight** | `/system/bin/droid4x-prop`, `/system/lib/libdroid4x.so`, `/init.vbox86.rc`, `init.svc.droid4x: `, `/data/data/com.starlight.helper.task` |
| **9981** | `/system/lib/libdroidbox-ril.so`, `/system/bin/droidbox-prop`, `/init.droidbox.rc`, `ro.kernel.droidbox: `, `/data/data/com.droidbox.market` |
| **DuoWan / QingTing / YZZ** | `/init.x86.rc`, `/x86.prop`, `/data/data/com.duowan.coreserver`, `/data/data/com.pop.store`, `/data/data/cn.yzz.app.launcher` |
| **ChangWan** | `/system/bin/androVM-prop`, `/dev/socket/genyd`, `/init.vbox86p.rc`, `init.svc.vbox86-setup: `, `/data/data/cn.itools.vm.launcher` |
| **LeiDian (LDPlayer)** | `/system/lib/libc_malloc_debug_qemu.so`, `/system/lib/libldutils.so`, `/init.android_x86.rc`, `init.svc.ldinit: `, `com.android.flysilkworm` |
| **TianTian** | `/system/bin/ttVM-prop`, `/init.ttVM_x86.rc`, `init.svc.ttVM_x86-setup: `, `/data/data/com.tiantian.ime` |

---

## 🔍 5. Tier 2: 12 Per-Emulator Deep Signature Tables (`0xC59B4–0xCE438`)

Total of **855** file/kernel-module paths across 12 tables:

| Emulator ID | Name Decryptor & `0xCF008` Offset | Blob / Index | Count | Observed Decoded Paths |
| :--- | :--- | :--- | :---: | :--- |
| `builtin_emu` | `sub_39045C(16380)` | `0xC29E8` / `0xC5890` | 73 | Multi-signal rules (see Section 4) |
| `LeiDianX86` | `sub_390EB8(16093)` | `0xC59B4` / `0xC6E80` | 130 | `/sys/module/ablk_helper/*`, `/sys/module/aes_i586/*`, `/sys/module/aesni_intel/*`, `/sys/module/binfmt_misc/*` |
| `OurPlayX86` | `sub_390F84(0x400A)` (`sub_3901F8(58977)`) | `0xCC1A8` / `0xCD9D0` | 117 | `/system/app/TencentIME/oat/x86_64/*`, `/system/app/TencentLauncher/oat/x86_64/*`, `/apex/com.android.art@319999900/javalib/x86/*` |
| `BlueStacksX86` | `sub_3909F0(0x3F9F)` (`sub_38CAFC(16308)`) | `0xCB1AC` / `0xCBFE4` | 113 | `/data/.propfile`, `/data/.abipropfile`, `/data/.bhdpropfile`, `/system/bin/OpenglService`, `/system/bin/appstatsd`, `/system/bin/bindmount`, `/system/bin/enableArmBinFormat`, `/system/bin/keymap` |
| `NeteaseX86` | `sub_38DBB8(0x3F01)` (`sub_38EADC(16148)`) | `0xC77D4` / `0xC88D4` | 112 | `/fstab.cancro`, `/fstab.cancro_assistant`, `/init.cancro_assistant.rc`, `/ueventd.cancro.rc`, `/fstab.cancro_x64`, `/init.cancro_x64.rc`, `/ueventd.cancro_x64.rc`, `/sys/module/nemuguest/*` |
| `TencentX86` | `sub_38F13C(0x3F80)` (`sub_38FF94(16274)`) | `0xCA3D0` / `0xCB034` | 94 | `/dev/com.android.superuser.daemon/`, `/sbin/v86d`, `/system/app/LauncherEx.apk`, `/system/app/tinput.apk`, `/system/bin/fstest`, `/system/bin/genyd`, `/system/lib/hw/gralloc.emulation.so`, `/system/lib/zvm/qkim.so`, `/system/usr/idc/androVM_Virtual_Input.idc`, `/system/usr/keylayout/androVM_Virtual_Input.kl`, `/system/app/LauncherEx/lib/x86/` |
| `TianTianX86` | `sub_390DEC(0x3F40)` (`sub_38CD60(16211)`) | `0xC90DC` / `0xC9A8C` | 74 | `/ueventd.ttVM_x86.rc`, `/sys/devices/virtual/misc/ttipc_clipboard/`, `/sys/devices/virtual/misc/ttipc_ime/`, `/sys/devices/virtual/misc/ttipc_sensor/`, `/sys/devices/virtual/misc/ttipc_ttadb/`, `/sys/devices/virtual/misc/ttipc_zkop/`, `/sys/devices/virtual/misc/vboxpci/`, `/sys/module/b43legacy/*`, `/sys/module/pch_dma/*` |
| `LuDaShiX86` | `sub_38D888(0x3F61)` (`sub_38E6E0(16243)`) | `0xC9BB4` / `0xCA2F8` | 54 | `/fstab.ludashi`, `/ueventd.ludashi.rc`, `/sys/module/vboxvideo/*`, `/system/app/LudashiAccount/*` |
| `XiaoYaoX86` | `sub_38F538(0x3F21)` (`sub_390390(16179)`) | `0xC8A94` / `0xC900C` | 52 | `/dev/.daemon/`, `/dev/cpuset/power_hal/`, `/fstab.intel`, `/sys/devices/virtual/misc/ttyS4/`, `/sys/devices/virtual/misc/ttyS5/`, `/sys/module/mg/*` |
| `TencentAoYYB` | `sub_38D7BC(16424)` | `0xCDBA4` / `0xCE390` | 42 | `/system_ext/apex/com.microsoft.windows.framework/*`, `/system_ext/etc/permissions/privapp-permissions-windows.xml`, `/vendor/lib/arm/android.frameworks.bufferhub@1.1.so`, `/vendor/lib/arm/android.frameworks.vr.composer@2.0.so`, `/vendor/lib/hw/android.hardware.health@2.0-impl-2.1-windows.so`, `/vendor/lib/hw/audio.primary.windows.so` |
| `NoxX86` | `sub_38C964(0x3EEA)` (`sub_38D48C(16120)`) | `0xC7088` / `0xC7730` | 41 | `/system/app/AmazeFileManager/*`, `/system/app/GmsInstaller/`, `/system/app/Launcher/lib/x86/`, `/system/framework/oat/x86_64/com.google.android.maps.odex`, `/system/lib/libvphone_xl_thunder_iface.so`, `/system/vendor/etc/lib/libhoudini.so` |
| `Win11X86` / `GoogleX86` | `sub_38ED40(0x3FDF)` (`sub_38E47C(16340)`, `sub_38FACC(16368)`) | `0xCE438` / `0xCE4F4` | 5 | `/system/lib/libplayevents.so`, `/system/lib/play_events_aidl-V1-ndk_platform.so`, `/vendor/lib/libkll.so`, `/vendor/lib/libplayevents.so`, `/vendor/lib/play_events_aidl-V1-ndk_platform.so` |

---

## ☁️ 6. Cloud-Phone, KVM & Rockchip Server Detection

`sub_1A4D08` (`0x1a4d08`) decrypts cloud-phone properties (`sub_38FA00(58367)`, `sub_390EB8(58393)`, `sub_38D624(58422)`, `sub_38EE0C(58452)`, `sub_390ABC(58488)`, `sub_38C964(58506)`, `sub_38DD50(52831)`) and dispatches via `sub_1A4B40` (`0x1a4b40`).

| Category | Decoded Indicators in `0xCF008` (`56172–59000`) |
| :--- | :--- |
| **Cloud-Phone Providers & Engines** | `LeiDianYun`, `ShuangZiXinYun`, `UnKnownYun`, `ro.vendor.platform: cloudmatrix3`, `ro.boottime.cloudAppEngine`, `ro.com.cph.vpn.changed`, `com.cph.media_engine.version`, `com.cph.disable_fb_permission`, `/system/lib/libCPHVideoEngine.so`, `/system/lib/libCPHVmiAudioRecord.so`, `libweshoothd.so`, `/dev/qqgame-socket` |
| **KVM & Rockchip Virtualization** | `/sys/module/kvm/parameters/halt_poll_ns`, `/sys/module/rockchip_charger_manager`, `/system/lib64/librockit.so`, `/sys/class/misc/rga`, `ro.rk.bt_enable`, `ro.rk.flash_enable`, `ro.rk.hdmi_enable`, `ro.rksdk.version` |

---

## 🔗 7. Supporting x86, Property Enumeration & Host IPC

- **Full Property Enumeration (`sub_383044` @ `0x383044`, called by `sub_1AE3E0` @ `0x1ae3e0`):** Loops over all Android system properties using `__system_property_find_nth` and `__system_property_read`, allowing arbitrary `ro.*` inspection by rules.
- **x86 Environment & Telemetry Flags (`0xCF008`):** `is_x86_env` (`7951`), `x86_module_cnt` (`13193`), `emu_crash_all` (`13258`), `nox_tp` (`44069`), `root=%d|x86=%d|apk_cnt=%d|adb=%d|machine=%s|sys_ver=%s|root_record=%d` (`32751`).
- **Host / Emulator IPC (`loc_E38F0`, `sub_373830`):** `ilc_open_pipe`, `ctl:ilc_open_pipe`, `ilc_recv_pipe`, `ilc_close_pipe`, `foo_game_ipc`, `FooGameClientIPC`.
