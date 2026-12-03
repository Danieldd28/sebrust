<div align="center">
  <img src="assets/icons/safe-exam-browser.png" alt="Safe Exam Browser for Linux" width="120" />
  <h1>Safe Exam Browser for Linux</h1>
  <p>A lightweight, Linux-native Safe Exam Browser client written in Rust with GTK3, WebKitGTK 4.1, hardware-accelerated cryptography, and kernel-level anti-cheat lockdown.</p>
</div>

## Overview

**Safe Exam Browser for Linux** is a native Rust desktop client compatible with SEB `3.10.x` exam configurations, LMS `seb://` / `sebs://` flows, SEB Server invigilation, and Screen Proctoring. Built exclusively for Linux (**Wayland** and **X11**), it links directly against native Linux system libraries via lazy dynamic loading and hardware SIMD/SHA-NI routines to keep binary size, memory usage, and dependency footprint minimal.

## Capabilities

- **Full `.seb` Configuration & LMS SSO Support**
  - Decodes local and remote `.seb` containers (`plnd`, `pswd`, `pwcc`, `pkhs`, `phsk`, XML plist, and JSON), including RNCryptor v2, gzip, and PKCS#12/RSA client certificates stored in Secret Service (`libsecret-1`).
  - Supports `seb://` and `sebs://` reconfiguration links and Moodle/IdP `LoadWithBrowser` SSO transitions while preserving authenticated browser cookies.
  - Computes canonical `ConfigKey` and `BrowserExamKey` hashes and injects `X-SafeExamBrowser-ConfigKeyHash`, `X-SafeExamBrowser-RequestHash`, and `Accept-Language` headers on same-host requests through the out-of-process WebKitGTK Web Extension (`libseb_web_extension.so`), alongside the `window.SafeExamBrowser.security` JS API.
  - Renders protected PDFs directly in-process via lazy-loaded `libpoppler-glib`.

- **Privilege-Separated Kernel Lockdown (`safe-exam-browser-lockdown`)**
  - The browser shell (`safe-exam-browser`) strictly refuses to run as `root`; kernel lockdown runs in a dedicated helper spawned on demand via Polkit (`pkexec`) or `doas`.
  - Two-phase startup runs a stack-buffered `/proc` pre-flight prohibited-process scan before grabbing input devices, letting examinees close blocked applications cleanly.
  - Intercepts OS escape shortcuts (`Alt+Tab`, `Alt+F1..F24`, `Ctrl+Alt+*`, `Super`, `PrintScreen`, media/launcher keys) via Linux `evdev` / `uinput`, maps `Super+A` to the SEB Action Center, and drives SEB's built-in `Alt+Tab` window switcher.
  - Suppresses 3- and 4-finger OS touchpad gestures while cloning physical touchpad identity so system scroll/tap/acceleration preferences remain intact.
  - Protected by a triple fail-safe unlock (`PR_SET_PDEATHSIG(SIGTERM)`, `stdin` EOF detection, and a 6-second heartbeat watchdog).

- **High-Performance Native Linux Runtime (`seb-native`)**
  - Hardware-accelerated x86_64 SHA-NI (`SHA-256`, `HMAC-SHA256`, `SHA-1`, and 2-way interleaved `PBKDF2-HMAC-SHA1`) with automatic scalar fallback, plus Linux `getrandom(2)` CSPRNG.
  - Lazy `dlopen` bindings for `libcrypto`, `libcurl` (HTTP/2), `libz`, `libsecret-1`, `libpulse`, `libturbojpeg`, `libpng16`, and `libpoppler-glib`.
  - Fast main-frame and subresource URL filter (`seb-filter`) with zero-allocation wildcard matching and compiled `RegexSet` evaluation.

- **Desktop Shell & System Integration**
  - Frameless fullscreen multi-pane browser workspace with Aero Snap, 8-edge resize, taskbar, Action Center, isolated cross-pane clipboard, and live application log viewer.
  - Native Linux hardware integration via GIO `GDBusConnection` (`NetworkManager`/`iwd` Wi-Fi management, `systemd-logind`/`elogind`/`ScreenSaver` power inhibition, `UPower`, `locale1`, XDG Camera Portal), persistent `libpulse` audio controls, `sysfs` battery monitoring, and `x11rb` XKB/window controls.

- **SEB Server & Screen Proctoring**
  - Non-blocking SEB Server v1 OAuth2 client with handshake, exam selection, ping/instruction loop (`SEB_QUIT`, `SEB_FORCE_LOCK_SCREEN`, `SEB_PROCTORING`, raise/lower hand, telemetry/log reporting), and automatic LMS user identification.
  - Window-only Screen Proctoring (never full OS screen) using Cairo + WebView snapshots, AVX2 pixel swizzle/downscale/quantization, `libturbojpeg`/`libpng16` encoding, and AES-GCM encrypted disk spillover caching.
  - Embedded WebRTC live proctoring panes (Jitsi Meet and Zoom Web).

- **Local Automation & Page Bridge (`seb-api` & `--windowed` Bridge)**
  - Includes `seb-api` for programmatic `.seb` config inspection/editing, SEB Server provisioning, and CDP-driven browser automation.
  - In `--windowed` mode (disabled during lockdown), `safe-exam-browser` exposes a loopback JSON HTTP bridge (`127.0.0.1:8917`) for inspecting and interacting with the live WebKitGTK page (see [`docs/seb-bridge.md`](docs/seb-bridge.md)).

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| `crates/seb-app` | Fullscreen GTK3 shell, WebKitGTK 4.1 `BrowserPane`, taskbar, Action Center, internal `Alt+Tab` switcher, dialogs, inline PDF viewer, and windowed loopback bridge |
| `crates/seb-native` | Zero-bloat Linux primitives: SHA-NI/scalar crypto, lazy `dlopen` (`libcrypto`, `libcurl`, `libz`, `libsecret-1`), RFC 3986 URL parser, and `libc` local time formatting |
| `crates/seb-config` | `.seb` plist/JSON/RNCryptor v2/PKCS#12/RSA decoding, validation, and canonical `ConfigKey` / `BrowserExamKey` generation |
| `crates/seb-filter` | Main-frame & subresource URL filter rules (`RegexSet` + wildcard matcher) and `.seb` configuration resource detection |
| `crates/seb-security` | Runtime integrity (`SessionIntegrityStore`), VM/debugger/DRM display verification, GIO `login1` power inhibition, and `LockdownClient` IPC |
| `crates/seb-lockdown-helper` | Privileged `evdev`/`uinput` keyboard & touchpad gesture filter and stack-buffered `/proc` process scanner |
| `crates/seb-platform` | Native Linux hardware monitoring: persistent `libpulse` audio, `sysfs`/`UPower` battery, GIO `NetworkManager`/`iwd` Wi-Fi, XKB/D-Bus keyboard layouts, and Camera Portal |
| `crates/seb-proctoring` | Window-only Screen Proctoring pipeline: AVX2 resize/quantize, `libturbojpeg`/`libpng16` encoding, AES-GCM disk cache, and SPS uploader |
| `crates/seb-server` | SEB Server v1 OAuth2 client, handshake, ping/instruction polling, and same-origin URL sanitization |
| `crates/seb-web-extension` | WebKitGTK 4.1 `cdylib` injecting SEB key hashes and enforcing subresource URL filters inside `WebKitWebProcess` |
| `crates/seb-api` | Native SEB automation CLI & HTTP service (`.seb` config manipulation, SEB Server provisioning, and CDP browser control) |

## System Requirements

- **OS:** Linux (Wayland or X11)
- **Build Toolchain:** Rust (`edition = 2021`), Cargo, `pkg-config`, C linker
- **Runtime / System Libraries:** `gtk3`, `webkit2gtk-4.1`, `libsoup-3.0`, `gio-2.0`, `openssl` (`libcrypto`), `curl` (`libcurl`), `zlib`, `libsecret`, `libpulse`, `libjpeg-turbo`, `libpng`, `poppler-glib`, `polkit` (or `doas`), `gst-plugins-base`, and `gst-plugins-good`

Install dependencies automatically on supported distros:

```bash
./scripts/dependencies.sh --build
```

## Building from Source

- **Production User Build** (mandatory kernel anti-cheat lockdown, no dev bypass flags):
  ```bash
  ./scripts/build.sh
  ```
- **Dev Build** (enables `--dev-bypass` and `--anti-cheat` flags for local testing):
  ```bash
  ./scripts/build.sh --dev
  ```

Compiled artifacts are placed in `build/bin/`:
- `build/bin/safe-exam-browser`
- `build/bin/safe-exam-browser-lockdown`
- `build/bin/libseb_web_extension.so`

To build `seb-api`:

```bash
cargo build --release -p seb-api
```

## Usage

Never run `safe-exam-browser` with `sudo`.

```bash
# Launch default session
./build/bin/safe-exam-browser

# Open a local .seb or JSON configuration
./build/bin/safe-exam-browser /path/to/exam.seb
./build/bin/safe-exam-browser --windowed --config examples/minimal-config.json

# Open an exam via seb:// or sebs:// link
./build/bin/safe-exam-browser "sebs://lms.example.edu/mod/quiz/accessrule/seb/config.php?cmid=12345"
```

### CLI Options

| Flag | Description |
| --- | --- |
| `-h`, `--help` | Print CLI usage and exit |
| `-v`, `--version` | Print application and SEB compatibility version |
| `-c`, `--config <file>` | Load settings from a local `.seb` / JSON file or URL |
| `--windowed` | Convenience resizable `1280x800` mode without kernel lockdown (enables loopback page bridge) |
| `--dev-bypass` | *(Dev Build only)* Skip root, power-inhibitor, and runtime security checks |
| `--anti-cheat` | *(Dev Build only)* Opt into kernel lockdown in Dev Build |

## Packaging

- **Arch Linux (`PKGBUILD`):**
  ```bash
  cd packaging/arch && makepkg -si
  ```
- **Multi-Distro Packages (`.deb`, `.rpm`, `.tar.gz` via Docker):**
  ```bash
  ./scripts/build-release.sh --all
  ```

## Testing

```bash
cargo test --workspace
```

## License

Licensed under the **Mozilla Public License 2.0 (`MPL-2.0`)**. See [`LICENSE`](LICENSE) for details.
