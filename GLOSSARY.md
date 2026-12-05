# OwO Print

100% local, LAN-only 3D printer control, headless slicing wrapper, live bed camera/telemetry WebView (`owo ui print`), and Pillar 5 MCP server for Apple Silicon Macs targeting **Bambu Lab H2C (Vortek multi-hotend)** and extensible LAN printers.

## Language

**Printer**:
A LAN-attached physical 3D printer configured under `[printers.<id>]` in `~/.config/owo/print.toml` with a pinned RFC 1918 or link-local IPv4 address (`LanPrinterIp`), serial number, model, and protocol backend (`PrinterBackend`).
_Avoid_: Node, endpoint, cloud device, remote host

**Printer ID**:
The canonical lowercase identifier (`PrinterId`, matching `^[a-z0-9][a-z0-9_-]{0,31}$`) that uniquely names a Printer in `~/.config/owo/print.toml`, CLI flags, MCP calls, and macOS Keychain lookups.
_Avoid_: Name, slug, alias, handle

**LAN Printer IP**:
A validated, pinned IPv4 literal (`LanPrinterIp`) strictly inside RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) or IPv4 link-local (`169.254.0.0/16`). Public IPs, CGNAT, cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`), loopback, IPv6-mapped addresses, and DNS hostnames are rejected fail-closed.
_Avoid_: Hostname, URL, remote IP, cloud address

**Access Code**:
The per-printer Bambu LAN-Only authentication secret stored exclusively in macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`) — never written to `~/.config/owo/print.toml`, logs, or MCP payloads.
_Avoid_: Password, API key, cloud token

**Slicer Backend**:
A local headless CLI slicing adapter (`SlicerBackend` trait) wrapping an existing user-installed **`OrcaSlicer`** or **`BambuStudio`** binary via direct argv execution to produce `.gcode.3mf` print packages and metadata.
_Avoid_: Built-in slicer, toolpath engine, cloud slicer

**Vortek Hotend**:
An individually selectable hotend/nozzle assembly on a multi-hotend Bambu Lab H2C toolhead, tracked alongside AMS trays so nozzle diameter, material, and temperature mappings are verified before printing.
_Avoid_: Extruder slot, generic nozzle

**Physical Safety Gate**:
The mandatory Pillar 5 `prompt-user` barrier covering `start_print`, `set_temps`, `stop_print`, and `send_gcode`. Every physical action stages a 1-click human **Micro-Approval Card** in `owo ui print` showing a fresh bed camera frame, current/target temperatures, and Vortek/AMS filament mapping before transmitting any printer command.
_Avoid_: Confirmation popup, warning dialog, bypass flag
