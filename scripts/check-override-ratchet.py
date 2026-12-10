#!/usr/bin/env python3
"""ADR-0001 native-first vetting & structural override ratchet gate for OwO Print.

Enforces the five non-regressing ceilings pinned in `scripts/override-ceiling.json`:
1. `max_unsafe_blocks`: `unsafe` tokens across `crates/*/src/`.
2. `max_handrolled_md5_cf`: hand-rolled MD5 or raw CoreFoundation FFI in `crates/*/src/`.
3. `max_silent_tx_drops`: `let _ = tx.send(...)` in `crates/owo-print-cli/src/ctl_client.rs`.
4. `max_rtsps_file_loc`: max LOC of any `.rs` file under `crates/owo-print-bambu/src/camera/`.
5. `max_service_file_loc`: max LOC of `service.rs` or any `.rs` file under `service/`.

Strips Rust comments, string literals, and char literals before scanning so
doc comments and error strings never false-positive.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys

UNSAFE_KW_RE = re.compile(r"\bunsafe\b")
HANDROLLED_MD5_RE = re.compile(r"\b0xd76a_?a478\b", re.IGNORECASE)
RAW_CF_FFI_RE = re.compile(
    r"\bfn\s+(?:CFStringCreateWithBytes|CFStringGetTypeID|CFNumberGetTypeID|"
    r"CFGetTypeID|CFStringGetCString|CFNumberGetValue|CFRelease)\s*\("
)
SILENT_TX_SEND_RE = re.compile(r"\blet\s+_\s*=\s*tx\.send\s*\(")


def is_ident_char(ch: str) -> bool:
    """Returns True for ASCII/Unicode identifier characters or underscore."""
    return ch.isalnum() or ch == "_"


def strip_rust_comments_and_strings(source: str) -> str:
    """Replaces Rust comments, string literals, and char literals with spaces while preserving line numbers."""
    n = len(source)
    i = 0
    out: list[str] = []

    if source.startswith("#!") and not source.startswith("#!["):
        newline = source.find("\n")
        if newline == -1:
            return ""
        out.append(" " * newline)
        out.append("\n")
        i = newline + 1

    while i < n:
        ch = source[i]

        # Raw string literals: r"...", r#"..."#, br#"..."#, cr#"..."#.
        if ch in ("r", "b", "c") and (i == 0 or not is_ident_char(source[i - 1])):
            j = i
            if ch in ("b", "c") and j + 1 < n and source[j + 1] == "r":
                j += 1
            if source[j] == "r":
                k = j + 1
                while k < n and source[k] == "#":
                    k += 1
                if k < n and source[k] == '"':
                    end_seq = '"' + "#" * (k - (j + 1))
                    i = k + 1
                    out.append(" ")
                    while i < n:
                        if source.startswith(end_seq, i):
                            i += len(end_seq)
                            break
                        if source[i] == "\n":
                            out.append("\n")
                        i += 1
                    continue

        # Byte or C string literals: b"...", c"...".
        if (
            ch in ("b", "c")
            and i + 1 < n
            and source[i + 1] == '"'
            and (i == 0 or not is_ident_char(source[i - 1]))
        ):
            i += 2
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        # Normal string literals: "...".
        if ch == '"':
            i += 1
            out.append(" ")
            while i < n:
                if source[i] == "\\":
                    if i + 1 < n and source[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if source[i] == "\n":
                    out.append("\n")
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue

        # Char and byte-char literals ('x', '\n', '"', b'x') vs lifetimes ('a).
        if ch == "'" or (
            ch == "b"
            and i + 1 < n
            and source[i + 1] == "'"
            and (i == 0 or not is_ident_char(source[i - 1]))
        ):
            quote_idx = i + 1 if ch == "b" else i
            if quote_idx + 2 < n and source[quote_idx + 1] == "\\":
                k = quote_idx + 3
                while k < n and source[k] not in ("'", "\n"):
                    k += 1
                if k < n and source[k] == "'":
                    out.append(" ")
                    i = k + 1
                    continue
            elif (
                quote_idx + 2 < n
                and source[quote_idx + 2] == "'"
                and source[quote_idx + 1] != "\n"
            ):
                out.append(" ")
                i = quote_idx + 3
                continue
            out.append(ch)
            i += 1
            continue

        # Line comments: //, ///, //!.
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        # Nested block comments: /* ... */.
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            out.append(" ")
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def validate_non_neg_int(config: dict, key: str, config_path: pathlib.Path) -> int | None:
    """Validates that `config[key]` is a non-negative integer (excluding bool)."""
    value = config.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        print(
            f"error: invalid `{key}` in {config_path} (expected non-negative int)",
            file=sys.stderr,
        )
        return None
    return value


def parse_args(argv: list[str]) -> argparse.Namespace:
    """Parses CLI flags for `--repo-root` and `--config`."""
    default_root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description="ADR-0001 override governance ratchet gate.")
    parser.add_argument(
        "--repo-root",
        type=pathlib.Path,
        default=default_root,
        help="Repository root containing `crates/` and `scripts/`.",
    )
    parser.add_argument(
        "--config",
        type=pathlib.Path,
        default=None,
        help="Path to override-ceiling.json (defaults to <repo-root>/scripts/override-ceiling.json).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Runs all ADR-0001 override governance ratchet checks."""
    args = parse_args(sys.argv[1:] if argv is None else argv)
    repo_root = args.repo_root.resolve()
    config_path = (
        args.config.resolve()
        if args.config is not None
        else (repo_root / "scripts" / "override-ceiling.json")
    )

    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        print(f"error: failed to read {config_path}: {err}", file=sys.stderr)
        return 2

    if not isinstance(config, dict):
        print(f"error: {config_path} must contain a JSON object", file=sys.stderr)
        return 2

    max_unsafe = validate_non_neg_int(config, "max_unsafe_blocks", config_path)
    max_handrolled = validate_non_neg_int(config, "max_handrolled_md5_cf", config_path)
    max_silent_tx = validate_non_neg_int(config, "max_silent_tx_drops", config_path)
    max_rtsps_loc = validate_non_neg_int(config, "max_rtsps_file_loc", config_path)
    max_service_loc = validate_non_neg_int(config, "max_service_file_loc", config_path)

    if any(
        v is None
        for v in (max_unsafe, max_handrolled, max_silent_tx, max_rtsps_loc, max_service_loc)
    ):
        return 2

    crates_dir = repo_root / "crates"
    if not crates_dir.is_dir():
        print(f"error: crates directory missing: {crates_dir}", file=sys.stderr)
        return 2

    src_files = sorted(
        p for p in crates_dir.rglob("*.rs") if "/src/" in p.relative_to(repo_root).as_posix()
    )
    if not src_files:
        print(f"error: no Rust source files found under {crates_dir}/*/src/", file=sys.stderr)
        return 2

    unsafe_total = 0
    unsafe_by_file: dict[str, int] = {}
    handrolled_hits: list[str] = []
    silent_tx_lines: list[int] = []
    rtsps_max_loc = 0
    rtsps_max_file = ""
    service_max_loc = 0
    service_max_file = ""

    for full_path in src_files:
        rel_path = full_path.relative_to(repo_root).as_posix()
        try:
            source = full_path.read_text(encoding="utf-8")
        except OSError as err:
            print(f"error: failed to read {rel_path}: {err}", file=sys.stderr)
            return 2

        stripped = strip_rust_comments_and_strings(source)
        line_count = len(source.splitlines())

        # 1. unsafe count across crates/*/src/.
        file_unsafe = len(UNSAFE_KW_RE.findall(stripped))
        if file_unsafe:
            unsafe_total += file_unsafe
            unsafe_by_file[rel_path] = file_unsafe

        # 2. Hand-rolled MD5 and raw CoreFoundation FFI.
        if HANDROLLED_MD5_RE.search(stripped):
            handrolled_hits.append(f"{rel_path}: hand-rolled MD5")
        if RAW_CF_FFI_RE.search(stripped):
            handrolled_hits.append(f"{rel_path}: raw CoreFoundation extern FFI")

        # 3. Silent tx.send drops in ctl_client.rs.
        if rel_path == "crates/owo-print-cli/src/ctl_client.rs":
            for line_no, line in enumerate(stripped.splitlines(), start=1):
                if SILENT_TX_SEND_RE.search(line):
                    silent_tx_lines.append(line_no)

        # 4. camera/ max file LOC.
        if rel_path.startswith("crates/owo-print-bambu/src/camera/"):
            if line_count > rtsps_max_loc:
                rtsps_max_loc = line_count
                rtsps_max_file = rel_path

        # 5. service.rs / service/ max file LOC.
        if rel_path == "crates/owo-print-cli/src/service.rs" or rel_path.startswith(
            "crates/owo-print-cli/src/service/"
        ):
            if line_count > service_max_loc:
                service_max_loc = line_count
                service_max_file = rel_path

    if not rtsps_max_file or not service_max_file:
        print(
            "error: expected camera/ and service module files to exist under crates/",
            file=sys.stderr,
        )
        return 2

    errors: list[str] = []
    hints: list[str] = []

    def check_ceiling(
        name: str, actual: int, ceiling: int, detail: str = ""
    ) -> None:
        if actual > ceiling:
            suffix = f" ({detail})" if detail else ""
            errors.append(f"{name} breach: {actual} exceeds ceiling {ceiling}{suffix}")
        elif actual < ceiling:
            hints.append(f"ratchet-down hint: lower {name} from {ceiling} to {actual}")

    check_ceiling(
        "max_unsafe_blocks",
        unsafe_total,
        max_unsafe,
        ", ".join(f"{k}={v}" for k, v in sorted(unsafe_by_file.items())),
    )
    check_ceiling(
        "max_handrolled_md5_cf",
        len(handrolled_hits),
        max_handrolled,
        "; ".join(handrolled_hits),
    )
    check_ceiling(
        "max_silent_tx_drops",
        len(silent_tx_lines),
        max_silent_tx,
        ", ".join(f"L{ln}" for ln in silent_tx_lines),
    )
    check_ceiling("max_rtsps_file_loc", rtsps_max_loc, max_rtsps_loc, rtsps_max_file)
    check_ceiling("max_service_file_loc", service_max_loc, max_service_loc, service_max_file)

    if errors:
        print("override-ratchet failed (ADR-0001):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"override-ratchet ok: unsafe={unsafe_total}/{max_unsafe}, "
        f"handrolled_md5_cf={len(handrolled_hits)}/{max_handrolled}, "
        f"silent_tx_drops={len(silent_tx_lines)}/{max_silent_tx}, "
        f"rtsps_max_loc={rtsps_max_loc}/{max_rtsps_loc} [{rtsps_max_file}], "
        f"service_max_loc={service_max_loc}/{max_service_loc} [{service_max_file}] "
        f"(scanned {len(src_files)} .rs files)"
    )
    for hint in hints:
        print(f"  {hint}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
