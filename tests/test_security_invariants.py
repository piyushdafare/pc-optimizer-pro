#!/usr/bin/env python3
"""Security invariant & cross-platform protocol verification suite (stdlib only).

Runnable with:
    python -m unittest discover -s tests -v
    python -m unittest tests/test_security_invariants.py -v
"""

from __future__ import annotations

import json
import struct
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
BRAND_DIR = REPO_ROOT / "assets" / "brand"
AUDIT_SCRIPT = REPO_ROOT / "scripts" / "audit_banned_apis.ps1"
VECTORS_FILE = REPO_ROOT / "tests" / "protocol_vectors.json"

PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_RULE_FILE_BYTES = 24_000


def parse_png_chunks(data: bytes) -> Tuple[int, int, int, int, List[bytes]]:
    """Validate PNG signature + chunk CRCs and return (w, h, bit_depth, color_type, chunk_types)."""
    if not data.startswith(PNG_SIGNATURE):
        raise AssertionError("Missing valid PNG signature")
    pos = len(PNG_SIGNATURE)
    width = height = bit_depth = color_type = -1
    chunk_types: List[bytes] = []

    while pos < len(data):
        if pos + 8 > len(data):
            raise AssertionError("Truncated PNG chunk header")
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        payload_start = pos + 8
        payload_end = payload_start + length
        crc_end = payload_end + 4
        if crc_end > len(data):
            raise AssertionError(f"Truncated PNG chunk body for {ctype!r}")
        payload = data[payload_start:payload_end]
        actual_crc = struct.unpack(">I", data[payload_end:crc_end])[0]
        expected_crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        if actual_crc != expected_crc:
            raise AssertionError(
                f"CRC mismatch on chunk {ctype!r}: {actual_crc:#x} != {expected_crc:#x}"
            )
        chunk_types.append(ctype)
        if ctype == b"IHDR":
            if length != 13:
                raise AssertionError(f"Unexpected IHDR length: {length}")
            width, height, bit_depth, color_type = struct.unpack(">IIBB", payload[:10])
        pos = crc_end

    if b"IHDR" not in chunk_types or chunk_types[-1] != b"IEND":
        raise AssertionError(f"Invalid PNG chunk structure: {chunk_types!r}")
    return width, height, bit_depth, color_type, chunk_types


def encode_frame(payload: Dict[str, object], max_frame_bytes: int) -> bytes:
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(body) < 1 or len(body) > max_frame_bytes:
        raise ValueError(f"Frame length {len(body)} out of bounds [1, {max_frame_bytes}]")
    return struct.pack(">I", len(body)) + body


def decode_frame_header(header: bytes, max_frame_bytes: int) -> int:
    if len(header) != 4:
        raise ValueError("Frame header must be exactly 4 bytes")
    length = struct.unpack(">I", header)[0]
    if length < 1 or length > max_frame_bytes:
        raise ValueError(f"Frame length {length} outside allowed range [1, {max_frame_bytes}]")
    return length


def parse_yaml_frontmatter(text: str) -> Dict[str, str]:
    lines = text.splitlines()
    if len(lines) < 3 or lines[0].strip() != "---":
        raise AssertionError("Missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        raise AssertionError("Missing closing YAML frontmatter delimiter '---'")
    meta: Dict[str, str] = {}
    for raw in lines[1:end_idx]:
        if ":" in raw:
            k, v = raw.split(":", 1)
            meta[k.strip()] = v.strip()
    return meta


def run_audit(target_root: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(AUDIT_SCRIPT),
            "-RepoRoot",
            str(target_root),
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


class TestProtocolVectors(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors = json.loads(VECTORS_FILE.read_text(encoding="utf-8"))
        self.framing = self.vectors["framing"]
        self.max_bytes = int(self.framing["max_frame_bytes"])
        self.required_fields = self.vectors["required_request_fields"]

    def test_header_encoding_and_roundtrip(self) -> None:
        self.assertEqual(self.framing["length_prefix"], "u32_be")
        self.assertEqual(self.framing["header_bytes"], 4)
        self.assertEqual(self.max_bytes, 1_048_576)

        for ex in self.framing["examples"]:
            if "payload" not in ex:
                continue
            payload = ex["payload"]
            for field in self.required_fields:
                self.assertIn(field, payload, f"{ex['name']} missing {field}")
            self.assertEqual(payload["jsonrpc"], "2.0")
            self.assertEqual(payload["protocol_version"], 1)

            frame = encode_frame(payload, self.max_bytes)
            length = decode_frame_header(frame[:4], self.max_bytes)
            self.assertEqual(length, len(frame) - 4)
            decoded = json.loads(frame[4:].decode("utf-8"))
            self.assertEqual(decoded, payload)

    def test_frame_boundary_validation(self) -> None:
        for ex in self.framing["examples"]:
            if "frame_length" not in ex:
                continue
            header = struct.pack(">I", int(ex["frame_length"]))
            if ex["expected_valid"]:
                self.assertEqual(
                    decode_frame_header(header, self.max_bytes),
                    int(ex["frame_length"]),
                )
            else:
                with self.assertRaises(ValueError, msg=ex["name"]):
                    decode_frame_header(header, self.max_bytes)

        with self.assertRaises(ValueError):
            decode_frame_header(b"\x00\x01", self.max_bytes)

    def test_security_constraints_present(self) -> None:
        sec = self.vectors["security_constraints"]
        self.assertEqual(sec["named_pipe_path"], r"\\.\pipe\ApexOptService")
        self.assertEqual(sec["lan_transport"], "mTLS-1.3")
        self.assertFalse(sec["pre_auth_device_metadata_allowed"])
        self.assertEqual(sec["certificate_algorithm"], "Ed25519")
        self.assertEqual(sec["pairing_sas_digits"], 6)


class TestBrandAssets(unittest.TestCase):
    EXPECTED_PNGS = {
        "icon-32.png": (32, 32),
        "icon-128.png": (128, 128),
        "icon-256.png": (256, 256),
        "icon-512.png": (512, 512),
        "icon-128@2x.png": (256, 256),
        "StoreLogo.png": (50, 50),
        "Square44x44Logo.png": (44, 44),
        "Square150x150Logo.png": (150, 150),
        "Wide310x150Logo.png": (310, 150),
    }

    def test_png_magic_dimensions_and_crcs(self) -> None:
        for filename, (exp_w, exp_h) in self.EXPECTED_PNGS.items():
            path = BRAND_DIR / filename
            self.assertTrue(path.is_file(), f"Missing generated asset: {path}")
            raw = path.read_bytes()
            self.assertGreater(len(raw), 100, f"Asset suspiciously small: {filename}")
            w, h, bit_depth, color_type, _chunks = parse_png_chunks(raw)
            self.assertEqual((w, h), (exp_w, exp_h), f"Wrong dimensions for {filename}")
            self.assertEqual(bit_depth, 8, f"Expected 8-bit PNG for {filename}")
            self.assertEqual(color_type, 6, f"Expected RGBA PNG for {filename}")

    def test_wide_banner_wordmark_has_right_safe_margin(self) -> None:
        raw = (BRAND_DIR / "Wide310x150Logo.png").read_bytes()
        w, h, _bd, _ct, _chunks = parse_png_chunks(raw)
        self.assertEqual((w, h), (310, 150))

        # Inflate IDAT scanlines and check rightmost 12 columns contain zero bright title pixels
        pos = len(PNG_SIGNATURE)
        idat = bytearray()
        while pos < len(raw):
            length = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8]
            if ctype == b"IDAT":
                idat.extend(raw[pos + 8 : pos + 8 + length])
            pos += 12 + length
        decompressed = zlib.decompress(bytes(idat))
        stride = w * 4
        bright_in_margin = 0
        for y in range(h):
            row_start = y * (stride + 1)
            self.assertEqual(decompressed[row_start], 0, "Expected filter 0 scanlines")
            px_start = row_start + 1
            for x in range(w - 12, w):
                off = px_start + x * 4
                r, g, b, a = decompressed[off : off + 4]
                if a > 0 and max(r, g, b) > 120:
                    bright_in_margin += 1
        self.assertEqual(
            bright_in_margin,
            0,
            f"Detected {bright_in_margin} bright pixels in Wide310x150Logo right safe margin (possible clipping)",
        )

    def test_ico_header_and_embedded_pngs(self) -> None:
        ico_path = BRAND_DIR / "icon.ico"
        self.assertTrue(ico_path.is_file(), f"Missing ICO: {ico_path}")
        data = ico_path.read_bytes()
        self.assertGreaterEqual(len(data), 6)
        reserved, img_type, count = struct.unpack("<HHH", data[:6])
        self.assertEqual(reserved, 0)
        self.assertEqual(img_type, 1)
        self.assertEqual(count, 6)

        expected_sizes = [16, 32, 48, 64, 128, 256]
        found_sizes: List[int] = []
        for idx in range(count):
            entry_off = 6 + idx * 16
            ew, eh, _colors, _res, planes, bpp, size, offset = struct.unpack(
                "<BBBBHHII", data[entry_off : entry_off + 16]
            )
            dim_w = 256 if ew == 0 else ew
            dim_h = 256 if eh == 0 else eh
            self.assertEqual(dim_w, dim_h)
            self.assertEqual(planes, 1)
            self.assertEqual(bpp, 32)
            blob = data[offset : offset + size]
            self.assertEqual(len(blob), size)
            pw, ph, _bd, ct, _chunks = parse_png_chunks(blob)
            self.assertEqual((pw, ph), (dim_w, dim_h))
            self.assertEqual(ct, 6)
            found_sizes.append(dim_w)
        self.assertEqual(found_sizes, expected_sizes)

    def test_svgs_well_formed_and_banner_unclipped_title(self) -> None:
        logo_svg = (BRAND_DIR / "logo.svg").read_text(encoding="utf-8")
        banner_svg = (BRAND_DIR / "banner.svg").read_text(encoding="utf-8")
        logo_root = ET.fromstring(logo_svg)
        banner_root = ET.fromstring(banner_svg)
        self.assertTrue(logo_root.tag.endswith("svg"))
        self.assertTrue(banner_root.tag.endswith("svg"))
        self.assertEqual(banner_root.attrib.get("viewBox"), "0 0 620 300")
        self.assertIn("PC Optimizer Pro", banner_svg)


class TestGovernanceRules(unittest.TestCase):
    def test_agents_md_exists_and_under_budget(self) -> None:
        path = REPO_ROOT / "AGENTS.md"
        self.assertTrue(path.is_file())
        raw = path.read_bytes()
        self.assertLess(len(raw), MAX_RULE_FILE_BYTES)
        text = raw.decode("utf-8")
        for token in ("asInvoker", "Win" + "Ring0", "Empty" + "WorkingSet", "mTLS 1.3"):
            self.assertIn(token, text)

    def test_platform_guardrails_frontmatter_and_size(self) -> None:
        path = REPO_ROOT / ".agents" / "rules" / "platform-guardrails.md"
        self.assertTrue(path.is_file())
        raw = path.read_bytes()
        self.assertLess(len(raw), MAX_RULE_FILE_BYTES)
        meta = parse_yaml_frontmatter(raw.decode("utf-8"))
        self.assertEqual(meta.get("trigger"), "always_on")
        self.assertTrue(meta.get("description"))


class TestBannedApiAuditScript(unittest.TestCase):
    def setUp(self) -> None:
        self.assertTrue(AUDIT_SCRIPT.is_file(), f"Missing audit script: {AUDIT_SCRIPT}")

    def _write(self, root: Path, rel: str, content: str) -> None:
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def test_clean_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(root, "crates/opt-core/src/lib.rs", "pub fn version() -> u8 { 1 }\n")
            self._write(
                root,
                "apps/pc-desktop/src-tauri/app.manifest",
                '<requestedExecutionLevel level="asInvoker" uiAccess="false" />\n',
            )
            self._write(
                root,
                "apps/android/app/src/main/AndroidManifest.xml",
                '<application android:usesCleartextTraffic="false" />\n',
            )
            self._write(
                root,
                ".github/workflows/ci.yml",
                "steps:\n"
                "  - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2\n"
                "  - uses: ./.github/actions/local-helper\n",
            )
            res = run_audit(root)
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("Audit PASSED", res.stdout)

    def test_planted_banned_apis_all_fail(self) -> None:
        # Build banned fixtures dynamically so this test file stays clean
        cases = [
            ("winring0", "apps/pc-service/src/main.rs", f'let driver = "{"Win" + "Ring0" + "x64"}";\n', "BAN-WINRING0"),
            ("empty_ws", "apps/pc-service/src/mem.rs", f'fn f() {{ {"Empty" + "WorkingSet"}(h); }}\n', "BAN-EMPTY-WORKING-SET"),
            ("set_proc_ws", "apps/pc-service/src/mem.rs", f'fn f() {{ {"SetProcess" + "WorkingSetSize"}(h, -1, -1); }}\n', "BAN-SET-PROCESS-WS"),
            ("kill_bg", "apps/android/app/Main.kt", f'am.{"killBackground" + "Processes"}(pkg)\n', "BAN-KILL-BG-PROCESSES"),
            ("manage_ext", "apps/android/AndroidManifest.xml", f'<uses-permission android:name="android.permission.{"MANAGE_EXTERNAL" + "_STORAGE"}" />\n', "BAN-MANAGE-EXTERNAL-STORAGE"),
            ("desktop_admin", "apps/pc-desktop/src-tauri/app.manifest", f'<requestedExecutionLevel level="{"require" + "Administrator"}" />\n', "BAN-DESKTOP-ADMIN-MANIFEST"),
            ("defender_disable", "scripts/bad.ps1", f'{"Set-Mp" + "Preference"} -{"DisableRealtime" + "Monitoring"} $true\n', "BAN-DISABLE-DEFENDER"),
            ("cleartext_attr", "apps/android/AndroidManifest.xml", '<application android:usesCleartextTraffic="true" />\n', "BAN-CLEARTEXT-TRAFFIC"),
            ("cleartext_nsc", "apps/android/res/xml/network_security_config.xml", '<base-config cleartextTrafficPermitted="true" />\n', "BAN-CLEARTEXT-TRAFFIC"),
            ("unpinned_action", ".github/workflows/release.yml", "steps:\n  - uses: actions/checkout@v4\n", "BAN-UNPINNED-ACTION"),
            ("hardcoded_pw", "scripts/sign.ps1", f'$pw = "{"PCOpt" + "@123"}"\n', "BAN-HARDCODED-SECRET"),
            ("pem_header", "crates/opt-core/src/cert.rs", f'let k = "-----{"BEGIN RSA " + "PRIVATE KEY"}-----";\n', "BAN-PRIVATE-KEY-MATERIAL"),
        ]

        for name, rel, body, expected_rule in cases:
            with self.subTest(case=name):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    self._write(root, rel, body)
                    res = run_audit(root)
                    self.assertEqual(
                        res.returncode,
                        1,
                        f"Expected failure for {name}, got rc={res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}",
                    )
                    self.assertIn(expected_rule, res.stdout)

    def test_secret_files_fail(self) -> None:
        for ext in (".pfx", ".jks", ".keystore", ".p12", ".key"):
            with self.subTest(ext=ext):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    (root / f"dummy{ext}").write_bytes(b"not-a-real-key")
                    res = run_audit(root)
                    self.assertEqual(res.returncode, 1, f"Expected failure for {ext}")
                    self.assertIn("BAN-SECRET-FILE", res.stdout)

    def test_inline_audit_allow_in_negative_test_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "tests/policy_test.rs",
                f'assert!(!xml.contains("{"MANAGE_EXTERNAL" + "_STORAGE"}")); // audit-allow: negative manifest check\n',
            )
            res = run_audit(root)
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("AUDIT-ALLOW", res.stdout)
            self.assertIn("negative manifest check", res.stdout)

        # Ensure audit-allow NEVER suppresses hardcoded secrets or private keys
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write(
                root,
                "tests/secret_test.rs",
                f'let k = "-----{"BEGIN PRIVATE " + "KEY"}-----"; // audit-allow: should fail anyway\n',
            )
            res = run_audit(root)
            self.assertEqual(res.returncode, 1, f"Secrets must never be suppressed: {res.stdout}")
            self.assertIn("BAN-PRIVATE-KEY-MATERIAL", res.stdout)


if __name__ == "__main__":
    unittest.main()
