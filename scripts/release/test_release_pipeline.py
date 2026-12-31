#!/usr/bin/env python3
"""End-to-end automated tests for scripts/release/build_manifest.py and publish_r2.py.

Uses ephemeral Ed25519 keys and a local mock S3 + CDN HTTP server (zero network access).
"""
from __future__ import annotations

import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
BUILD_MANIFEST = REPO_ROOT / "scripts/release/build_manifest.py"
PUBLISH_R2 = REPO_ROOT / "scripts/release/publish_r2.py"
COMMIT_SHA = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
FIXED_TS = "2026-12-31T08:00:00Z"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def make_tar_gz(dest: Path, entries: dict[str, bytes]) -> None:
    with tarfile.open(dest, "w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith(("aa4c", "aa4c-desktop")) else 0o644
            tf.addfile(info, io.BytesIO(data))


def make_zip(dest: Path, entries: dict[str, bytes]) -> None:
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)


def write_sha256(archive: Path) -> None:
    h = sha256_bytes(archive.read_bytes())
    (archive.parent / (archive.name + ".sha256")).write_bytes(
        f"{h}  {archive.name}\n".encode("utf-8")
    )


def create_keypair(td: Path) -> tuple[Path, Path]:
    priv = td / "test_release_ed25519"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "release@aa4c.com", "-f", str(priv)],
        check=True,
        capture_output=True,
    )
    pub_parts = (td / "test_release_ed25519.pub").read_text(encoding="utf-8").strip().split()
    allowed = td / "allowed_signers"
    allowed.write_text(
        f'release@aa4c.com namespaces="aa4c-release-manifest,aa4c-release-channel,aa4c-installer" '
        f"{pub_parts[0]} {pub_parts[1]}\n",
        encoding="utf-8",
    )
    return priv, allowed


def populate_valid_staged(artifacts_dir: Path, tag: str = "v0.0.8") -> None:
    specs = [
        ("aarch64-apple-darwin", "tar.gz", ""),
        ("x86_64-unknown-linux-gnu", "tar.gz", ""),
        ("x86_64-pc-windows-msvc", "zip", ".exe"),
    ]
    for target, fmt, ext in specs:
        cli_bytes = f"fake-cli-{tag}-{target}".encode("utf-8")
        desktop_bytes = f"fake-desktop-{tag}-{target}".encode("utf-8")
        lic_bytes = b"Apache-2.0 OR MIT\n"
        readme_bytes = b"# AA4C\n"
        changelog_bytes = b"# Changelog\n"

        b_pre = f"aa4c-{tag}-{target}"
        c_pre = f"aa4c-cli-{tag}-{target}"
        bundle_entries = {
            f"{b_pre}/aa4c{ext}": cli_bytes,
            f"{b_pre}/aa4c-desktop{ext}": desktop_bytes,
            f"{b_pre}/LICENSE": lic_bytes,
            f"{b_pre}/README.md": readme_bytes,
            f"{b_pre}/CHANGELOG.md": changelog_bytes,
        }
        cli_entries = {
            f"{c_pre}/aa4c{ext}": cli_bytes,
            f"{c_pre}/LICENSE": lic_bytes,
            f"{c_pre}/README.md": readme_bytes,
            f"{c_pre}/CHANGELOG.md": changelog_bytes,
        }
        b_path = artifacts_dir / f"{b_pre}.{fmt}"
        c_path = artifacts_dir / f"{c_pre}.{fmt}"
        if fmt == "tar.gz":
            make_tar_gz(b_path, bundle_entries)
            make_tar_gz(c_path, cli_entries)
        else:
            make_zip(b_path, bundle_entries)
            make_zip(c_path, cli_entries)
        write_sha256(b_path)
        write_sha256(c_path)


class MockR2Server:
    """In-memory mock serving S3 path `/<bucket>/<key>` and public CDN path `/<key>`."""

    def __init__(self, bucket: str = "aa4c-releases") -> None:
        self.bucket = bucket
        self.store: dict[str, bytes] = {}
        self.corrupt_public_key: str | None = None
        self.fail_public_key: str | None = None
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                prefix = f"/{parent.bucket}/"
                if not self.path.startswith(prefix):
                    self.send_response(403)
                    self.end_headers()
                    return
                key = self.path[len(prefix):]
                parent.store[key] = body
                self.send_response(200)
                self.end_headers()

            def do_GET(self):
                prefix = f"/{parent.bucket}/"
                if self.path.startswith(prefix):
                    # S3 read
                    key = self.path[len(prefix):]
                    if key not in parent.store:
                        self.send_response(404)
                        self.end_headers()
                        return
                    data = parent.store[key]
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                    return

                # Public CDN read
                key = self.path.lstrip("/")
                if parent.fail_public_key and key == parent.fail_public_key:
                    self.send_response(503)
                    self.end_headers()
                    return
                if key not in parent.store:
                    self.send_response(404)
                    self.end_headers()
                    return
                data = parent.store[key]
                if parent.corrupt_public_key and key == parent.corrupt_public_key:
                    data = data + b"CORRUPTED"
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self.httpd.server_port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class ReleasePipelineTests(unittest.TestCase):
    def test_build_manifest_is_deterministic_and_verifiable(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            priv, allowed = create_keypair(td)
            art1 = td / "art1"
            ch1 = td / "ch1"
            art1.mkdir()
            populate_valid_staged(art1)

            cmd = [
                sys.executable,
                str(BUILD_MANIFEST),
                "--artifacts-dir",
                str(art1),
                "--tag",
                "v0.0.8",
                "--commit",
                COMMIT_SHA,
                "--channel",
                "preview",
                "--allowed-signers",
                str(allowed),
                "--signing-key",
                str(priv),
                "--channel-out-dir",
                str(ch1),
                "--published-at",
                FIXED_TS,
            ]
            subprocess.run(cmd, check=True, capture_output=True, text=True)

            self.assertEqual(len(list(art1.iterdir())), 14)
            m1 = (art1 / "manifest.json").read_bytes()
            s1 = (art1 / "manifest.json.sig").read_bytes()
            c1 = (ch1 / "preview.json").read_bytes()
            cs1 = (ch1 / "preview.json.sig").read_bytes()

            # 重跑同一套构建输入：manifest.json 与 OpenSSH Ed25519 签名必须逐字节一致（支持幂等重跑）
            subprocess.run(cmd, check=True, capture_output=True, text=True)
            self.assertEqual(m1, (art1 / "manifest.json").read_bytes())
            self.assertEqual(s1, (art1 / "manifest.json.sig").read_bytes())
            self.assertEqual(c1, (ch1 / "preview.json").read_bytes())
            self.assertEqual(cs1, (ch1 / "preview.json.sig").read_bytes())

            manifest = json.loads(m1.decode("utf-8"))
            self.assertEqual(manifest["schema_version"], 2)
            self.assertEqual(manifest["tag"], "v0.0.8")
            self.assertEqual(len(manifest["targets"]), 3)
            self.assertEqual(manifest["origins"][0]["base_url"], "https://dl.aa4c.com/releases/v0.0.8")
            for t in manifest["targets"]:
                self.assertEqual(t["cli"]["binary_sha256"], t["bundle"]["cli_sha256"])

    def test_rejects_mismatched_standalone_cli_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td_str:
            td = Path(td_str)
            priv, allowed = create_keypair(td)
            art = td / "art"
            art.mkdir()
            populate_valid_staged(art)

            # 篡改 Linux 独立 CLI 包内二进制并更新它的 .sha256，但与组合包不一致 -> 必须被拦截
            tampered = art / "aa4c-cli-v0.0.8-x86_64-unknown-linux-gnu.tar.gz"
            make_tar_gz(
                tampered,
                {
                    "aa4c-cli-v0.0.8-x86_64-unknown-linux-gnu/aa4c": b"DIFFERENT-CLI-BINARY",
                    "aa4c-cli-v0.0.8-x86_64-unknown-linux-gnu/LICENSE": b"Apache-2.0\n",
                },
            )
            write_sha256(tampered)

            res = subprocess.run(
                [
                    sys.executable,
                    str(BUILD_MANIFEST),
                    "--artifacts-dir",
                    str(art),
                    "--tag",
                    "v0.0.8",
                    "--commit",
                    COMMIT_SHA,
                    "--allowed-signers",
                    str(allowed),
                    "--signing-key",
                    str(priv),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("differs from bundle CLI", res.stderr)

    def test_r2_publish_readback_gate_immutability_and_channel_flip(self) -> None:
        server = MockR2Server()
        try:
            with tempfile.TemporaryDirectory() as td_str:
                td = Path(td_str)
                priv, allowed = create_keypair(td)
                art = td / "art"
                ch = td / "ch"
                art.mkdir()
                populate_valid_staged(art)

                subprocess.run(
                    [
                        sys.executable,
                        str(BUILD_MANIFEST),
                        "--artifacts-dir",
                        str(art),
                        "--tag",
                        "v0.0.8",
                        "--commit",
                        COMMIT_SHA,
                        "--channel",
                        "preview",
                        "--allowed-signers",
                        str(allowed),
                        "--signing-key",
                        str(priv),
                        "--channel-out-dir",
                        str(ch),
                        "--published-at",
                        FIXED_TS,
                        "--cdn-origin",
                        server.base_url,
                    ],
                    check=True,
                    capture_output=True,
                    text=True,
                )

                env = {
                    **dict(**__import__("os").environ),
                    "R2_ENDPOINT": server.base_url,
                    "R2_ACCESS_KEY_ID": "test-ak",
                    "R2_SECRET_ACCESS_KEY": "test-sk",
                }
                pub_cmd = [
                    sys.executable,
                    str(PUBLISH_R2),
                    "--artifacts-dir",
                    str(art),
                    "--channel-dir",
                    str(ch),
                    "--allowed-signers",
                    str(allowed),
                    "--tag",
                    "v0.0.8",
                    "--channel",
                    "preview",
                    "--public-base-url",
                    server.base_url,
                    "--readback-retries",
                    "1",
                ]

                # 1. 模拟公开回读损坏 -> 必须失败且绝不能写入 channels/preview.json
                server.corrupt_public_key = "releases/v0.0.8/manifest.json"
                bad_run = subprocess.run(pub_cmd, env=env, capture_output=True, text=True)
                self.assertNotEqual(bad_run.returncode, 0)
                self.assertNotIn("channels/preview.json", server.store)
                server.corrupt_public_key = None

                # 2. 正常发布（且前面部分已传文件保持幂等一致）-> 14 件全部回读验签并切换通道指针
                ok_run = subprocess.run(pub_cmd, env=env, capture_output=True, text=True)
                self.assertEqual(ok_run.returncode, 0, ok_run.stderr)
                self.assertIn("channels/preview.json", server.store)
                self.assertIn("channels/preview.json.sig", server.store)
                self.assertIn("keys/release-signing.pub", server.store)

                # 3. 幂等重跑同样通过
                idem_run = subprocess.run(pub_cmd, env=env, capture_output=True, text=True)
                self.assertEqual(idem_run.returncode, 0, idem_run.stderr)

                # 4. 尝试覆写已发布的不可变版本不同内容 -> 必须硬拒绝
                art_tamper = td / "art_tamper"
                shutil.copytree(art, art_tamper)
                (art_tamper / "manifest.json").write_bytes(b'{"tampered": true}\n')
                refuse_run = subprocess.run(
                    [
                        sys.executable,
                        str(PUBLISH_R2),
                        "--artifacts-dir",
                        str(art_tamper),
                        "--channel-dir",
                        str(ch),
                        "--allowed-signers",
                        str(allowed),
                        "--tag",
                        "v0.0.8",
                        "--channel",
                        "preview",
                        "--public-base-url",
                        server.base_url,
                        "--readback-retries",
                        "1",
                    ],
                    env=env,
                    capture_output=True,
                    text=True,
                )
                self.assertNotEqual(refuse_run.returncode, 0)
                self.assertIn("REFUSED: immutable release", refuse_run.stderr)
        finally:
            server.close()

    def test_committed_public_key_is_valid_allowed_signers(self) -> None:
        key_file = REPO_ROOT / "keys/release-signing.pub"
        self.assertTrue(key_file.is_file())
        text = key_file.read_text(encoding="utf-8").strip()
        self.assertIn("release@aa4c.com", text)
        self.assertIn("aa4c-release-manifest", text)
        self.assertIn("aa4c-release-channel", text)
        self.assertIn("ssh-ed25519 ", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
