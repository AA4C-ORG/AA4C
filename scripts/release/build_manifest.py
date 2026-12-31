#!/usr/bin/env python3
"""Verify staged AA4C release artifacts, build signed manifest.json & channel pointer.

Pure Python 3.9+ standard library + system OpenSSH `ssh-keygen`. Zero third-party deps.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import zipfile

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SIGNER_IDENTITY = "release@aa4c.com"
MANIFEST_NAMESPACE = "aa4c-release-manifest"
CHANNEL_NAMESPACE = "aa4c-release-channel"

TARGETS = (
    {
        "target": "aarch64-apple-darwin",
        "os": "macOS",
        "arch": "Apple Silicon",
        "abi": "darwin",
        "min_os": "macOS 12+",
        "archive_format": "tar.gz",
        "bin_ext": "",
    },
    {
        "target": "x86_64-unknown-linux-gnu",
        "os": "Linux",
        "arch": "x86_64",
        "abi": "gnu",
        "min_os": "glibc 2.31+ (Ubuntu 20.04+ / Debian 11+)",
        "archive_format": "tar.gz",
        "bin_ext": "",
    },
    {
        "target": "x86_64-pc-windows-msvc",
        "os": "Windows",
        "arch": "x86_64",
        "abi": "msvc",
        "min_os": "Windows 10 x64+",
        "archive_format": "zip",
        "bin_ext": ".exe",
    },
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_sha256_file(path: Path, expected_name: str) -> str:
    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ValueError(f"{path.name}: UTF-8 BOM is forbidden in .sha256 checksum files")
    if b"\r" in raw:
        raise ValueError(f"{path.name}: CRLF line endings are forbidden in .sha256 checksum files")
    text = raw.decode("utf-8").strip()
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise ValueError(f"{path.name}: expected 1 line, got {len(lines)}")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError(f"{path.name}: malformed checksum line: {lines[0]!r}")
    digest = parts[0].lower()
    fname = parts[-1].lstrip("*")
    if not SHA256_RE.fullmatch(digest):
        raise ValueError(f"{path.name}: invalid sha256 digest: {digest!r}")
    if fname != expected_name:
        raise ValueError(f"{path.name}: filename mismatch {fname!r} != {expected_name!r}")
    return digest


def _validate_member_name(name: str, expected_prefix: str, archive_name: str) -> str:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith("./") or ".." in Path(norm).parts:
        raise ValueError(f"{archive_name}: unsafe archive member path {name!r}")
    stripped = norm.rstrip("/")
    if not stripped:
        raise ValueError(f"{archive_name}: empty member path")
    if stripped != expected_prefix and not stripped.startswith(expected_prefix + "/"):
        raise ValueError(
            f"{archive_name}: member {name!r} escapes expected root dir {expected_prefix!r}"
        )
    return stripped


def inspect_archive(archive_path: Path, expected_prefix: str, fmt: str) -> dict[str, bytes]:
    """Validate archive safety (no symlinks/traversal) and return regular files map."""
    files: dict[str, bytes] = {}
    if fmt == "tar.gz":
        with tarfile.open(archive_path, "r:gz") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(
                        f"{archive_path.name}: forbidden non-regular tar member {member.name!r}"
                    )
                clean = _validate_member_name(member.name, expected_prefix, archive_path.name)
                if member.isdir():
                    continue
                if not member.isfile():
                    raise ValueError(f"{archive_path.name}: unexpected tar entry type {member.name!r}")
                if clean in files:
                    raise ValueError(f"{archive_path.name}: duplicate tar entry {clean!r}")
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ValueError(f"{archive_path.name}: failed to read {clean!r}")
                files[clean] = extracted.read()
    elif fmt == "zip":
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                # 拒绝 zip 内的 Unix 符号链接（mode 0120000）
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise ValueError(f"{archive_path.name}: forbidden symlink in zip {info.filename!r}")
                clean = _validate_member_name(info.filename, expected_prefix, archive_path.name)
                if info.is_dir():
                    continue
                if clean in files:
                    raise ValueError(f"{archive_path.name}: duplicate zip entry {clean!r}")
                files[clean] = zf.read(info)
    else:
        raise ValueError(f"unsupported archive format: {fmt}")
    return files


def extract_key_fingerprint(allowed_signers: Path) -> str:
    """Compute SSH SHA256 fingerprint for the release signing public key."""
    lines = [
        ln.strip()
        for ln in allowed_signers.read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    ]
    if len(lines) != 1:
        raise ValueError(f"{allowed_signers}: expected 1 active signer line, got {len(lines)}")
    parts = lines[0].split()
    key_idx = next((i for i, tok in enumerate(parts) if tok.startswith("ssh-")), None)
    if key_idx is None or key_idx + 1 >= len(parts):
        raise ValueError(f"{allowed_signers}: could not locate ssh public key token")
    pub_material = f"{parts[key_idx]} {parts[key_idx + 1]}\n"
    proc = subprocess.run(
        ["ssh-keygen", "-lf", "-"],
        input=pub_material,
        text=True,
        capture_output=True,
        check=True,
    )
    fields = proc.stdout.strip().split()
    if len(fields) < 2 or not fields[1].startswith("SHA256:"):
        raise ValueError(f"unexpected ssh-keygen -lf output: {proc.stdout!r}")
    return fields[1]


def sign_and_verify(
    target_file: Path,
    sig_file: Path,
    namespace: str,
    signing_key: Path,
    allowed_signers: Path,
) -> None:
    """Sign a file with OpenSSH Ed25519 and immediately self-verify against allowed_signers."""
    if sig_file.exists():
        sig_file.unlink()
    subprocess.run(
        ["ssh-keygen", "-Y", "sign", "-f", str(signing_key), "-n", namespace, str(target_file)],
        check=True,
        capture_output=True,
        text=True,
    )
    default_sig = Path(str(target_file) + ".sig")
    if not default_sig.is_file():
        raise RuntimeError(f"ssh-keygen did not produce expected signature {default_sig}")
    if default_sig != sig_file:
        default_sig.replace(sig_file)

    verify_proc = subprocess.run(
        [
            "ssh-keygen",
            "-Y",
            "verify",
            "-f",
            str(allowed_signers),
            "-I",
            SIGNER_IDENTITY,
            "-n",
            namespace,
            "-s",
            str(sig_file),
        ],
        input=target_file.read_bytes(),
        capture_output=True,
    )
    if verify_proc.returncode != 0:
        raise RuntimeError(
            f"self-verification failed for {target_file.name}: "
            f"{verify_proc.stderr.decode('utf-8', errors='replace')}"
        )


def infer_channel(tag: str) -> str:
    if tag.startswith("v0.") or "-" in tag:
        return "preview"
    return "stable"


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify AA4C staged archives and build signed manifest.")
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v0.0.8")
    parser.add_argument("--commit", required=True, help="40-hex git commit SHA")
    parser.add_argument("--channel", choices=("preview", "stable"), default=None)
    parser.add_argument("--allowed-signers", type=Path, required=True)
    parser.add_argument("--signing-key", type=Path, default=None)
    parser.add_argument("--channel-out-dir", type=Path, default=None)
    parser.add_argument("--ttl-days", type=int, default=180)
    parser.add_argument("--cdn-origin", default="https://dl.aa4c.com")
    parser.add_argument("--github-repo", default="AA4C-ORG/AA4C")
    parser.add_argument("--published-at", default=None, help="Optional fixed UTC ISO8601 timestamp for tests")
    args = parser.parse_args()

    tag = args.tag.strip()
    if not re.fullmatch(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", tag):
        raise SystemExit(f"ERROR: invalid release tag {tag!r}")
    if not COMMIT_RE.fullmatch(args.commit):
        raise SystemExit(f"ERROR: invalid 40-char commit SHA {args.commit!r}")
    if args.ttl_days < 1 or args.ttl_days > 3650:
        raise SystemExit(f"ERROR: invalid --ttl-days {args.ttl_days}")

    channel = args.channel or infer_channel(tag)
    artifacts_dir = args.artifacts_dir.resolve()
    cdn_origin = args.cdn_origin.rstrip("/")
    github_base = f"https://github.com/{args.github_repo}/releases/download/{tag}"
    cdn_base = f"{cdn_origin}/releases/{tag}"

    # 1. 计算预期 12 件基础产物（3 平台 × [桌面组合包 + 独立 CLI 包] × [包 + .sha256]）
    expected_base_files: set[str] = set()
    for spec in TARGETS:
        bundle_name = f"aa4c-{tag}-{spec['target']}.{spec['archive_format']}"
        cli_name = f"aa4c-cli-{tag}-{spec['target']}.{spec['archive_format']}"
        expected_base_files.update(
            {bundle_name, bundle_name + ".sha256", cli_name, cli_name + ".sha256"}
        )

    actual_files = {
        p.name
        for p in artifacts_dir.iterdir()
        if p.is_file() and p.name not in ("manifest.json", "manifest.json.sig")
    }
    if actual_files != expected_base_files:
        missing = sorted(expected_base_files - actual_files)
        extra = sorted(actual_files - expected_base_files)
        raise SystemExit(
            f"ERROR: staged artifact set mismatch (missing={missing}, extra={extra})"
        )

    # 2. 逐平台核验校验和、解包安全边界，以及独立 CLI 包与桌面组合包内 `aa4c` 逐字节一致
    targets_payload: list[dict] = []
    for spec in TARGETS:
        target = spec["target"]
        fmt = spec["archive_format"]
        ext = spec["bin_ext"]
        bundle_prefix = f"aa4c-{tag}-{target}"
        cli_prefix = f"aa4c-cli-{tag}-{target}"
        bundle_name = f"{bundle_prefix}.{fmt}"
        cli_name = f"{cli_prefix}.{fmt}"

        bundle_path = artifacts_dir / bundle_name
        cli_path = artifacts_dir / cli_name

        bundle_sha_declared = parse_sha256_file(artifacts_dir / (bundle_name + ".sha256"), bundle_name)
        bundle_sha_actual = sha256_file(bundle_path)
        if bundle_sha_declared != bundle_sha_actual:
            raise SystemExit(
                f"ERROR: sha256 mismatch for {bundle_name}: {bundle_sha_declared} != {bundle_sha_actual}"
            )

        cli_sha_declared = parse_sha256_file(artifacts_dir / (cli_name + ".sha256"), cli_name)
        cli_sha_actual = sha256_file(cli_path)
        if cli_sha_declared != cli_sha_actual:
            raise SystemExit(
                f"ERROR: sha256 mismatch for {cli_name}: {cli_sha_declared} != {cli_sha_actual}"
            )

        bundle_entries = inspect_archive(bundle_path, bundle_prefix, fmt)
        cli_entries = inspect_archive(cli_path, cli_prefix, fmt)

        bundle_cli_rel = f"{bundle_prefix}/aa4c{ext}"
        bundle_desktop_rel = f"{bundle_prefix}/aa4c-desktop{ext}"
        bundle_license_rel = f"{bundle_prefix}/LICENSE"
        cli_bin_rel = f"{cli_prefix}/aa4c{ext}"
        cli_desktop_forbidden = f"{cli_prefix}/aa4c-desktop{ext}"
        cli_license_rel = f"{cli_prefix}/LICENSE"

        for required in (bundle_cli_rel, bundle_desktop_rel, bundle_license_rel):
            if required not in bundle_entries:
                raise SystemExit(f"ERROR: {bundle_name} missing required entry {required}")
        for required in (cli_bin_rel, cli_license_rel):
            if required not in cli_entries:
                raise SystemExit(f"ERROR: {cli_name} missing required entry {required}")
        if cli_desktop_forbidden in cli_entries:
            raise SystemExit(f"ERROR: standalone CLI package {cli_name} must not include aa4c-desktop")

        bundle_cli_sha = sha256_bytes(bundle_entries[bundle_cli_rel])
        cli_bin_sha = sha256_bytes(cli_entries[cli_bin_rel])
        if bundle_cli_sha != cli_bin_sha:
            raise SystemExit(
                f"ERROR: standalone CLI binary differs from bundle CLI for {target}: "
                f"{cli_bin_sha} != {bundle_cli_sha}"
            )
        bundle_desktop_sha = sha256_bytes(bundle_entries[bundle_desktop_rel])

        targets_payload.append(
            {
                "target": target,
                "os": spec["os"],
                "arch": spec["arch"],
                "abi": spec["abi"],
                "min_os": spec["min_os"],
                "cli": {
                    "name": cli_name,
                    "size": cli_path.stat().st_size,
                    "sha256": cli_sha_actual,
                    "archive_format": fmt,
                    "binary_path": cli_bin_rel,
                    "binary_sha256": cli_bin_sha,
                },
                "bundle": {
                    "name": bundle_name,
                    "size": bundle_path.stat().st_size,
                    "sha256": bundle_sha_actual,
                    "archive_format": fmt,
                    "cli_path": bundle_cli_rel,
                    "desktop_path": bundle_desktop_rel,
                    "cli_sha256": bundle_cli_sha,
                    "desktop_sha256": bundle_desktop_sha,
                },
            }
        )

    if args.published_at:
        pub_dt = datetime.datetime.fromisoformat(args.published_at.replace("Z", "+00:00")).astimezone(
            datetime.timezone.utc
        )
    else:
        pub_dt = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    exp_dt = pub_dt + datetime.timedelta(days=args.ttl_days)

    key_id = extract_key_fingerprint(args.allowed_signers)
    manifest = {
        "schema_version": 2,
        "product": "AA4C",
        "tag": tag,
        "version": tag.lstrip("v"),
        "channel": channel,
        "commit": args.commit,
        "published_at": pub_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "published_epoch": int(pub_dt.timestamp()),
        "expires_at": exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_epoch": int(exp_dt.timestamp()),
        "signer_identity": SIGNER_IDENTITY,
        "signature_namespace": MANIFEST_NAMESPACE,
        "key_id": key_id,
        "origins": [
            {
                "id": "cloudflare-r2",
                "label": "AA4C Official CDN (dl.aa4c.com)",
                "base_url": cdn_base,
            },
            {
                "id": "github-releases",
                "label": "GitHub Releases",
                "base_url": github_base,
            },
        ],
        "verify_commands": [
            "version --json",
            "doctor --json",
            "commands --json",
        ],
        "targets": targets_payload,
    }

    manifest_path = artifacts_dir / "manifest.json"
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha = sha256_bytes(manifest_bytes)

    if args.signing_key:
        manifest_sig_path = artifacts_dir / "manifest.json.sig"
        sign_and_verify(
            manifest_path,
            manifest_sig_path,
            MANIFEST_NAMESPACE,
            args.signing_key,
            args.allowed_signers,
        )
        print(f"Signed and verified {manifest_sig_path.name} (key_id={key_id})")

    if args.channel_out_dir:
        args.channel_out_dir.mkdir(parents=True, exist_ok=True)
        channel_doc = {
            "schema_version": 2,
            "product": "AA4C",
            "channel": channel,
            "tag": tag,
            "version": tag.lstrip("v"),
            "commit": args.commit,
            "published_at": manifest["published_at"],
            "published_epoch": manifest["published_epoch"],
            "expires_at": manifest["expires_at"],
            "expires_epoch": manifest["expires_epoch"],
            "signer_identity": SIGNER_IDENTITY,
            "signature_namespace": CHANNEL_NAMESPACE,
            "key_id": key_id,
            "manifest_url": f"{cdn_base}/manifest.json",
            "manifest_sig_url": f"{cdn_base}/manifest.json.sig",
            "github_manifest_url": f"{github_base}/manifest.json",
            "github_manifest_sig_url": f"{github_base}/manifest.json.sig",
            "manifest_sha256": manifest_sha,
        }
        chan_path = args.channel_out_dir / f"{channel}.json"
        chan_path.write_text(json.dumps(channel_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.signing_key:
            chan_sig_path = args.channel_out_dir / f"{channel}.json.sig"
            sign_and_verify(
                chan_path,
                chan_sig_path,
                CHANNEL_NAMESPACE,
                args.signing_key,
                args.allowed_signers,
            )
            print(f"Signed and verified channel pointer {chan_path.name} + {chan_sig_path.name}")

    print(
        f"Verified 12 staged packages (3 bundles + 3 standalone CLIs + 6 sha256) and built "
        f"manifest.json for {tag} ({channel}, sha256={manifest_sha[:12]}...)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
