#!/usr/bin/env python3
"""Publish verified AA4C release artifacts to Cloudflare R2 via S3 SigV4, read back via public CDN,
and atomically update the signed channel pointer only after 100% public readback verification.

Pure Python 3.9+ standard library + system `ssh-keygen`. Zero third-party deps.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SIGNER_IDENTITY = "release@aa4c.com"
MANIFEST_NAMESPACE = "aa4c-release-manifest"
CHANNEL_NAMESPACE = "aa4c-release-channel"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def guess_content_type(name: str) -> str:
    if name.endswith(".tar.gz"):
        return "application/gzip"
    if name.endswith(".zip"):
        return "application/zip"
    if name.endswith(".json"):
        return "application/json; charset=utf-8"
    return "text/plain; charset=utf-8"


class R2S3Client:
    """Minimal AWS SigV4 S3 client using only Python standard library."""

    def __init__(self, endpoint: str, bucket: str, access_key: str, secret_key: str) -> None:
        parsed = urllib.parse.urlsplit(endpoint.rstrip("/"))
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"invalid R2 endpoint URL: {endpoint!r}")
        self.endpoint = endpoint.rstrip("/")
        self.host = parsed.netloc
        self.bucket = bucket
        self.access_key = access_key
        self.secret_key = secret_key

    def _request(
        self,
        method: str,
        key: str,
        payload: bytes = b"",
        content_type: str | None = None,
        cache_control: str | None = None,
        timeout: int = 120,
    ) -> tuple[int, bytes, dict[str, str]]:
        clean_key = key.lstrip("/")
        encoded_key = urllib.parse.quote(clean_key, safe="/-_.~")
        canonical_uri = f"/{self.bucket}/{encoded_key}"
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        region = "auto"
        service = "s3"
        payload_hash = sha256_bytes(payload)

        sign_headers: dict[str, str] = {
            "host": self.host,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type:
            sign_headers["content-type"] = content_type
        if cache_control:
            sign_headers["cache-control"] = cache_control

        sorted_keys = sorted(sign_headers.keys())
        canonical_headers = "".join(f"{k}:{sign_headers[k]}\n" for k in sorted_keys)
        signed_headers = ";".join(sorted_keys)
        canonical_request = "\n".join(
            [method, canonical_uri, "", canonical_headers, signed_headers, payload_hash]
        )
        credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        def _hmac(k: bytes, msg: str) -> bytes:
            return hmac.new(k, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _hmac(("AWS4" + self.secret_key).encode("utf-8"), date_stamp)
        k_region = _hmac(k_date, region)
        k_service = _hmac(k_region, service)
        k_signing = _hmac(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

        req_headers = {
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
            "Authorization": (
                f"AWS4-HMAC-SHA256 Credential={self.access_key}/{credential_scope}, "
                f"SignedHeaders={signed_headers}, Signature={signature}"
            ),
        }
        if content_type:
            req_headers["Content-Type"] = content_type
        if cache_control:
            req_headers["Cache-Control"] = cache_control

        req = urllib.request.Request(
            f"{self.endpoint}{canonical_uri}",
            data=payload if method == "PUT" else None,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, resp.read(), hdrs
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            return exc.code, exc.read(), hdrs

    def get_object(self, key: str) -> tuple[int, bytes]:
        status, body, _ = self._request("GET", key)
        return status, body

    def put_object(
        self,
        key: str,
        data: bytes,
        content_type: str,
        cache_control: str,
        retries: int = 3,
    ) -> None:
        last_err = ""
        for attempt in range(1, retries + 1):
            try:
                status, body, _ = self._request(
                    "PUT",
                    key,
                    payload=data,
                    content_type=content_type,
                    cache_control=cache_control,
                )
                if status in (200, 201):
                    return
                last_err = f"HTTP {status}: {body[:200]!r}"
            except Exception as exc:  # noqa: BLE001
                last_err = str(exc)
            if attempt < retries:
                time.sleep(min(2 * attempt, 5))
        raise RuntimeError(f"failed to upload R2 object {key}: {last_err}")


def fetch_public_bytes(url: str, retries: int = 5) -> bytes:
    last_err = ""
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "aa4c-release-publisher/1.0",
                "Cache-Control": "no-cache",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                if resp.status == 200:
                    return resp.read()
                last_err = f"HTTP {resp.status}"
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
        if attempt < retries:
            time.sleep(min(2 * attempt, 6))
    raise RuntimeError(f"failed to read back public URL {url}: {last_err}")


def verify_ssh_sig(data: bytes, sig_bytes: bytes, namespace: str, allowed_signers: Path) -> None:
    import tempfile

    with tempfile.NamedTemporaryFile(delete=False) as tmp_sig:
        tmp_sig.write(sig_bytes)
        tmp_sig_path = Path(tmp_sig.name)
    try:
        proc = subprocess.run(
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
                str(tmp_sig_path),
            ],
            input=data,
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"public readback signature verify failed ({namespace}): "
                f"{proc.stderr.decode('utf-8', errors='replace')}"
            )
    finally:
        tmp_sig_path.unlink(missing_ok=True)


def publish_to_r2(
    client: R2S3Client,
    artifacts_dir: Path,
    channel_dir: Path,
    allowed_signers: Path,
    tag: str,
    channel: str,
    public_base_url: str,
    readback_retries: int = 5,
) -> None:
    pub_base = public_base_url.rstrip("/")
    local_files = sorted(p for p in artifacts_dir.iterdir() if p.is_file())
    if len(local_files) != 14:
        raise RuntimeError(f"expected exactly 14 release files in {artifacts_dir}, got {len(local_files)}")
    names = {p.name for p in local_files}
    if "manifest.json" not in names or "manifest.json.sig" not in names:
        raise RuntimeError("artifacts_dir missing manifest.json or manifest.json.sig")

    expected_hashes: dict[str, tuple[int, str]] = {}
    for p in local_files:
        raw = p.read_bytes()
        expected_hashes[p.name] = (len(raw), sha256_bytes(raw))

    # 1. 不可变保护：如果远端该版本目录已有 manifest.json，严禁覆写不同内容（允许幂等重试完全一致的内容）
    remote_manifest_key = f"releases/{tag}/manifest.json"
    st, remote_manifest = client.get_object(remote_manifest_key)
    if st == 200:
        local_manifest = (artifacts_dir / "manifest.json").read_bytes()
        if remote_manifest != local_manifest:
            raise RuntimeError(
                f"REFUSED: immutable release {remote_manifest_key} already exists in R2 with different content!"
            )
        print(f"Existing immutable release {remote_manifest_key} matches byte-for-byte; verifying remaining objects.")
    elif st != 404:
        raise RuntimeError(f"failed to check existing release {remote_manifest_key}: HTTP {st}")

    # 2. 上传全部 14 件版本资产（不可变强缓存）+ 公开公钥文件
    for p in local_files:
        key = f"releases/{tag}/{p.name}"
        raw = p.read_bytes()
        st_obj, remote_obj = client.get_object(key)
        if st_obj == 200:
            if remote_obj != raw:
                raise RuntimeError(
                    f"REFUSED: immutable object {key} already exists with mismatched content!"
                )
            print(f"  [immutable-ok] {key} ({len(raw)} bytes)")
            continue
        elif st_obj != 404:
            raise RuntimeError(f"failed to inspect existing object {key}: HTTP {st_obj}")

        client.put_object(
            key=key,
            data=raw,
            content_type=guess_content_type(p.name),
            cache_control="public, max-age=31536000, immutable",
        )
        print(f"  [uploaded] {key} ({len(raw)} bytes)")

    pub_key_bytes = allowed_signers.read_bytes()
    client.put_object(
        key="keys/release-signing.pub",
        data=pub_key_bytes,
        content_type="text/plain; charset=utf-8",
        cache_control="public, max-age=3600",
    )

    # 3. 公开地址回读核验全部 14 件字节数、SHA-256 与 manifest.json.sig 签名（硬门禁）
    readback_cache: dict[str, bytes] = {}
    for name, (exp_size, exp_sha) in expected_hashes.items():
        url = f"{pub_base}/releases/{tag}/{name}"
        got = fetch_public_bytes(url, retries=readback_retries)
        got_sha = sha256_bytes(got)
        if len(got) != exp_size or got_sha != exp_sha:
            raise RuntimeError(
                f"PUBLIC READBACK MISMATCH for {url}: "
                f"size={len(got)}/{exp_size} sha={got_sha}/{exp_sha}"
            )
        if name in ("manifest.json", "manifest.json.sig"):
            readback_cache[name] = got
        print(f"  [readback-ok] {url} ({len(got)} bytes, sha256={got_sha[:12]}...)")

    verify_ssh_sig(
        readback_cache["manifest.json"],
        readback_cache["manifest.json.sig"],
        MANIFEST_NAMESPACE,
        allowed_signers,
    )
    print(f"Verified public manifest.json.sig for {tag} via {pub_base}")

    # 4. 全部 14 件公开回读通过后，才原子更新通道指针（先写 .sig，再写 .json）
    chan_json_path = channel_dir / f"{channel}.json"
    chan_sig_path = channel_dir / f"{channel}.json.sig"
    chan_json = chan_json_path.read_bytes()
    chan_sig = chan_sig_path.read_bytes()

    # 上线前本地再验一次通道指针绑定的是同一 manifest_sha256
    chan_parsed = json.loads(chan_json.decode("utf-8"))
    if chan_parsed.get("tag") != tag or chan_parsed.get("manifest_sha256") != expected_hashes["manifest.json"][1]:
        raise RuntimeError("channel pointer does not match verified manifest.json")
    verify_ssh_sig(chan_json, chan_sig, CHANNEL_NAMESPACE, allowed_signers)

    client.put_object(
        key=f"channels/{channel}.json.sig",
        data=chan_sig,
        content_type="text/plain; charset=utf-8",
        cache_control="public, max-age=300",
    )
    client.put_object(
        key=f"channels/{channel}.json",
        data=chan_json,
        content_type="application/json; charset=utf-8",
        cache_control="public, max-age=300",
    )

    # 5. 回读公开通道指针并验证签名
    got_chan = fetch_public_bytes(f"{pub_base}/channels/{channel}.json", retries=readback_retries)
    got_chan_sig = fetch_public_bytes(f"{pub_base}/channels/{channel}.json.sig", retries=readback_retries)
    if got_chan != chan_json or got_chan_sig != chan_sig:
        raise RuntimeError(f"public channel pointer readback mismatch for channels/{channel}.json")
    verify_ssh_sig(got_chan, got_chan_sig, CHANNEL_NAMESPACE, allowed_signers)
    print(f"Atomically updated and verified {pub_base}/channels/{channel}.json -> {tag}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Publish verified AA4C artifacts to Cloudflare R2.")
    parser.add_argument("--artifacts-dir", type=Path, required=True)
    parser.add_argument("--channel-dir", type=Path, required=True)
    parser.add_argument("--allowed-signers", type=Path, required=True)
    parser.add_argument("--tag", required=True)
    parser.add_argument("--channel", choices=("preview", "stable"), required=True)
    parser.add_argument("--bucket", default="aa4c-releases")
    parser.add_argument("--public-base-url", default="https://dl.aa4c.com")
    parser.add_argument("--endpoint", default=None, help="Defaults to env R2_ENDPOINT")
    parser.add_argument("--readback-retries", type=int, default=5)
    args = parser.parse_args()

    endpoint = args.endpoint or os.environ.get("R2_ENDPOINT", "").strip()
    access_key = os.environ.get("R2_ACCESS_KEY_ID", "").strip()
    secret_key = os.environ.get("R2_SECRET_ACCESS_KEY", "").strip()
    if not endpoint or not access_key or not secret_key:
        raise SystemExit("ERROR: R2_ENDPOINT, R2_ACCESS_KEY_ID, and R2_SECRET_ACCESS_KEY are required")

    client = R2S3Client(endpoint, args.bucket, access_key, secret_key)
    publish_to_r2(
        client=client,
        artifacts_dir=args.artifacts_dir.resolve(),
        channel_dir=args.channel_dir.resolve(),
        allowed_signers=args.allowed_signers.resolve(),
        tag=args.tag,
        channel=args.channel,
        public_base_url=args.public_base_url,
        readback_retries=args.readback_retries,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
