#!/usr/bin/env python3
"""Yayın CI yardımcıları (.github/workflows/release.yml).

Kurallar:
  • Gizli değerler (keystore, OTA seed) YALNIZCA 0600 dosyalara yazılır; hiçbir
    zaman loga basılmaz ve argv'de taşınmaz.
  • Her kontrol başarısızsa çıkış kodu != 0 olur (yayın durur).
  • stdout yalnızca istenen değeri (ör. pin, key-id) içerir; tanı stderr'e gider.

Alt komutlar:
  check-version   --tag vX.Y.Z          sürüm etiketi = gradle sürümü
  stage           --dir D               XV_RELEASE_KEYSTORE_B64 / XV_OTA_SEED_HEX → dosya
  key-id                                 üretim anchor'ındaki key_id (stdout)
  check-anchor    --seed-file F          seed'den türen ortak anahtar = anchor
  signer-pin      --keystore K --alias A SPKI-SHA256 (stdout; vars ile eşleşmeli)
  check-apk       --apk X --keystore K --alias A   apksigner v2 + sertifika eşleşmesi
  fetch-payloads  --out D                Alpine minirootfs (pinli sha256)
  make-spec       --tag T --apk X --payloads D --out S
  verify-release  --dir D                index.json/index.sig anchor ile doğrulanır
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GRADLE = ROOT / "app/build.gradle.kts"
ANCHOR = ROOT / "app/src/main/cpp/keys/ota_release_anchor.h"
SANDBOX_KT = ROOT / "app/src/main/java/com/xfolder/secure/vault/virt/SandboxManager.kt"
SCRIPTS = Path(__file__).resolve().parent

DOWNLOAD_PREFIX = "https://github.com/a23521745-hub/X-Folder/releases/download/"
ALPINE_CDN = "https://dl-cdn.alpinelinux.org/alpine/v{path}/releases/{arch}/{name}"
MAX_PAYLOAD_DL = 32 * 1024 * 1024  # minirootfs ~3-4 MB; üst sınır


def die(msg: str) -> "NoReturn":  # type: ignore[name-defined]
    print(f"HATA: {msg}", file=sys.stderr)
    raise SystemExit(1)


def _gradle_int(name: str) -> int:
    m = re.search(rf"val {name}\s*=\s*(\d+)", GRADLE.read_text(encoding="utf-8"))
    if not m:
        die(f"build.gradle.kts içinde {name} bulunamadı")
    return int(m.group(1))


def _version() -> tuple[int, int, int]:
    return (_gradle_int("xfVersionMajor"), _gradle_int("xfVersionMinor"),
            _gradle_int("xfVersionPatch"))


def _anchor_text() -> str:
    if not ANCHOR.exists():
        die("keys/ota_release_anchor.h yok — üretim OTA anahtarı commit edilmeden yayın yapılamaz")
    return ANCHOR.read_text(encoding="ascii")


def _anchor_key_id() -> str:
    m = re.search(r'#define XV_OTA_RELEASE_KEY_ID\s+"([^"]+)"', _anchor_text())
    if not m:
        die("anchor başlığında XV_OTA_RELEASE_KEY_ID yok")
    return m.group(1)


def _anchor_pubkey() -> bytes:
    m = re.search(r"#define XV_OTA_RELEASE_PUBKEY\s*\{([^}]*)\}", _anchor_text())
    if not m:
        die("anchor başlığında XV_OTA_RELEASE_PUBKEY yok")
    vals = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1))]
    if len(vals) != 32:
        die(f"anchor ortak anahtarı 32 bayt olmalı (bulunan {len(vals)})")
    return bytes(vals)


def _ota_tool():
    sys.path.insert(0, str(SCRIPTS))
    import ota_tool  # noqa: PLC0415  (yerel modül)
    return ota_tool


def _run(cmd: list[str], *, stdin: bytes | None = None, env: dict | None = None) -> bytes:
    p = subprocess.run(cmd, input=stdin, capture_output=True, env=env, check=False)
    if p.returncode != 0:
        err = p.stderr.decode("utf-8", "replace")[-800:]
        die(f"komut başarısız ({cmd[0]}): {err}")
    return p.stdout


def _apksigner() -> str:
    home = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT")
    if not home:
        die("ANDROID_HOME tanımlı değil")
    bt = Path(home) / "build-tools"
    versions = sorted((d for d in bt.iterdir() if d.is_dir()), key=lambda d: d.name)
    if not versions:
        die("build-tools bulunamadı")
    cand = versions[-1] / "apksigner"
    if not cand.exists():
        die(f"apksigner yok: {cand}")
    return str(cand)


def _keytool_cert_der(keystore: str, alias: str) -> bytes:
    env = dict(os.environ)
    if "RELEASE_STORE_PASSWORD" not in env:
        die("RELEASE_STORE_PASSWORD ortam değişkeni yok")
    return _run(["keytool", "-exportcert", "-alias", alias, "-keystore", keystore,
                 "-storepass:env", "RELEASE_STORE_PASSWORD"], env=env)


# ───────────────────────────── komutlar ─────────────────────────────

def cmd_check_version(args) -> int:
    maj, mnr, pat = _version()
    if not (0 <= mnr <= 99 and 0 <= pat <= 99):
        die("MINOR/PATCH 0..99 olmalı")
    expected = f"v{maj}.{mnr}.{pat}"
    if args.tag != expected:
        die(f"etiket {args.tag} ≠ gradle sürümü {expected}")
    code = maj * 10000 + mnr * 100 + pat
    print(f"sürüm {maj}.{mnr}.{pat} versionCode={code} etiket={args.tag} ✓", file=sys.stderr)
    return 0


def cmd_stage(args) -> int:
    d = Path(args.dir)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    ks_b64 = os.environ.get("XV_RELEASE_KEYSTORE_B64", "").strip()
    if not ks_b64:
        die("XV_RELEASE_KEYSTORE_B64 ayarlı değil (environment: release secret)")
    ks = base64.b64decode(ks_b64, validate=True)
    if len(ks) < 512:
        die("keystore çok küçük — base64 bozuk olabilir")
    _write_private(d / "release.jks", ks)
    seed_hex = os.environ.get("XV_OTA_SEED_HEX", "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{64}", seed_hex):
        die("XV_OTA_SEED_HEX 64 hex karakter olmalı")
    _write_private(d / "ota_seed.hex", seed_hex + "\n")
    print(f"gizli materyal yazıldı (0600): {d}", file=sys.stderr)
    return 0


def _write_private(path: Path, data: bytes | str) -> None:
    if path.exists():
        path.unlink()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode("ascii"))


def cmd_key_id(_args) -> int:
    print(_anchor_key_id())
    return 0


def cmd_check_anchor(args) -> int:
    ota = _ota_tool()
    seed = bytes.fromhex(Path(args.seed_file).read_text(encoding="ascii").strip())
    if len(seed) != 32:
        die("seed 32 bayt değil")
    pk = ota.ed25519_pubkey_from_seed(seed)
    if pk != _anchor_pubkey():
        die("OTA seed'inden türeyen ortak anahtar, uygulamaya gömülü anchor ile EŞLEŞMİYOR "
            "(bu yayın cihazlarda reddedilirdi)")
    print(f"anchor eşleşti: key_id={_anchor_key_id()}", file=sys.stderr)
    return 0


def cmd_signer_pin(args) -> int:
    der = _keytool_cert_der(args.keystore, args.alias)
    pem = _run(["openssl", "x509", "-inform", "DER", "-noout", "-pubkey"], stdin=der)
    spki = _run(["openssl", "pkey", "-pubin", "-outform", "DER"], stdin=pem)
    pin = hashlib.sha256(spki).hexdigest()
    configured = os.environ.get("XV_SIGNER_SPKI_SHA256", "").strip().lower()
    if not configured:
        die("vars.XV_SIGNER_SPKI_SHA256 tanımlı değil. İlk kurulumda bu değeri "
            f"repository variable olarak ekleyin: {pin}")
    if configured != pin:
        die(f"sertifika SPKI pini uyuşmuyor: keystore={pin} vars={configured}")
    print(pin)  # stdout: yalnızca pin (herkese açık bilgi)
    return 0


def cmd_check_apk(args) -> int:
    signer = _apksigner()
    out = _run([signer, "verify", "--print-certs", "--verbose", args.apk]).decode("utf-8", "replace")
    if "Verified using v2 scheme (APK Signature Scheme v2): true" not in out:
        die("APK v2 imzası doğrulanmadı")
    m = re.search(r"Signer #1 certificate SHA-256 digest:\s*([0-9a-f]{64})", out)
    if not m:
        die("apksigner çıktısında sertifika özeti yok")
    apk_digest = m.group(1)
    key_digest = hashlib.sha256(_keytool_cert_der(args.keystore, args.alias)).hexdigest()
    if apk_digest != key_digest:
        die(f"APK sertifikası keystore ile uyuşmuyor: apk={apk_digest} keystore={key_digest}")
    print(f"APK imzası ✓ (v2, sertifika {apk_digest[:16]}…)", file=sys.stderr)
    return 0


def _pins_from_sandbox() -> tuple[str, str, dict[str, str]]:
    text = SANDBOX_KT.read_text(encoding="utf-8")
    ver = re.search(r'const val ALPINE_VERSION = "([^"]+)"', text)
    path = re.search(r'const val ALPINE_CDN_PATH = "([^"]+)"', text)
    block = re.search(r"ALPINE_SHA256: Map<String, String> = mapOf\((.*?)\)", text, re.S)
    if not (ver and path and block):
        die("SandboxManager.kt içinde Alpine pinleri okunamadı")
    pins = dict(re.findall(r'"(\w+)" to "([0-9a-f]{64})"', block.group(1)))
    return ver.group(1), path.group(1), pins


def cmd_fetch_payloads(args) -> int:
    ver, path, pins = _pins_from_sandbox()
    if set(pins) != {"aarch64", "armv7", "x86_64"}:
        die(f"beklenmeyen mimari seti: {sorted(pins)}")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for arch, expected in sorted(pins.items()):
        name = f"alpine-minirootfs-{ver}-{arch}.tar.gz"
        url = ALPINE_CDN.format(path=path, arch=arch, name=name)
        req = urllib.request.Request(url, headers={"User-Agent": "xfolder-release/1"})
        with urllib.request.urlopen(req, timeout=180) as resp:  # noqa: S310 (sabit resmî CDN)
            data = resp.read(MAX_PAYLOAD_DL + 1)
        if len(data) > MAX_PAYLOAD_DL:
            die(f"{name} boyut sınırını aşıyor")
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected:
            die(f"{name} sha256 uyuşmuyor: {digest}")
        (out / name).write_bytes(data)
        print(f"payload ✓ {name} ({len(data)} bayt)", file=sys.stderr)
    return 0


def cmd_make_spec(args) -> int:
    maj, mnr, pat = _version()
    tag_ver = f"v{maj}.{mnr}.{pat}"
    if args.tag != tag_ver:
        die(f"etiket {args.tag} ≠ {tag_ver}")
    vc = maj * 10000 + mnr * 100 + pat
    m_sdk = re.search(r"minSdk\s*=\s*(\d+)", GRADLE.read_text(encoding="utf-8"))
    if not m_sdk:
        die("build.gradle.kts içinde minSdk okunamadı")
    min_sdk = int(m_sdk.group(1))
    apk = Path(args.apk)
    ver, _path, pins = _pins_from_sandbox()
    payloads = []
    for arch in sorted(pins):
        target = f"alpine-minirootfs-{ver}-{arch}"
        fname = f"alpine-minirootfs-{ver}-{arch}.tar.gz"
        src = Path(args.payloads) / fname
        if not src.exists():
            die(f"payload dosyası yok: {src}")
        payloads.append({
            "target": target,
            "file": str(src),
            "package_version": vc,
            "min_app_version": vc,
            "critical": False,
            "payload_url": f"{DOWNLOAD_PREFIX}{args.tag}/{target}-{vc}.bin",
            "envelope_url": f"{DOWNLOAD_PREFIX}{args.tag}/{target}-{vc}.otm1",
        })
    spec = {
        # seq: her yayında artar (indeks geri sarma kontrolü); zaman damgası yeterli.
        "seq": int(time.time()),
        "issued_at": 0,
        "app": {
            "version_name": f"{maj}.{mnr}.{pat}",
            "version_code": vc,
            "min_sdk": min_sdk,
            "apk_file": str(apk),
            "apk_url": f"{DOWNLOAD_PREFIX}{args.tag}/XFolder-{maj}.{mnr}.{pat}.apk",
        },
        "payloads": payloads,
    }
    Path(args.out).write_text(json.dumps(spec, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"spec yazıldı: {args.out} (vc={vc}, payload={len(payloads)})", file=sys.stderr)
    return 0


def cmd_verify_release(args) -> int:
    ota = _ota_tool()
    d = Path(args.dir)
    pk = _anchor_pubkey()
    canon = (d / "index.json").read_bytes()
    kid, sig = ota._parse_sigfile((d / "index.sig").read_bytes())
    if kid != _anchor_key_id():
        die(f"index key_id={kid} ≠ anchor key_id={_anchor_key_id()}")
    if not ota.ed25519_verify(pk, canon, sig):
        die("index imzası anchor ile doğrulanamadı")
    print("index imzası anchor ile doğrulandı ✓", file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="X-Vault yayın CI yardımcıları")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check-version"); p.add_argument("--tag", required=True)
    p = sub.add_parser("stage"); p.add_argument("--dir", required=True)
    sub.add_parser("key-id")
    p = sub.add_parser("check-anchor"); p.add_argument("--seed-file", required=True)
    p = sub.add_parser("signer-pin")
    p.add_argument("--keystore", required=True); p.add_argument("--alias", required=True)
    p = sub.add_parser("check-apk")
    p.add_argument("--apk", required=True); p.add_argument("--keystore", required=True)
    p.add_argument("--alias", required=True)
    p = sub.add_parser("fetch-payloads"); p.add_argument("--out", required=True)
    p = sub.add_parser("make-spec")
    p.add_argument("--tag", required=True); p.add_argument("--apk", required=True)
    p.add_argument("--payloads", required=True); p.add_argument("--out", required=True)
    p = sub.add_parser("verify-release"); p.add_argument("--dir", required=True)
    args = ap.parse_args()
    handlers = {
        "check-version": cmd_check_version, "stage": cmd_stage, "key-id": cmd_key_id,
        "check-anchor": cmd_check_anchor, "signer-pin": cmd_signer_pin,
        "check-apk": cmd_check_apk, "fetch-payloads": cmd_fetch_payloads,
        "make-spec": cmd_make_spec, "verify-release": cmd_verify_release,
    }
    return handlers[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
