#!/usr/bin/env python3
# ═══════════════════════════════════════════════════════════════════════════
#  X-Vault · OTA İmzalama Aracı (ÇEVRİMDIŞI anahtar töreni için)
#
#  Bu araç ÜRETİM imzalama anahtarını tutar/kullanır → YALNIZCA çevrimdışı,
#  hava-boşluklu (air-gapped) bir makinede çalıştırın. Private seed ASLA
#  repoya, CI'ya ya da ağa bağlı makineye kopyalanmaz.
#
#  Komutlar:
#    ./ota_tool.py selftest
#        RFC 8032 vektörleriyle (TEST 1/2/3 + SHA(abc)) Ed25519 gerçeklemesini
#        doğrular. İmzalamadan ÖNCE mutlaka çalıştırın.
#    ./ota_tool.py keygen --label <key-id>
#        Yeni rastgele Ed25519 seed üretir; public key'i C dizisi olarak basar
#        (ota_trust.cpp'ye gömülecek). Seed'i EKRANA basar — güvenli saklayın.
#    ./ota_tool.py build --seed-hex <64hex> --key-id <id> --target <t> \
#        --pkg-ver <N> --min-app <M> --payload <bin> --out <otm1> [--flags F]
#        OTM1 zarfı kurar + imzalar. payload SHA-256 otomatik hesaplanır.
#    ./ota_tool.py verify --envelope <otm1> --payload <bin> --pubkey-hex <64hex>
#        Zarfı parse edip imzayı + payload hash'ini doğrular (dogfood).
#    ./ota_tool.py openssl-export --seed-hex <64hex> --out-prefix <p>
#        OpenSSL ile çapraz-doğrulama için PKCS#8 + SPKI PEM üretir.
#
#  NOT: Buradaki Ed25519 saf-Python'dur (yavaş, sabit-zamanlı DEĞİL) —
#  yalnızca ÇEVRİMDIŞI imzalama içindir. Cihaz üstü DOĞRULAMA her zaman
#  BoringSSL (sabit-zamanlı) ile yapılır. Ayrıntı: docs/MODULE_OTA_UPDATES.md
# ═══════════════════════════════════════════════════════════════════════════
from __future__ import annotations

import argparse
import hashlib
import secrets
import struct
import sys
import time

# ─────────────────────────────────────────────────────────────────────────────
#  Ed25519 (RFC 8032, saf-Python, big-int) — yalnızca çevrimdışı imzalama.
# ─────────────────────────────────────────────────────────────────────────────

Q = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, Q - 2, Q)) % Q
SQRT_M1 = pow(2, (Q - 1) // 4, Q)  # sqrt(-1) mod Q


def _xrecover(y: int, bit: int) -> int:
    if not (0 <= y < Q):
        raise ValueError("y aralık dışı")
    xx = (y * y - 1) * pow(D * y * y + 1, Q - 2, Q) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * SQRT_M1) % Q
    if (x * x - xx) % Q != 0:
        raise ValueError("karekök yok (eğri dışı nokta)")
    if (x & 1) != bit:
        x = Q - x
    return x


def _encodepoint(x: int, y: int) -> bytes:
    return ((y & ((1 << 255) - 1)) | ((x & 1) << 255)).to_bytes(32, "little")


def _decodepoint(s: bytes) -> tuple[int, int]:
    if len(s) != 32:
        raise ValueError("nokta uzunluğu 32 olmalı")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    return _xrecover(y, s[31] >> 7), y


def _edwards_add(p: tuple[int, int], q: tuple[int, int]) -> tuple[int, int]:
    (x1, y1), (x2, y2) = p, q
    # a = -1 için twisted-Edwards toplama (tam formül, istisnasız).
    x3 = (x1 * y2 + x2 * y1) * pow(1 + D * x1 * x2 * y1 * y2, Q - 2, Q) % Q
    y3 = (y1 * y2 + x1 * x2) * pow(1 - D * x1 * x2 * y1 * y2, Q - 2, Q) % Q
    return x3, y3


_IDENTITY = (0, 1)
_GY = (4 * pow(5, Q - 2, Q)) % Q
_GX = _xrecover(_GY, 0)
G = (_GX, _GY)


def _scalarmult(p: tuple[int, int], e: int) -> tuple[int, int]:
    if e < 0:
        raise ValueError("negatif skaler")
    # Yinelenen kare-al + çiftle-ve-topla (yavaş ama açık/doğru).
    acc = _IDENTITY
    base = p
    while e > 0:
        if e & 1:
            acc = _edwards_add(acc, base)
        base = _edwards_add(base, base)
        e >>= 1
    return acc


def _clamp(s32: bytes) -> int:
    a = bytearray(s32)
    a[0] &= 0xF8
    a[31] &= 0x7F
    a[31] |= 0x40
    return int.from_bytes(a, "little")


def ed25519_pubkey_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed 32 bayt olmalı")
    h = hashlib.sha512(seed).digest()
    return _encodepoint(*_scalarmult(G, _clamp(h[:32])))


def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("seed 32 bayt olmalı")
    h = hashlib.sha512(seed).digest()
    s, prefix = _clamp(h[:32]), h[32:]
    pk = _encodepoint(*_scalarmult(G, s))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L
    r_enc = _encodepoint(*_scalarmult(G, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + msg).digest(), "little") % L
    S = (r + k * s) % L
    return r_enc + S.to_bytes(32, "little")


def ed25519_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    r_enc, s_enc = sig[:32], sig[32:]
    S = int.from_bytes(s_enc, "little")
    if S >= L:
        return False
    try:
        R = _decodepoint(r_enc)
        A = _decodepoint(pk)
    except ValueError:
        return False
    # Küçük-mertebe R reddi (libsodium/BoringSSL ile aynı katılık):
    # geçerli R=rB'nin mertebesi L'dir (8 ile bölünmez); [8]R==0 ise R
    # düşük-mertebelidir (mertebe ∈ {1,2,4,8}) → reddet.
    if _scalarmult(R, 8) == _IDENTITY:
        return False
    k = int.from_bytes(hashlib.sha512(r_enc + pk + msg).digest(), "little") % L
    # Kofaktörlü denklem: [8]([S]B − [k]A) == [8]R
    SB = _scalarmult(G, S)
    kA = _scalarmult(A, k)
    diff = _edwards_add(SB, ((Q - kA[0]) % Q, kA[1]))
    return _scalarmult(diff, 8) == _scalarmult(R, 8)


# RFC 8032 §7.1 yetkili vektörler (boşluksuz hex).
RFC_VECTORS = [
    {
        "name": "TEST 1 (boş mesaj)",
        "seed": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "pk": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "msg": "",
        "sig": "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
               "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    },
    {
        "name": "TEST 2 (1 bayt)",
        "seed": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "pk": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "msg": "72",
        "sig": "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
               "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    },
    {
        "name": "TEST 3 (2 bayt)",
        "seed": "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "pk": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "msg": "af82",
        "sig": "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
               "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    },
    {
        "name": "TEST SHA(abc) (64 bayt)",
        "seed": "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "pk": "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "msg": "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
               "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        "sig": "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
               "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
    },
]


def cmd_selftest() -> int:
    print("RFC 8032 §7.1 Ed25519 vektörleri doğrulanıyor...")
    for v in RFC_VECTORS:
        seed, pk = bytes.fromhex(v["seed"]), bytes.fromhex(v["pk"])
        msg, sig = bytes.fromhex(v["msg"]), bytes.fromhex(v["sig"])
        got_pk = ed25519_pubkey_from_seed(seed)
        if got_pk != pk:
            print(f"  ✗ {v['name']}: public key uyuşmazlığı")
            print(f"    beklenen: {v['pk']}\n    hesaplanan: {got_pk.hex()}")
            return 1
        got_sig = ed25519_sign(seed, msg)
        if got_sig != sig:
            print(f"  ✗ {v['name']}: imza uyuşmazlığı")
            return 1
        if not ed25519_verify(pk, msg, sig):
            print(f"  ✗ {v['name']}: verify() başarısız")
            return 1
        # Negatif: tek-bit bozulma reddedilmeli.
        bad = bytearray(sig)
        bad[0] ^= 0x01
        if ed25519_verify(pk, msg, bytes(bad)):
            print(f"  ✗ {v['name']}: bozuk imza KABUL edildi!")
            return 1
        print(f"  ✓ {v['name']}: keygen + sign + verify + negatif")
    print("TÜM RFC VEKTÖRLERİ GEÇTİ ✓")
    return 0


# ─────────────────────────────────────────────────────────────────────────────
#  OTM1 zarfı (C++ ota_format ile BİREBİR aynı yerleşim — big-endian).
# ─────────────────────────────────────────────────────────────────────────────

OTM1_MAGIC = b"OTM1"
OTM1_VERSION = 1
FLAG_CRITICAL = 0x0001


def build_signed_portion(
    *,
    flags: int,
    package_version: int,
    min_app_version: int,
    payload: bytes,
    target: str,
    key_id: str,
    issued_at: int,
) -> bytes:
    for label, s in (("target", target), ("key_id", key_id)):
        if not (1 <= len(s) <= 128):
            raise ValueError(f"{label} 1..128 karakter olmalı")
        # C++ ota_format ile BİREBİR: görünür ASCII (NUL/boşluk/kontrol yok).
        if any(not (0x21 <= ord(c) <= 0x7E) for c in s):
            raise ValueError(f"{label} görünür ASCII (0x21..0x7E) olmalı")
    t, k = target.encode("ascii"), key_id.encode("ascii")
    out = bytearray()
    out += OTM1_MAGIC
    out += struct.pack(">H", OTM1_VERSION)
    out += struct.pack(">H", flags)
    out += struct.pack(">I", package_version)
    out += struct.pack(">I", min_app_version)
    out += struct.pack(">Q", len(payload))
    out += hashlib.sha256(payload).digest()
    out += struct.pack(">H", len(t)) + t
    out += struct.pack(">H", len(k)) + k
    out += struct.pack(">Q", issued_at)
    return bytes(out)


def build_envelope(signed: bytes, seed: bytes) -> bytes:
    return signed + ed25519_sign(seed, signed)


def parse_envelope(env: bytes) -> dict:
    """C++ XvfParse/OtaParse ile aynı katılıkta saf-Python parse (dogfood)."""
    def need(n: int, why: str):
        if len(env) < off[0] + n:
            raise ValueError(f"kesik zarf: {why}")

    off = [0]

    def take(n: int, why: str) -> bytes:
        need(n, why)
        b = env[off[0]:off[0] + n]
        off[0] += n
        return b

    if take(4, "magic") != OTM1_MAGIC:
        raise ValueError("magic uyuşmazlığı")
    (ver,) = struct.unpack(">H", take(2, "ver"))
    if ver != OTM1_VERSION:
        raise ValueError(f"sürüm: {ver}")
    (flags,) = struct.unpack(">H", take(2, "flags"))
    if flags & ~FLAG_CRITICAL:
        raise ValueError(f"bilinmeyen flag: {flags:#x}")
    (pkg_ver,) = struct.unpack(">I", take(4, "pkg"))
    (min_app,) = struct.unpack(">I", take(4, "min_app"))
    (plen,) = struct.unpack(">Q", take(8, "plen"))
    phash = take(32, "sha")
    (tlen,) = struct.unpack(">H", take(2, "tlen"))
    if not (1 <= tlen <= 128):
        raise ValueError("target_len")
    target = take(tlen, "target").decode("ascii")
    if any(not (0x21 <= ord(c) <= 0x7E) for c in target):
        raise ValueError("target görünür ASCII değil")
    (klen,) = struct.unpack(">H", take(2, "klen"))
    if not (1 <= klen <= 128):
        raise ValueError("key_id_len")
    key_id = take(klen, "key_id").decode("ascii")
    if any(not (0x21 <= ord(c) <= 0x7E) for c in key_id):
        raise ValueError("key_id görünür ASCII değil")
    (issued,) = struct.unpack(">Q", take(8, "issued"))
    signed_len = off[0]
    sig = take(64, "sig")
    if off[0] != len(env):
        raise ValueError("fazlalık bayt")
    return {
        "flags": flags, "package_version": pkg_ver, "min_app_version": min_app,
        "payload_size": plen, "payload_sha256": phash, "target": target,
        "key_id": key_id, "issued_at": issued,
        "signed": env[:signed_len], "signature": sig,
    }


# ═════════════════════════════════════════════════════════════════════════
#  Faz 3 araçları — anahtar üretimi, yayın (index + OTM1 zarfları), doğrulama.
#  GÜVENLİK: seed ASLA argv'de ya da stdout'ta taşınmaz; yalnızca 0600 bir
#  dosyada, DEPO DIŞINDA bulunur. CI'da seed GitHub Actions Secret'tan
#  geçici (umask 077) bir dosyaya yazılır ve iş bitince silinir.
# ═════════════════════════════════════════════════════════════════════════
import base64  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
from pathlib import Path  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
INDEX_FORMAT = "xfolder-ota-index/1"
# Yalnızca bu önek altındaki URL'ler index'e yazılabilir (istemci de aynı
# kısıtı uygular: savunma derinliği).
ALLOWED_URL_PREFIX = "https://github.com/a23521745-hub/X-Folder/releases/download/"
MAX_APK_BYTES = 300 * 1024 * 1024
MAX_PAYLOAD_BYTES = 256 * 1024 * 1024  # native kOtaMaxPayloadBytes ile aynı
MAX_INDEX_BYTES = 256 * 1024          # native kOtaMaxIndexBytes ile aynı
HOSTTEST_KEY_ID = "xvault-ota-hosttest-v1"  # yalnızca host testleri (gizli değil)


def _check_key_id(key_id: str) -> None:
    if not (1 <= len(key_id) <= 128) or any(
        not (0x21 <= ord(c) <= 0x7E) for c in key_id
    ):
        raise SystemExit(f"key_id 1..128 görünür ASCII olmalı: {key_id!r}")


def _check_url(url: str) -> str:
    if not isinstance(url, str) or not url.startswith(ALLOWED_URL_PREFIX):
        raise SystemExit(f"URL izinli önekle başlamalı ({ALLOWED_URL_PREFIX}): {url!r}")
    if any(ord(c) <= 0x20 or ord(c) > 0x7E for c in url):
        raise SystemExit(f"URL yalnızca görünür ASCII içermeli: {url!r}")
    return url


def _read_seed(path: str) -> bytes:
    p = Path(path)
    if not p.is_file():
        raise SystemExit(f"seed dosyası yok: {path}")
    if p.stat().st_mode & 0o077:
        raise SystemExit(f"seed dosyası 0600 olmalı (grup/diğer erişimi kapalı): {path}")
    seed = bytes.fromhex(p.read_text(encoding="ascii").strip())
    if len(seed) != 32:
        raise SystemExit("seed 32 bayt (64 hex karakter) olmalı")
    return seed


def _refuse_inside_repo(path: Path, what: str) -> None:
    try:
        path.resolve().relative_to(REPO_ROOT)
    except ValueError:
        return
    raise SystemExit(f"{what} depo İÇİNDE olamaz (özel anahtar sızıntısı riski): {path}")


def _parse_sigfile(blob: bytes) -> tuple[str, bytes]:
    """index.sig: [1B key_id_len][key_id][64B imza] — C++ ota_index.cpp ile BİREBİR."""
    if len(blob) < 1 + 1 + 64:
        raise ValueError("sig dosyası çok kısa")
    klen = blob[0]
    if not (1 <= klen <= 128):
        raise ValueError("key_id_len 1..128 olmalı")
    if len(blob) != 1 + klen + 64:
        raise ValueError("sig dosyası boyutu uyuşmuyor (kesik veya fazlalık)")
    kid = blob[1:1 + klen]
    if any(not (0x21 <= b <= 0x7E) for b in kid):
        raise ValueError("key_id görünür ASCII değil")
    return kid.decode("ascii"), blob[1 + klen:]


def cmd_keygen(args) -> int:
    _check_key_id(args.key_id)
    seed_out = Path(args.seed_out)
    _refuse_inside_repo(seed_out, "seed dosyası")
    seed = os.urandom(32)
    # O_EXCL: mevcut bir seed ASLA ezilmez.
    fd = os.open(seed_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(seed.hex() + "\n")
    pk = ed25519_pubkey_from_seed(seed)
    probe = b"xfolder-keygen-selftest"
    if not ed25519_verify(pk, probe, ed25519_sign(seed, probe)):
        raise SystemExit("öz-doğrulama başarısız (anahtar kullanılmamalı)")
    print(f"key_id:  {args.key_id}")
    print(f"pub_hex: {pk.hex()}  (ortak anahtar — commit edilebilir)")
    print(f"seed:    {seed_out}  (ÖZEL — yalnızca GitHub Actions Secret'a aktarın)")
    if args.header_out:
        hdr = Path(args.header_out)
        if hdr.exists() and not args.force:
            raise SystemExit(f"zaten var (üzerine yazmak için --force): {hdr}")
        hdr.parent.mkdir(parents=True, exist_ok=True)
        c = ", ".join(f"0x{b:02x}" for b in pk)
        # Saf ASCII: ci_release.py basligi encoding="ascii" okur ve C++
        # araç zincirinde ASCII-olmayan bayt riski dogurur.
        hdr.write_text(
            "// Faz 3 PRODUCTION OTA trust anchor - PUBLIC key only (no private key).\n"
            "// Generated by scripts/ota_tool.py keygen. Do not edit by hand.\n"
            "#ifndef XV_OTA_RELEASE_ANCHOR_H_\n"
            "#define XV_OTA_RELEASE_ANCHOR_H_\n"
            f'#define XV_OTA_RELEASE_KEY_ID "{args.key_id}"\n'
            f"#define XV_OTA_RELEASE_PUBKEY {{ {c} }}\n"
            "#endif\n",
            encoding="ascii",
        )
        print(f"anchor başlığı: {hdr}  (commit edin)")
    return 0


def cmd_pubkey(args) -> int:
    print(ed25519_pubkey_from_seed(_read_seed(args.seed_file)).hex())
    return 0


def cmd_build(args) -> int:
    _check_key_id(args.key_id)
    seed = _read_seed(args.seed_file)
    payload = Path(args.payload).read_bytes()
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise SystemExit("payload sınırı aşıyor")
    signed = build_signed_portion(
        flags=args.flags,
        package_version=args.pkg_ver,
        min_app_version=args.min_app,
        payload=payload,
        target=args.target,
        key_id=args.key_id,
        issued_at=args.issued_at or int(time.time()),
    )
    env = build_envelope(signed, seed)
    Path(args.out).write_bytes(env)
    info = parse_envelope(env)
    print(f"zarf yazıldı: {args.out} ({len(env)} bayt)")
    print(f"  target={info['target']} pkg_ver={info['package_version']} "
          f"issued_at={info['issued_at']}")
    return 0


def cmd_verify(args) -> int:
    env = Path(args.envelope).read_bytes()
    try:
        info = parse_envelope(env)
    except ValueError as e:
        print(f"GEÇERSİZ ZARF: {e}")
        return 1
    pk = bytes.fromhex(args.pubkey_hex)
    if len(pk) != 32:
        raise SystemExit("pubkey 32 bayt olmalı")
    if not ed25519_verify(pk, info["signed"], info["signature"]):
        print("GEÇERSİZ İMZA")
        return 1
    payload = Path(args.payload).read_bytes()
    if len(payload) != info["payload_size"] or \
            hashlib.sha256(payload).digest() != info["payload_sha256"]:
        print("PAYLOAD HASH UYUŞMAZLIĞI")
        return 1
    print(f"GEÇERLİ ✓ target={info['target']} pkg_ver={info['package_version']}")
    return 0


def cmd_verify_index(args) -> int:
    canon = Path(args.index).read_bytes()
    if not (1 <= len(canon) <= MAX_INDEX_BYTES):
        print("GEÇERSİZ: index boyutu sınır dışı")
        return 1
    try:
        kid, sig = _parse_sigfile(Path(args.sig).read_bytes())
    except ValueError as e:
        print(f"GEÇERSİZ SIG: {e}")
        return 1
    if args.key_id and kid != args.key_id:
        print(f"KEY_ID UYUŞMAZLIĞI: {kid}")
        return 1
    pk = bytes.fromhex(args.pubkey_hex)
    if not ed25519_verify(pk, canon, sig):
        print("GEÇERSİZ İMZA")
        return 1
    print(f"GEÇERLİ ✓ index key_id={kid} bayt={len(canon)}")
    return 0


def cmd_release(args) -> int:
    """spec.json → index.json + index.sig + OTM1 zarfları + payload dosyaları.

    spec biçimi:
      {"seq": int, "issued_at": int (0/yok = şimdi),
       "app": {"version_name": "1.0.0", "version_code": 10000, "min_sdk": 26,
               "apk_file": "...apk", "apk_url": "<izinli önek>..."},
       "payloads": [{"target": "alpine-rootfs-x86_64", "file": "...",
                     "package_version": 10000, "min_app_version": 10000,
                     "critical": false, "payload_url": "...", "envelope_url": "..."}]}
    """
    _check_key_id(args.key_id)
    seed = _read_seed(args.seed_file)
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8"))
    seq = int(spec["seq"])
    if seq < 1:
        raise SystemExit("seq >= 1 olmalı")
    issued = int(spec.get("issued_at") or 0) or int(time.time())
    app = spec["app"]

    # versionCode şeması (rapor §11): MAJOR*10000 + MINOR*100 + PATCH.
    vname = str(app["version_name"])
    parts = vname.split(".")
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        raise SystemExit(f"version_name MAJOR.MINOR.PATCH olmalı: {vname!r}")
    maj, mnr, pat = (int(p) for p in parts)
    if mnr > 99 or pat > 99:
        raise SystemExit("MINOR/PATCH 0..99 olmalı")
    expected_vc = maj * 10000 + mnr * 100 + pat
    if int(app["version_code"]) != expected_vc:
        raise SystemExit(f"version_code {app['version_code']} ≠ şema {expected_vc} ({vname})")

    apk_src = Path(app["apk_file"])
    apk = apk_src.read_bytes()
    if not (1 <= len(apk) <= MAX_APK_BYTES):
        raise SystemExit("APK boyutu sınır dışı")

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    apk_name = apk_src.name
    (out / apk_name).write_bytes(apk)

    payloads = []
    for p in spec.get("payloads", []):
        target = str(p["target"])
        data = Path(p["file"]).read_bytes()
        if len(data) > MAX_PAYLOAD_BYTES:
            raise SystemExit(f"payload sınırı aşıyor: {target}")
        pkg = int(p["package_version"])
        minapp = int(p["min_app_version"])
        if pkg < 1:
            raise SystemExit(f"package_version >= 1 olmalı: {target}")
        flags = FLAG_CRITICAL if p.get("critical") else 0
        signed = build_signed_portion(
            flags=flags, package_version=pkg, min_app_version=minapp,
            payload=data, target=target, key_id=args.key_id, issued_at=issued,
        )
        env = build_envelope(signed, seed)
        env_name = f"{target}-{pkg}.otm1"
        pay_name = f"{target}-{pkg}.bin"
        (out / env_name).write_bytes(env)
        (out / pay_name).write_bytes(data)
        payloads.append({
            "target": target,
            "package_version": pkg,
            "min_app_version": minapp,
            "critical": bool(p.get("critical", False)),
            "payload_size": len(data),
            "payload_sha256": hashlib.sha256(data).hexdigest(),
            "payload_url": _check_url(p["payload_url"]),
            "envelope_url": _check_url(p["envelope_url"]),
        })

    index = {
        "format": INDEX_FORMAT,
        "seq": seq,
        "issued_at": issued,
        "key_id": args.key_id,
        "app": {
            "version_code": expected_vc,
            "version_name": vname,
            "min_sdk": int(app["min_sdk"]),
            "apk_url": _check_url(app["apk_url"]),
            "apk_sha256": hashlib.sha256(apk).hexdigest(),
            "apk_size": len(apk),
        },
        "payloads": payloads,
    }
    # Kanonik baytlar: anahtarlar sıralı, boşluksuz, ASCII. İmza BU baytlar üzerinde.
    canon = json.dumps(index, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True).encode("ascii")
    if len(canon) > MAX_INDEX_BYTES:
        raise SystemExit("index sınırı aşıyor")
    sig = ed25519_sign(seed, canon)
    kid = args.key_id.encode("ascii")
    sigfile = bytes([len(kid)]) + kid + sig
    pk = ed25519_pubkey_from_seed(seed)
    if not ed25519_verify(pk, canon, sig):
        raise SystemExit("index öz-doğrulaması başarısız")
    (out / "index.json").write_bytes(canon)
    (out / "index.sig").write_bytes(sigfile)
    print(f"yayın hazır: {out}")
    print(f"  seq={seq} issued_at={issued} app={vname} (vc={expected_vc}) "
          f"apk_sha256={index['app']['apk_sha256'][:16]}…")
    for pl in payloads:
        print(f"  payload {pl['target']} pkg_ver={pl['package_version']} "
              f"sha256={pl['payload_sha256'][:16]}…")
    return 0


def cmd_openssl_export(args) -> int:
    """Ed25519 özel/ortak anahtarı PKCS#8/SPKI PEM olarak yazar (çapraz test için).
    Özel anahtar PEM'i yalnızca O_EXCL ve 0600 ile yazılır."""
    seed = _read_seed(args.seed_file)
    pk = ed25519_pubkey_from_seed(seed)
    priv_der = bytes.fromhex("302e020100300506032b657004220420") + seed
    pub_der = bytes.fromhex("302a300506032b6570032100") + pk

    def pem(label: str, der: bytes) -> str:
        b64 = base64.encodebytes(der).decode("ascii")
        return f"-----BEGIN {label}-----\n{b64}-----END {label}-----\n"

    prefix = Path(args.out_prefix)
    _refuse_inside_repo(prefix, "PEM çıktısı")
    fd = os.open(f"{prefix}.priv.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(pem("PRIVATE KEY", priv_der))
    Path(f"{prefix}.pub.pem").write_text(pem("PUBLIC KEY", pub_der), encoding="ascii")
    print(f"yazıldı: {prefix}.priv.pem (0600) / {prefix}.pub.pem")
    return 0


def cmd_host_fixtures(args) -> int:
    """C++ host testleri için sabit fikstürler. Seed HERKESE AÇIK ve YALNIZCA
    testtir (bytes(range(32))); uygulamaya GÖMÜLMEZ (ota_trust.cpp'de yok)."""
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    # Boş mesaj '-' ile yazılır (boşlukla ayrılmış satır ayrıştırması için).
    lines = [f"{v['pk']} {v['msg'] or '-'} {v['sig']}" for v in RFC_VECTORS]
    (out / "rfc_vectors.txt").write_text("\n".join(lines) + "\n", encoding="ascii")

    seed = bytes(range(32))
    pk = ed25519_pubkey_from_seed(seed)
    (out / "fixture_pubkey.hex").write_text(pk.hex() + "\n", encoding="ascii")
    (out / "fixture_key_id.txt").write_text(HOSTTEST_KEY_ID + "\n", encoding="ascii")

    payload = bytes((i * 37 + 11) & 0xFF for i in range(5000))
    (out / "payload.bin").write_bytes(payload)
    signed = build_signed_portion(
        flags=FLAG_CRITICAL, package_version=10000, min_app_version=10000,
        payload=payload, target="alpine-rootfs-test", key_id=HOSTTEST_KEY_ID,
        issued_at=1_800_000_000,
    )
    (out / "envelope.otm1").write_bytes(build_envelope(signed, seed))

    index_bytes = json.dumps(
        {"format": INDEX_FORMAT, "seq": 7, "issued_at": 1_800_000_000,
         "key_id": HOSTTEST_KEY_ID, "app": {"version_code": 10000},
         "payloads": []},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("ascii")
    sig = ed25519_sign(seed, index_bytes)
    kid = HOSTTEST_KEY_ID.encode("ascii")
    (out / "index.json").write_bytes(index_bytes)
    (out / "index.sig").write_bytes(bytes([len(kid)]) + kid + sig)
    print(f"host fikstürleri yazıldı: {out}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="X-Vault OTA imzalama aracı (Faz 3)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest", help="RFC 8032 vektörleriyle doğrula")

    kg = sub.add_parser("keygen", help="yeni Ed25519 anahtarı (seed dosyaya, O_EXCL)")
    kg.add_argument("--key-id", required=True)
    kg.add_argument("--seed-out", required=True, help="özel seed dosyası (depo DIŞI)")
    kg.add_argument("--header-out", help="üretim anchor başlığı (keys/ota_release_anchor.h)")
    kg.add_argument("--force", action="store_true")

    pkp = sub.add_parser("pubkey", help="seed dosyasından ortak anahtarı yaz")
    pkp.add_argument("--seed-file", required=True)

    b = sub.add_parser("build", help="tek OTM1 zarfı kur + imzala")
    b.add_argument("--seed-file", required=True)
    b.add_argument("--key-id", required=True)
    b.add_argument("--target", required=True)
    b.add_argument("--pkg-ver", type=int, required=True)
    b.add_argument("--min-app", type=int, required=True)
    b.add_argument("--payload", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--flags", type=lambda x: int(x, 0), default=0)
    b.add_argument("--issued-at", type=int, default=0, help="unix epoch (0=şimdi)")

    v = sub.add_parser("verify", help="zarf + payload doğrula")
    v.add_argument("--envelope", required=True)
    v.add_argument("--payload", required=True)
    v.add_argument("--pubkey-hex", required=True)

    vi = sub.add_parser("verify-index", help="index.json + index.sig doğrula")
    vi.add_argument("--index", required=True)
    vi.add_argument("--sig", required=True)
    vi.add_argument("--pubkey-hex", required=True)
    vi.add_argument("--key-id", default="")

    r = sub.add_parser("release", help="yayın: index.json + index.sig + zarflar")
    r.add_argument("--seed-file", required=True)
    r.add_argument("--key-id", required=True)
    r.add_argument("--spec", required=True)
    r.add_argument("--out-dir", required=True)

    oe = sub.add_parser("openssl-export", help="PEM anahtar çifti (çapraz test)")
    oe.add_argument("--seed-file", required=True)
    oe.add_argument("--out-prefix", required=True)

    hf = sub.add_parser("host-fixtures", help="C++ host testi fikstürleri")
    hf.add_argument("--out-dir", required=True)

    args = ap.parse_args()
    dispatch = {
        "selftest": lambda _a: cmd_selftest(),
        "keygen": cmd_keygen,
        "pubkey": cmd_pubkey,
        "build": cmd_build,
        "verify": cmd_verify,
        "verify-index": cmd_verify_index,
        "release": cmd_release,
        "openssl-export": cmd_openssl_export,
        "host-fixtures": cmd_host_fixtures,
    }
    return dispatch[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
