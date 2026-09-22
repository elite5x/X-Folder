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


def cmd_keygen(label: str) -> int:
    seed = secrets.token_bytes(32)
    pk = ed25519_pubkey_from_seed(seed)
    print(f"key_id: {label}")
    print()
    print("!!! SEED (PRIVATE) — ÇEVRİMDIŞI SAKLAYIN, ASLA PAYLAŞMAYIN !!!")
    print(f"  seed_hex: {seed.hex()}")
    print()
    print("public key (ota_trust.cpp'ye gömülecek):")
    print(f"  pub_hex:  {pk.hex()}")
    c = ", ".join(f"0x{b:02x}" for b in pk)
    print(f"  C dizisi: {{ {c} }}")
    # Öz-doğrulama.
    assert ed25519_verify(pk, b"selftest", ed25519_sign(seed, b"selftest"))
    print("  (öz-doğrulama ✓)")
    return 0


def cmd_build(args) -> int:
    seed = bytes.fromhex(args.seed_hex)
    if len(seed) != 32:
        print("seed_hex 64 hex karakter olmalı", file=sys.stderr)
        return 1
    payload = open(args.payload, "rb").read()
    signed = build_signed_portion(
        flags=args.flags,
        package_version=args.pkg_ver,
        min_app_version=args.min_app,
        payload=payload,
        target=args.target,
        key_id=args.key_id,
        issued_at=args.issued_at if args.issued_at else int(time.time()),
    )
    env = build_envelope(signed, seed)
    # Yazmadan önce öz-doğrulama (dogfood).
    info = parse_envelope(env)
    pk = ed25519_pubkey_from_seed(seed)
    assert ed25519_verify(pk, info["signed"], info["signature"]), "öz-imza hatası"
    assert hashlib.sha256(payload).digest() == info["payload_sha256"]
    open(args.out, "wb").write(env)
    print(f"zarf yazıldı: {args.out} ({len(env)} bayt)")
    print(f"  target={info['target']} pkg_ver={info['package_version']} "
          f"min_app={info['min_app_version']} size={info['payload_size']} "
          f"sha256={info['payload_sha256'].hex()[:16]}… key={info['key_id']}")
    return 0


def cmd_verify(args) -> int:
    env = open(args.envelope, "rb").read()
    payload = open(args.payload, "rb").read()
    try:
        info = parse_envelope(env)
    except ValueError as e:
        print(f"GEÇERSİZ ZARF: {e}")
        return 1
    pk = bytes.fromhex(args.pubkey_hex)
    if not ed25519_verify(pk, info["signed"], info["signature"]):
        print("GEÇERSİZ İMZA")
        return 1
    if len(payload) != info["payload_size"] or \
            hashlib.sha256(payload).digest() != info["payload_sha256"]:
        print("PAYLOAD HASH UYUŞMAZLIĞI")
        return 1
    print(f"GEÇERLİ ✓ target={info['target']} pkg_ver={info['package_version']} "
          f"key={info['key_id']}")
    return 0


def cmd_openssl_export(args) -> int:
    """OpenSSL çapraz-doğrulama için PEM üretir (PKCS#8 + SPKI)."""
    seed = bytes.fromhex(args.seed_hex)
    if len(seed) != 32:
        print("seed_hex 64 hex karakter olmalı", file=sys.stderr)
        return 1
    pk = ed25519_pubkey_from_seed(seed)
    import base64

    def pem(der: bytes, label: str) -> bytes:
        b64 = base64.encodebytes(der).decode("ascii")
        return f"-----BEGIN {label}-----\n{b64}-----END {label}-----\n".encode()

    # PKCS#8 Ed25519: 302e020100300506032b657004220420 || seed
    p8 = bytes.fromhex("302e020100300506032b657004220420") + seed
    # SPKI Ed25519: 302a300506032b6570032100 || pk
    spki = bytes.fromhex("302a300506032b6570032100") + pk
    open(f"{args.out_prefix}.priv.pem", "wb").write(pem(p8, "PRIVATE KEY"))
    open(f"{args.out_prefix}.pub.pem", "wb").write(pem(spki, "PUBLIC KEY"))
    print(f"yazıldı: {args.out_prefix}.priv.pem / {args.out_prefix}.pub.pem")
    print("çapraz test: openssl pkeyutl -verify -pubin -inkey <pub.pem> "
          "-rawin -in <msg> -sigfile <sig>")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="X-Vault OTA imzalama aracı")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest", help="RFC 8032 vektörleriyle doğrula")
    kg = sub.add_parser("keygen", help="yeni Ed25519 seed üret")
    kg.add_argument("--label", required=True, help="key_id")
    b = sub.add_parser("build", help="OTM1 zarfı kur + imzala")
    b.add_argument("--seed-hex", required=True)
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
    oe = sub.add_parser("openssl-export", help="OpenSSL PEM üret")
    oe.add_argument("--seed-hex", required=True)
    oe.add_argument("--out-prefix", required=True)
    args = ap.parse_args()
    if args.cmd == "selftest":
        return cmd_selftest()
    if args.cmd == "keygen":
        return cmd_keygen(args.label)
    if args.cmd == "build":
        return cmd_build(args)
    if args.cmd == "verify":
        return cmd_verify(args)
    if args.cmd == "openssl-export":
        return cmd_openssl_export(args)
    return 2


if __name__ == "__main__":
    sys.exit(main())
