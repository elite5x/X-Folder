// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA host testi (Faz 3)
//
//  Android/JNI GEREKMEZ. Doğrulanan gerçek kod yolları:
//   • Ed25519 (Monocypher): RFC 8032 vektörleri + bozulmuş/malleable imzalar
//   • OTM1 zarfı: Python (scripts/ota_tool.py) üretir, C++ ayrıştırıp doğrular
//   • Anti-rollback / min-app / freshness / hedef politikası
//   • İmzalı index (index.json + index.sig): doğrulama + biçim + boyut sınırları
//
//  Kullanım: ota_host_test <fikstür_dizini>   (bkz. scripts/ota_host_test/run.sh)
// ═══════════════════════════════════════════════════════════════════════════
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sstream>
#include <string>
#include <vector>

#include "xvault/ota_crypto.h"
#include "xvault/ota_format.h"
#include "xvault/ota_index.h"
#include "xvault/ota_status.h"

namespace {

using xvault::OtaStatus;

int g_pass = 0;
int g_fail = 0;

void Check(bool ok, const char* what, int line) {
  if (ok) {
    ++g_pass;
    return;
  }
  ++g_fail;
  std::fprintf(stderr, "FAIL satır %d: %s\n", line, what);
}

#define CHECK(cond) Check((cond), #cond, __LINE__)

bool ReadFile(const std::string& path, std::vector<uint8_t>* out) {
  std::ifstream f(path, std::ios::binary);
  if (!f) return false;
  out->assign(std::istreambuf_iterator<char>(f),
              std::istreambuf_iterator<char>());
  return true;
}

std::string ReadText(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  std::ostringstream ss;
  ss << f.rdbuf();
  return ss.str();
}

std::string Trim(const std::string& s) {
  size_t b = 0;
  size_t e = s.size();
  while (b < e && (s[b] == ' ' || s[b] == '\n' || s[b] == '\r' || s[b] == '\t')) ++b;
  while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\n' || s[e - 1] == '\r' || s[e - 1] == '\t')) --e;
  return s.substr(b, e - b);
}

int HexVal(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool HexToBytes(const std::string& hex, std::vector<uint8_t>* out) {
  if (hex.size() % 2 != 0) return false;
  out->clear();
  out->reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    const int hi = HexVal(hex[i]);
    const int lo = HexVal(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out->push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

// Ed25519 grup mertebesi L (büyük-endian hex → little-endian bayt).
// L = 2^252 + 27742317777372353535851937790883648493
std::vector<uint8_t> GroupOrderLe() {
  std::vector<uint8_t> be;
  HexToBytes("1000000000000000000000000000000014def9dea2f79cd65812631a5cf5d3ed",
             &be);
  std::vector<uint8_t> le(be.rbegin(), be.rend());
  return le;
}

// out = s + L (256-bit little-endian). s < L ise taşma olmaz (s+L < 2^253).
void AddGroupOrder(const uint8_t s[32], uint8_t out[32]) {
  static const std::vector<uint8_t> kL = GroupOrderLe();
  unsigned carry = 0;
  for (int i = 0; i < 32; ++i) {
    const unsigned v = static_cast<unsigned>(s[i]) +
                       static_cast<unsigned>(kL[static_cast<size_t>(i)]) + carry;
    out[i] = static_cast<uint8_t>(v & 0xFFU);
    carry = v >> 8;
  }
}

OtaStatus VerifyEd(const std::vector<uint8_t>& pk, const std::vector<uint8_t>& msg,
                   const std::vector<uint8_t>& sig) {
  return xvault::OtaEd25519Verify(pk.data(), msg.data(), msg.size(), sig.data());
}

void TestRfc8032(const std::string& dir) {
  std::istringstream in(ReadText(dir + "/rfc_vectors.txt"));
  std::string pk_hex;
  std::string msg_hex;
  std::string sig_hex;
  int n = 0;
  while (in >> pk_hex >> msg_hex >> sig_hex) {
    ++n;
    std::vector<uint8_t> pk;
    std::vector<uint8_t> msg;
    std::vector<uint8_t> sig;
    CHECK(HexToBytes(pk_hex, &pk) && pk.size() == 32);
    if (msg_hex == "-") {
      msg.clear();
    } else {
      CHECK(HexToBytes(msg_hex, &msg));
    }
    CHECK(HexToBytes(sig_hex, &sig) && sig.size() == 64);
    if (pk.size() != 32 || sig.size() != 64) continue;

    // Pozitif: geçerli RFC imzası kabul edilir.
    CHECK(VerifyEd(pk, msg, sig) == OtaStatus::kOk);

    // Negatif 1: mesajın bir biti değişti.
    if (!msg.empty()) {
      std::vector<uint8_t> m2 = msg;
      m2[0] ^= 0x01;
      CHECK(VerifyEd(pk, m2, sig) == OtaStatus::kSigInvalid);
    }
    // Negatif 2: imzanın R bölümünde bit değişti.
    std::vector<uint8_t> s2 = sig;
    s2[10] ^= 0x10;
    CHECK(VerifyEd(pk, msg, s2) == OtaStatus::kSigInvalid);
    // Negatif 3: MALLEABILITY — aynı imza, S' = S + L (RFC 8032 §5.1.7: S < L zorunlu).
    std::vector<uint8_t> s3 = sig;
    AddGroupOrder(sig.data() + 32, s3.data() + 32);
    CHECK(VerifyEd(pk, msg, s3) == OtaStatus::kSigInvalid);
    // Negatif 4: ortak anahtarın bir biti değişti.
    std::vector<uint8_t> pk2 = pk;
    pk2[5] ^= 0x04;
    CHECK(VerifyEd(pk2, msg, sig) == OtaStatus::kSigInvalid);
  }
  CHECK(n == 4);
  std::fprintf(stderr, "  RFC 8032 vektörleri: %d\n", n);
}

void TestEnvelope(const std::string& dir) {
  std::vector<uint8_t> env;
  std::vector<uint8_t> payload;
  CHECK(ReadFile(dir + "/envelope.otm1", &env));
  CHECK(ReadFile(dir + "/payload.bin", &payload));
  std::vector<uint8_t> pk;
  CHECK(HexToBytes(Trim(ReadText(dir + "/fixture_pubkey.hex")), &pk) && pk.size() == 32);
  if (env.empty() || pk.size() != 32) return;

  xvault::OtaManifestView view{};
  CHECK(xvault::OtaParse(env.data(), env.size(), &view) == OtaStatus::kOk);
  CHECK(view.payload_size == payload.size());
  CHECK(view.package_version == 10000U);
  CHECK(view.min_app_version == 10000U);
  CHECK(view.issued_at == 1800000000ULL);
  const char kTarget[] = "alpine-rootfs-test";
  CHECK(view.target_len == sizeof(kTarget) - 1 &&
        std::memcmp(view.target, kTarget, sizeof(kTarget) - 1) == 0);
  CHECK(xvault::OtaEd25519Verify(pk.data(), env.data(), view.signed_len,
                                 view.signature) == OtaStatus::kOk);

  // Bozulma: her değişiklik imzayı geçersiz kılmalı (yapı hâlâ geçerli kalsa bile).
  auto tampered_sig_check = [&](size_t off) {
    std::vector<uint8_t> e = env;
    e[off] ^= 0x01;
    xvault::OtaManifestView v2{};
    if (xvault::OtaParse(e.data(), e.size(), &v2) != OtaStatus::kOk) {
      return OtaStatus::kMalformed;
    }
    return xvault::OtaEd25519Verify(pk.data(), e.data(), v2.signed_len,
                                    v2.signature);
  };
  CHECK(tampered_sig_check(11) == OtaStatus::kSigInvalid);  // package_version
  CHECK(tampered_sig_check(24) == OtaStatus::kSigInvalid);  // payload_sha256
  CHECK(tampered_sig_check(env.size() - 1) == OtaStatus::kSigInvalid);  // imza

  // Yapısal: kesik ve fazlalık bayt reddedilir.
  xvault::OtaManifestView scratch{};
  std::vector<uint8_t> cut(env.begin(), env.end() - 1);
  CHECK(xvault::OtaParse(cut.data(), cut.size(), &scratch) == OtaStatus::kMalformed);
  std::vector<uint8_t> extra = env;
  extra.push_back(0x00);
  CHECK(xvault::OtaParse(extra.data(), extra.size(), &scratch) == OtaStatus::kMalformed);

  // Politika: anti-rollback, min-app, hedef, freshness.
  xvault::OtaInstallPolicy p{};
  p.current_version = 10000;
  p.app_version = 10000;
  p.now_epoch_sec = 0;
  p.expected_target = kTarget;
  p.expected_target_len = sizeof(kTarget) - 1;
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kOk);  // idempotent onarım

  p.current_version = 10001;  // cihazda daha yeni sürüm var → geri sarma
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kRollback);
  p.current_version = 10000;

  p.app_version = 9999;  // paket daha yeni uygulama istiyor
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kMinApp);
  p.app_version = 10000;

  const char kOther[] = "alpine-rootfs-other";
  p.expected_target = kOther;
  p.expected_target_len = sizeof(kOther) - 1;
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kBadArg);  // hedef uyuşmazlığı
  p.expected_target = kTarget;
  p.expected_target_len = sizeof(kTarget) - 1;

  p.now_epoch_sec = 1800000000ULL - 100000ULL;  // issued_at gelecekte (skew 24 sa aşar)
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kManifestFuture);

  p.now_epoch_sec = 1800000000ULL + 1000ULL;
  p.max_age_sec = 500;  // yaş 1000 > 500
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kManifestStale);
  p.max_age_sec = 0;  // bayatlık kontrolü kapalı
  CHECK(xvault::OtaAuthorizeInstall(view, p) == OtaStatus::kOk);
}

void TestIndex(const std::string& dir) {
  std::vector<uint8_t> idx;
  std::vector<uint8_t> sigf;
  CHECK(ReadFile(dir + "/index.json", &idx));
  CHECK(ReadFile(dir + "/index.sig", &sigf));
  std::vector<uint8_t> pk;
  CHECK(HexToBytes(Trim(ReadText(dir + "/fixture_pubkey.hex")), &pk) && pk.size() == 32);
  const std::string kid = Trim(ReadText(dir + "/fixture_key_id.txt"));
  if (idx.empty() || sigf.empty() || pk.size() != 32) return;

  auto verify = [&](const std::vector<uint8_t>& i, const std::vector<uint8_t>& s,
                    const char* k) {
    return xvault::OtaVerifyIndexSigWithKey(i.data(), i.size(), s.data(), s.size(),
                                            k, pk.data());
  };
  CHECK(verify(idx, sigf, kid.c_str()) == OtaStatus::kOk);

  std::vector<uint8_t> idx2 = idx;
  idx2[12] ^= 0x01;  // index içeriği değişti
  CHECK(verify(idx2, sigf, kid.c_str()) == OtaStatus::kSigInvalid);

  CHECK(verify(idx, sigf, "xvault-ota-other-v1") == OtaStatus::kKeyUnknown);

  std::vector<uint8_t> s_short = sigf;
  s_short.pop_back();
  CHECK(verify(idx, s_short, kid.c_str()) == OtaStatus::kMalformed);

  std::vector<uint8_t> s_extra = sigf;
  s_extra.push_back(0x00);
  CHECK(verify(idx, s_extra, kid.c_str()) == OtaStatus::kMalformed);

  std::vector<uint8_t> s_zero_klen = sigf;
  s_zero_klen[0] = 0;
  CHECK(verify(idx, s_zero_klen, kid.c_str()) == OtaStatus::kMalformed);

  std::vector<uint8_t> s_space = sigf;
  s_space[1] = 0x20;  // key_id içinde boşluk (görünür ASCII değil)
  CHECK(verify(idx, s_space, kid.c_str()) == OtaStatus::kMalformed);

  std::vector<uint8_t> empty;
  CHECK(verify(empty, sigf, kid.c_str()) == OtaStatus::kMalformed);

  std::vector<uint8_t> big(xvault::kOtaMaxIndexBytes + 1, 0x20);
  CHECK(verify(big, sigf, kid.c_str()) == OtaStatus::kTooLarge);

  // Üretim yolu: host derlemesinde anchor tablosu BOŞ → fail-closed (kKeyUnknown).
  CHECK(xvault::OtaVerifyIndexSig(idx.data(), idx.size(), sigf.data(), sigf.size()) ==
        OtaStatus::kKeyUnknown);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "kullanım: %s <fikstür_dizini>\n", argv[0]);
    return 2;
  }
  const std::string dir = argv[1];
  TestRfc8032(dir);
  TestEnvelope(dir);
  TestIndex(dir);
  std::printf("ota_host_test: %d geçti, %d başarısız\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
