// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA ayrıştırıcı mutasyon-fuzz'ı (host; ASan/UBSan ile koşulur).
//
//  Girdi: `ota_tool.py host-fixtures` çıktısı (zarf, imzalı index, anahtar).
//  Her iterasyonda OTM1 zarfı (OtaParse) ve imzalı index
//  (OtaVerifyIndexSigWithKey) 1-3 bayt düzeyi mutasyonla bozulur. Kabul
//  kriteri: (a) bozulmamış baz girdi geçerli olmalı, (b) hiçbir çağrı
//  sanitizer raporu üretmemeli ve süreç 0 ile çıkmalı.
//
//  Kullanım: fuzz_parsers <fixture-dir> <iterasyon> <tohum>
// ═══════════════════════════════════════════════════════════════════════════
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <vector>

#include "xvault/ota_format.h"
#include "xvault/ota_index.h"

namespace {

std::vector<uint8_t> ReadAll(const std::string& path) {
  std::ifstream f(path, std::ios::binary);
  return std::vector<uint8_t>(std::istreambuf_iterator<char>(f),
                              std::istreambuf_iterator<char>());
}

std::string Trim(const std::vector<uint8_t>& raw) {
  std::string s(raw.begin(), raw.end());
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ')) {
    s.pop_back();
  }
  return s;
}

bool HexToBytes(const std::string& hex, std::vector<uint8_t>* out) {
  if (hex.size() % 2 != 0) return false;
  out->clear();
  for (size_t i = 0; i < hex.size(); i += 2) {
    auto nib = [](char c) -> int {
      if (c >= '0' && c <= '9') return c - '0';
      if (c >= 'a' && c <= 'f') return c - 'a' + 10;
      if (c >= 'A' && c <= 'F') return c - 'A' + 10;
      return -1;
    };
    const int hi = nib(hex[i]);
    const int lo = nib(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out->push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

// Bir bayt dizisini rastgele bozar (uzunluk alanlarını hedefleyen 0xFF yoğunluğu dahil).
void Mutate(std::vector<uint8_t>* b, std::mt19937_64* rng) {
  if (b->empty()) {
    b->push_back(static_cast<uint8_t>((*rng)()));
    return;
  }
  switch ((*rng)() % 6) {
    case 0:  // bit çevirme
      (*b)[(*rng)() % b->size()] ^= static_cast<uint8_t>(1u << ((*rng)() % 8));
      break;
    case 1:  // rastgele bayt
      (*b)[(*rng)() % b->size()] = static_cast<uint8_t>((*rng)());
      break;
    case 2:  // kırpma (kısa girdi)
      b->resize((*rng)() % (b->size() + 1));
      break;
    case 3: {  // ekleme
      const size_t at = (*rng)() % (b->size() + 1);
      b->insert(b->begin() + static_cast<std::ptrdiff_t>(at),
                static_cast<uint8_t>((*rng)()));
      break;
    }
    case 4: {  // uzunluk alanlarına 0xFF yoğunluğu (taşma denemesi)
      const size_t n = (*rng)() % 9;
      for (size_t i = 0; i < n; ++i) (*b)[(*rng)() % b->size()] = 0xFF;
      break;
    }
    default: {  // parça çoğaltma
      const size_t at = (*rng)() % b->size();
      const size_t len = 1 + (*rng)() % (b->size() - at);
      std::vector<uint8_t> chunk(b->begin() + static_cast<std::ptrdiff_t>(at),
                                 b->begin() + static_cast<std::ptrdiff_t>(at + len));
      b->insert(b->begin() + static_cast<std::ptrdiff_t>(at), chunk.begin(), chunk.end());
      break;
    }
  }
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 4) {
    std::fprintf(stderr, "kullanım: fuzz_parsers <fixture-dir> <iterasyon> <tohum>\n");
    return 2;
  }
  const std::string dir = argv[1];
  const uint64_t iters = std::strtoull(argv[2], nullptr, 10);
  std::mt19937_64 rng(std::strtoull(argv[3], nullptr, 10));

  const auto env = ReadAll(dir + "/envelope.otm1");
  const auto idx = ReadAll(dir + "/index.json");
  const auto sig = ReadAll(dir + "/index.sig");
  std::vector<uint8_t> pk;
  if (!HexToBytes(Trim(ReadAll(dir + "/fixture_pubkey.hex")), &pk) || pk.size() != 32) {
    std::fprintf(stderr, "anahtar okunamadı\n");
    return 2;
  }
  const std::string kid = Trim(ReadAll(dir + "/fixture_key_id.txt"));
  if (env.empty() || idx.empty() || sig.empty() || kid.empty()) {
    std::fprintf(stderr, "fikstür eksik\n");
    return 2;
  }

  // Taban: bozulmamış girdiler geçerli olmalı (aksi hâlde fuzz anlamsızdır).
  xvault::OtaManifestView base_view;
  if (xvault::OtaParse(env.data(), env.size(), &base_view) != xvault::OtaStatus::kOk) {
    std::fprintf(stderr, "taban zarf geçersiz\n");
    return 1;
  }
  if (xvault::OtaVerifyIndexSigWithKey(idx.data(), idx.size(), sig.data(), sig.size(),
                                       kid.c_str(), pk.data()) != xvault::OtaStatus::kOk) {
    std::fprintf(stderr, "taban index imzası geçersiz\n");
    return 1;
  }

  uint64_t env_ok = 0;
  uint64_t idx_ok = 0;
  for (uint64_t i = 0; i < iters; ++i) {
    auto e = env;
    auto x = idx;
    auto s = sig;
    const unsigned muts = 1 + static_cast<unsigned>(rng() % 3);
    for (unsigned m = 0; m < muts; ++m) {
      switch (rng() % 3) {
        case 0: Mutate(&e, &rng); break;
        case 1: Mutate(&x, &rng); break;
        default: Mutate(&s, &rng); break;
      }
    }
    xvault::OtaManifestView view;
    if (xvault::OtaParse(e.data(), e.size(), &view) == xvault::OtaStatus::kOk) ++env_ok;
    const bool index_changed = (x != idx) || (s != sig);
    const bool idx_accepted =
        xvault::OtaVerifyIndexSigWithKey(x.data(), x.size(), s.data(), s.size(), kid.c_str(),
                                         pk.data()) == xvault::OtaStatus::kOk;
    if (idx_accepted) ++idx_ok;
    // KURAL: index veya imza değiştiyse doğrulama REDDETMELİDİR (imza atlatma yok).
    if (index_changed && idx_accepted) {
      std::fprintf(stderr, "HATA: değiştirilmiş index/imza kabul edildi (iterasyon %llu)\n",
                   static_cast<unsigned long long>(i));
      return 1;
    }
  }
  std::printf("fuzz: %llu iterasyon · zarf kabul=%llu · değişmemiş index kabul=%llu · bozulan index reddedildi\n",
              static_cast<unsigned long long>(iters),
              static_cast<unsigned long long>(env_ok),
              static_cast<unsigned long long>(idx_ok));
  return 0;
}
