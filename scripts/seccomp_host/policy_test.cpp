// seccomp_policy derleme çıktısının (BPF programı) host-seviyesi denetimi.
//
// Program, çekirdeğe yüklenmeden küçük bir BPF yorumlayıcısıyla (yalnız
// kullanılan komutlar: LD|W|ABS, ALU|AND|K, JMP|JEQ|K, JMP|JSET|K, RET|K)
// yürütülür; böylece kural kümesi deterministik olarak doğrulanır.
// Yalnız Linux x86_64 hostta derlenir ve çalıştırılır (run.sh denetler).
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "xvault/seccomp_policy.h"

namespace {

struct Data {
  int32_t nr;
  uint32_t arch;
  uint64_t ip;
  uint64_t args[6];
};

uint32_t Load(const Data& d, uint32_t off) {
  if (off == offsetof(struct seccomp_data, nr)) return (uint32_t)d.nr;
  if (off == offsetof(struct seccomp_data, arch)) return d.arch;
  for (unsigned i = 0; i < 6; ++i) {
    const uint32_t base = (uint32_t)offsetof(struct seccomp_data, args[0]) +
                          8u * i;
    if (off == base) return (uint32_t)(d.args[i] & 0xffffffffu);
    if (off == base + 4) return (uint32_t)(d.args[i] >> 32);
  }
  return 0xDEADBEEFu;  // Bilinmeyen ofset: test başarısız olmalı.
}

// Yorumlayıcı: döndürülen değer seccomp dönüş kodudur.
uint32_t Run(const std::vector<sock_filter>& prog, const Data& d) {
  uint32_t a = 0;
  size_t pc = 0;
  for (size_t steps = 0; steps < 8192 && pc < prog.size(); ++steps) {
    const sock_filter& f = prog[pc];
    switch (f.code) {
      case BPF_LD | BPF_W | BPF_ABS:
        a = Load(d, f.k);
        pc += 1;
        break;
      case BPF_ALU | BPF_AND | BPF_K:
        a &= f.k;
        pc += 1;
        break;
      case BPF_JMP | BPF_JEQ | BPF_K:
        pc += 1 + (a == f.k ? f.jt : f.jf);
        break;
      case BPF_JMP | BPF_JSET | BPF_K:
        pc += 1 + ((a & f.k) != 0 ? f.jt : f.jf);
        break;
      case BPF_RET | BPF_K:
        return f.k;
      default:
        return 0xBAD00000u;
    }
  }
  return 0xBAD00001u;  // Program sonuna gelmeden bitti → hata.
}

constexpr uint32_t kAllow = SECCOMP_RET_ALLOW;
constexpr uint32_t kEperm = SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA);
constexpr uint32_t kEnosys = SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA);
constexpr uint32_t kKill = SECCOMP_RET_KILL_PROCESS;

int g_fail = 0;
int g_pass = 0;

void Check(const char* name, uint32_t got, uint32_t want) {
  if (got == want) {
    ++g_pass;
    std::printf("PASS  %s\n", name);
  } else {
    ++g_fail;
    std::printf("FAIL  %s (beklenen=0x%08x gerçek=0x%08x)\n", name, want, got);
  }
}

std::vector<sock_filter> Build(bool net, bool ptrace, bool unixSock) {
  std::vector<sock_filter> prog(xvault::kSeccompMaxInstrs);
  const int n = xvault::SeccompBuildProgram(net, ptrace, unixSock,
                                            prog.data(), static_cast<unsigned>(prog.size()));
  if (n <= 0) {
    std::printf("FAIL  program derlenemedi (rc=%d)\n", n);
    ++g_fail;
    return {};
  }
  prog.resize((size_t)n);
  return prog;
}

Data Call(long nr, uint64_t a0 = 0, uint64_t a1 = 0) {
  Data d{};
  d.nr = (int32_t)nr;
  d.arch = AUDIT_ARCH_X86_64;
  d.args[0] = a0;
  d.args[1] = a1;
  return d;
}

}  // namespace

int main() {
  const auto base = Build(false, false, false);
  if (base.empty()) return 1;

  std::printf("program: %zu komut (sınır %u)\n", base.size(),
              xvault::kSeccompMaxInstrs);
  Check("program çekirdek BPF sınırı içinde (<4096)", base.size() < 4096 ? 0u : 1u,
        0u);

  // ── Temel küme: PRoot/apk/kabuk için gerekli çağrılar ──
  Check("read izinli", Run(base, Call(__NR_read)), kAllow);
  Check("dup3 izinli (aarch64 dup2 yerine)", Run(base, Call(__NR_dup3)), kAllow);
  Check("pread64 izinli", Run(base, Call(__NR_pread64)), kAllow);
  Check("pwrite64 izinli", Run(base, Call(__NR_pwrite64)), kAllow);
  Check("chroot izinli (PRoot -0 öykünmesi için)", Run(base, Call(__NR_chroot)), kAllow);
  Check("fchownat izinli (apk tar çıkarımı)", Run(base, Call(__NR_fchownat)), kAllow);
  Check("setuid izinli (PRoot fake-root)", Run(base, Call(__NR_setuid)), kAllow);
  Check("getresuid izinli", Run(base, Call(__NR_getresuid)), kAllow);
  Check("statfs izinli", Run(base, Call(__NR_statfs)), kAllow);
  Check("mknodat izinli", Run(base, Call(__NR_mknodat)), kAllow);
  Check("clone (ad-alanı bayrağı yok) izinli", Run(base, Call(__NR_clone, 0x11)), kAllow);

  // ── Reddedilenler (kasıtlı) ──
  Check("ptrace (izleyici kipi KAPALI) reddedilir", Run(base, Call(__NR_ptrace)), kEperm);
  Check("process_vm_readv reddedilir", Run(base, Call(__NR_process_vm_readv)), kEperm);
  Check("mount reddedilir", Run(base, Call(__NR_mount)), kEperm);
  Check("bpf reddedilir", Run(base, Call(__NR_bpf)), kEperm);
  Check("seccomp (filtre kurma) reddedilir", Run(base, Call(__NR_seccomp)), kEperm);
  Check("unshare reddedilir", Run(base, Call(__NR_unshare)), kEperm);
  Check("setns reddedilir", Run(base, Call(__NR_setns)), kEperm);
  Check("keyctl reddedilir", Run(base, Call(__NR_keyctl)), kEperm);
  Check("socket (ağ/unix kapalı) reddedilir", Run(base, Call(__NR_socket, AF_UNIX)), kEperm);
  Check("shmget (masaüstü kümesi kapalı) reddedilir", Run(base, Call(__NR_shmget)), kEperm);
  Check("clone NEWUSER reddedilir", Run(base, Call(__NR_clone, CLONE_NEWUSER)), kEperm);
  Check("clone NEWNET reddedilir", Run(base, Call(__NR_clone, CLONE_NEWNET | 0x11)), kEperm);
  Check("clone3 ENOSYS (glibc geri çekilir)", Run(base, Call(__NR_clone3)), kEnosys);

  // ── Mimari ve x32 denetimi ──
  {
    Data d = Call(__NR_read);
    d.arch = AUDIT_ARCH_I386;
    Check("i386 mimari → öldür", Run(base, d), kKill);
    Data x = Call(__NR_read | 0x40000000);
    Check("x32 nr biti → öldür", Run(base, x), kKill);
    // Gerçek x32 syscall numaraları (0x40000000 + küçük nr) hâlâ ölür.
    Data x2 = Call(0x40000000u + __NR_getpid);
    Check("x32 getpid → öldür", Run(base, x2), kKill);
    // PRoot'un SYSCALL_AVOIDER değerleri ÖLDÜRÜLMEMELİ: konuk bu filtreyi
    // tracer'dan miras alır (pty_bridge.cpp:502) ve PRoot "void" ettiği
    // syscall'ların registerına bu değerleri yazar. Eski JSET denetimi
    // konuğu KILL_PROCESS ile öldürüp kabuğu "signal 31" ile susduruyordu.
    Data a1 = Call(0xffffffffu);  // ARM64 SYSCALL_AVOIDER = -1
    Check("avoider 0xffffffff öldürülmez", Run(base, a1), kAllow);
    Data a2 = Call(0xfffffffEu);  // x86_64/i386 SYSCALL_AVOIDER = -2
    Check("avoider 0xfffffffe öldürülmez", Run(base, a2), kAllow);
  }

  // ── Ptrace istisnası (yalnız PRoot kipi) ──
  const auto ptr = Build(false, true, false);
  Check("ptrace izleyici kipinde izinli", Run(ptr, Call(__NR_ptrace)), kAllow);
  // process_vm_readv/writev, ptrace ile AYNI PTRACE_MODE_ATTACH denetimini
  // kullanır (çekirdek: process_vm_readv → ptrace_may_access). İzleyici
  // kipinde ptrace izinli olduğuna göre bunlar da izinli olmalı; ayrıca
  // PRoot'un BİRİNCİL bellek okuma/yazma yolu bunlardır (tracee/mem.c
  // read_string önce process_vm_readv dener). Engellendiklerinde PRoot
  // yavaş ptrace kelime-kelime yoluna düşer.
  Check("process_vm_readv izleyici kipinde izinli",
        Run(ptr, Call(__NR_process_vm_readv)), kAllow);
#ifdef __NR_process_vm_writev
  Check("process_vm_writev izleyici kipinde izinli",
        Run(ptr, Call(__NR_process_vm_writev)), kAllow);
#endif
  // İzleyici kipi KAPALIYKEN hâlâ reddedilmeli (saldırı yüzeyi dar).
  Check("process_vm_readv izleyici kipi kapalıyken reddedilir",
        Run(base, Call(__NR_process_vm_readv)), kEperm);

  // ── Yalnız AF_UNIX (VNC/masaüstü) ──
  const auto uds = Build(false, false, true);
  Check("unix: socket(AF_UNIX) izinli", Run(uds, Call(__NR_socket, AF_UNIX)), kAllow);
  Check("unix: socket(AF_INET) reddedilir", Run(uds, Call(__NR_socket, AF_INET)), kEperm);
  Check("unix: socket(AF_INET6) reddedilir", Run(uds, Call(__NR_socket, AF_INET6)), kEperm);
  Check("unix: socket(AF_NETLINK) reddedilir", Run(uds, Call(__NR_socket, AF_NETLINK)), kEperm);
  Check("unix: üst 32-bit dolu AF_UNIX (kaçış girişimi) reddedilir",
        Run(uds, Call(__NR_socket, (1ull << 32) | AF_UNIX)), kEperm);
  Check("unix: socketpair(AF_INET) reddedilir", Run(uds, Call(__NR_socketpair, AF_INET)), kEperm);
  Check("unix: socketpair(AF_UNIX) izinli", Run(uds, Call(__NR_socketpair, AF_UNIX)), kAllow);
  Check("unix: connect (mevcut fd) izinli", Run(uds, Call(__NR_connect)), kAllow);
  Check("unix: getsockopt (SO_PEERCRED) izinli", Run(uds, Call(__NR_getsockopt)), kAllow);
  Check("unix: shmget masaüstü kümesinde izinli", Run(uds, Call(__NR_shmget)), kAllow);
  Check("unix: ptrace hâlâ reddedilir", Run(uds, Call(__NR_ptrace)), kEperm);

  // ── Ağ kipi (yalnız geliştirici kabuğu, kullanıcı opt-in) ──
  const auto net = Build(true, false, false);
  Check("net: socket(AF_INET) izinli", Run(net, Call(__NR_socket, AF_INET)), kAllow);
  Check("net: socket(AF_NETLINK) izinli", Run(net, Call(__NR_socket, AF_NETLINK)), kAllow);

  // ── Kapasite: taşmada sessiz düşürme YOK (fail-closed) ──
  std::vector<sock_filter> tiny(16);
  Check("kapasite aşımı → -ENOSPC",
        (uint32_t)(-xvault::SeccompBuildProgram(false, false, false,
                                                tiny.data(), tiny.size())),
        (uint32_t)ENOSPC);

  std::printf("\n%d geçti, %d başarısız\n", g_pass, g_fail);
  return g_fail == 0 ? 0 : 1;
}
