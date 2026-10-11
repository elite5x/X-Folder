> **⚠️ SUPERSEDED:** Bu v5.3.0 errno yaması ve onu uygulayan
> `scripts/build_patched_proot.sh` artık kullanılmıyor. Motor `termux/proot`
> v5.1.107.96'ya taşındı; aynı errno guard'ı `scripts/build_termux_proot.sh`
> kaynak üzerinde **koşulsuz uygulayıp doğruluyor** (harici `.patch` yok).
> Güncel kayıt: `../termux-proot/VENDOR.md`. Aşağıdaki içerik yalnızca tarihsel
> referans içindir.

# PRoot tracer errno patch

- **Upstream:** https://github.com/proot-me/proot
- **Version:** v5.3.0
- **Source archive:** https://codeload.github.com/proot-me/proot/tar.gz/refs/tags/v5.3.0
- **SHA-256:** `7a6438129520d6ee69b271b878dcd00fca2cdf18dbb64826b46a86056c5b3420`
- **License:** GPL-2.0-or-later; upstream `COPYING` is in the downloaded source archive.
- **Patch:** `proot-v5.3.0-peek-errno.patch` clears `errno` before the five bulk-memory `PTRACE_PEEKDATA` operations that lacked this guard. PRoot v5.3.0 already did so in its scalar memory helpers. This is required by the ptrace API contract when the linked libc can preserve a stale `errno` after a successful peek. The PRoot release asset's exact libc behavior has not yet been confirmed, so this is a targeted upstream bug backport and a testable candidate for the observed `-EFAULT`, not yet a device-proven root cause.
- **Build:** `scripts/build_patched_proot.sh` verifies the pinned source archive, applies the patch without fuzz, checks every PEEKDATA call in `tracee/mem.c`, then statically builds the tracer for x86_64, AArch64, and ARM EABI. The optional SWIG/Python extension and separate CARE executable are omitted; only PRoot is packaged, so its link uses libtalloc rather than CARE's libarchive. The syscall filter is unchanged.

The upstream PRoot v5.5.0 changelog records this exact `errno` bug (a valid `-1` PEEKDATA word could be misreported as an error) and its source contains the guards. This backport keeps the tracer and separately vendored PRoot v5.3.0 loader on one upstream version.
