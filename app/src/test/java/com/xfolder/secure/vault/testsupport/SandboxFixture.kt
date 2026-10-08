package com.xfolder.secure.vault.testsupport

import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.virt.RootfsIntegrity
import java.io.File
import java.nio.file.Files
import java.nio.file.Paths
import org.junit.rules.TemporaryFolder

/**
 * Testler için tam kurulu bir sandbox kurar: PRoot + yükleyici ikilileri
 * (nativeLibraryDir benzeri), geçerli işaret, `/bin/sh` mutlak bağı ve
 * dinamik yükleyici. Gerçek Alpine değildir; yalnız yapı sözleşmesini taşır.
 */
object SandboxFixture {

    fun installed(tmp: TemporaryFolder, withBash: Boolean = false): SandboxConfig {
        val files = tmp.newFolder("files")
        val native = tmp.newFolder("native")
        File(native, SandboxConfig.PROOT_LIB_NAME).apply {
            writeText("ELF")
            setExecutable(true)
        }
        File(native, SandboxConfig.PROOT_LOADER_LIB_NAME).apply {
            writeText("ELF")
            setExecutable(true)
        }
        val cfg = SandboxConfig.default(files, "alpine", native)
        cfg.rootfsDir.mkdirs()
        File(cfg.rootfsDir, SandboxConfig.INSTALL_MARKER).writeText(
            RootfsIntegrity.markerLine("alpine-3.22.2", "aarch64", "a".repeat(64)),
        )
        File(cfg.rootfsDir, "bin").mkdirs()
        File(cfg.rootfsDir, "bin/busybox").apply {
            writeText("sh")
            setExecutable(true)
        }
        Files.createSymbolicLink(Paths.get(cfg.rootfsDir.path, "bin/sh"), Paths.get("/bin/busybox"))
        File(cfg.rootfsDir, "etc").mkdirs()
        File(cfg.rootfsDir, "lib").mkdirs()
        File(cfg.rootfsDir, "lib/ld-musl-aarch64.so.1").writeText("ld")
        if (withBash) {
            File(cfg.rootfsDir, "bin/bash").apply {
                writeText("bash")
                setExecutable(true)
            }
        }
        return cfg
    }
}
