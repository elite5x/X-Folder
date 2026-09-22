package com.xfolder.secure

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.ui.SystemStatusViewModel
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.ui.theme.XSpace

/**
 * X-Folder sandbox kurulum ekranı — SandBoxSetup / DistroInstall
 *
 * İstenen davranış:
 *  - Dağıtım adı + URL + sha256 alanları altında BÜYÜK "İndir ve Sisteme Kur" butonu
 *  - Buton: URL'den tar.gz indir (ProgressBar göster) → sha256 doğrula (doluysa) → context.filesDir/sandbox/<dağıtım-adı> altına çıkart
 *  - Tamamlanınca "Kurulum tamamlandı" göster
 *  - 6 dağıtım seçeneği (Ubuntu/Debian/Arch + Kali/Alpine/Fedora) tıklanınca URL otomatik dolar
 *
 * Paket: com.xfolder.secure  (alternatif: com.xfolder.secure.ui.SandboxSetupScreen)
 */
@Composable
fun SandboxSetupScreen(
    vm: SystemStatusViewModel = hiltViewModel(),
) = DistroInstallScreen(vm)

@Composable
fun DistroInstallScreen(
    vm: SystemStatusViewModel = hiltViewModel(),
) {
    val distro by vm.distro.collectAsStateWithLifecycle()
    val install by vm.sandboxInstall.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val presets = remember { vm.distroPresets() }
    val saved = remember { vm.loadDistro() }
    var label by remember { mutableStateOf(saved.first.ifBlank { "ubuntu" }) }
    var url by remember { mutableStateOf(saved.second) }
    var sha by remember { mutableStateOf(saved.third) }
    var presetNote by remember { mutableStateOf<String?>(null) }

    val tarPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        kotlin.runCatching {
            val out = java.io.File(java.io.File(context.cacheDir.absolutePath), "picked-rootfs.tar.gz")
            context.contentResolver.openInputStream(uri)?.use { input ->
                out.outputStream().use { output -> input.copyTo(output) }
            } ?: error("okunamadı")
            vm.installDistroFromLocal(label, out)
        }.onFailure {
            vm.distroError("tar kopyalanamadı: ${it.message ?: it.javaClass.simpleName}")
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(XSpace.l),
        verticalArrangement = Arrangement.spacedBy(XSpace.m),
    ) {
        Text(
            "Sandbox Kurulumu",
            style = MaterialTheme.typography.titleLarge,
            color = XPalette.Text,
        )
        Text(
            "Dağıtım seçin veya URL girin. Kurulum tar.gz'i indirip sha256 (doluysa) doğrular ve " +
                "context.filesDir/sandbox/<dağıtım-adı> altına çıkarır.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )

        Card(
            colors = CardDefaults.cardColors(containerColor = XPalette.Surface),
            modifier = Modifier.fillMaxWidth(),
        ) {
            Column(
                modifier = Modifier.padding(XSpace.m),
                verticalArrangement = Arrangement.spacedBy(XSpace.s),
            ) {
                Text("Hızlı seçim (6 dağıtım):", style = MaterialTheme.typography.labelMedium, color = XPalette.TextDim)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                    items(presets) { pr ->
                        OutlinedButton(onClick = {
                            label = pr.label
                            url = pr.url
                            sha = pr.sha256 ?: ""
                            presetNote = pr.note
                            vm.saveDistro(label, url, sha)
                        }) { Text(pr.label) }
                    }
                }
                presetNote?.let {
                    Text("kaynak: $it", style = MaterialTheme.typography.labelSmall, color = XPalette.TextDim)
                }

                OutlinedTextField(
                    value = label,
                    onValueChange = { label = it },
                    label = { Text("Dağıtım adı") },
                    placeholder = { Text("örn: kali, fedora, alpine-edge") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = url,
                    onValueChange = { url = it },
                    label = { Text("URL") },
                    placeholder = { Text("https://…/rootfs.tar.gz") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = sha,
                    onValueChange = { sha = it },
                    label = { Text("sha256") },
                    placeholder = { Text("64 hex karakter (boş = doğrulama atla)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )

                Spacer(Modifier.height(XSpace.s))

                val isInstalling = distro.busy || install is com.xfolder.secure.vault.virt.SandboxManager.InstallState.Installing

                // Büyük "İndir ve Sisteme Kur" butonu — alanların altında
                Button(
                    onClick = {
                        vm.saveDistro(label, url, sha)
                        vm.installDistro(label, url, sha)
                    },
                    enabled = !isInstalling && label.isNotBlank() && url.isNotBlank(),
                    modifier = Modifier.fillMaxWidth().height(56.dp),
                ) {
                    Text("İndir ve Sisteme Kur", style = MaterialTheme.typography.titleMedium)
                }

                OutlinedButton(
                    onClick = { kotlin.runCatching { tarPicker.launch(arrayOf("*/*")) } },
                    enabled = !isInstalling,
                    modifier = Modifier.fillMaxWidth(),
                ) { Text("Cihazdan tar seç") }

                if (isInstalling) {
                    val st = install as? com.xfolder.secure.vault.virt.SandboxManager.InstallState.Installing
                    Spacer(Modifier.height(XSpace.s))
                    LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    Text(
                        "kurulum: ${st?.phase ?: distro.message ?: "indiriliyor…"}${st?.pct?.let { " (%$it)" } ?: ""}",
                        style = MaterialTheme.typography.labelSmall,
                        color = XPalette.TextDim,
                    )
                }

                distro.message?.let { msg ->
                    Spacer(Modifier.height(XSpace.s))
                    if (msg.contains("Kurulum tamamlandı")) {
                        Text("Kurulum tamamlandı", style = MaterialTheme.typography.titleMedium, color = XPalette.Success)
                        Text(msg, style = MaterialTheme.typography.bodySmall, color = XPalette.Text)
                    } else {
                        Text(msg, style = MaterialTheme.typography.bodySmall, color = if (msg.contains("başarısız")) XPalette.Danger else XPalette.Text)
                    }
                }
            }
        }
    }
}
