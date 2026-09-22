package com.xfolder.secure.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.ui.theme.XSpace
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import kotlinx.coroutines.launch

/**
 * X-Vault — SİSTEM DURUMU ekranı.
 *
 * Amaç: "uygulama açılmıyor/çöküyor" sınıfındaki her sorunun **tek ekranda
 * teşhis edilebilmesi**. İçerik:
 *  1. Sanallaştırma motoru: seçilen motor (pVM/pKVM veya PRoot), gerekçe,
 *     cihaz yetenekleri, "yeniden tara" eylemi.
 *  2. Önyükleme adımları: hangi adım düştü (anti-tamper, servis, …).
 *  3. Son çökme kaydı (varsa) — ham metin, kopyalanabilir.
 *
 * Erişilebilirlik: durum renkleri TEK başına anlam taşımaz; her satırda
 * metin etiketi vardır.
 */
@Composable
fun SystemStatusScreen(
    vm: SystemStatusViewModel = hiltViewModel(),
    onOpenTerminal: () -> Unit = {},
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) { vm.refresh() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(XPalette.Void)
            .verticalScroll(rememberScrollState())
            .padding(XSpace.l),
        verticalArrangement = Arrangement.spacedBy(XSpace.m),
    ) {
        Text(
            "Sistem Durumu",
            style = MaterialTheme.typography.titleLarge,
            color = XPalette.Text,
        )
        // Kurulu APK'yı doğrulama etiketi (eski/yeni karışmasını önler).
        Text(
            "sürüm ${com.xfolder.secure.BuildConfig.VERSION_NAME} " +
                "(${com.xfolder.secure.BuildConfig.VERSION_CODE})",
            style = MaterialTheme.typography.labelSmall,
            color = XPalette.TextDim,
        )

        // ── GÜVENLİ MOD bandı: son çökme ya da başlatma arızası varsa ──
        if (state.boot.lastCrash != null || state.boot.failed > 0) {
            Card(
                colors = CardDefaults.cardColors(containerColor = XPalette.Danger.copy(alpha = 0.14f)),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(
                    modifier = Modifier.padding(XSpace.m),
                    verticalArrangement = Arrangement.spacedBy(XSpace.s),
                ) {
                    Text(
                        "GÜVENLİ MOD",
                        style = MaterialTheme.typography.titleMedium,
                        color = XPalette.Danger,
                    )
                    Text(
                        "Önceki çalıştırmada arıza kaydedildi (çıkmalar=${state.boot.failed}). " +
                            "Uygulama kasa-kapısıyla korunarak AÇIK: sırlar kilitli, " +
                            "teşhis aşağıda. 'Kaydı temizle' ile sıfırlayabilirsiniz.",
                        style = MaterialTheme.typography.bodySmall,
                        color = XPalette.Text,
                    )
                }
            }
        }

        // ── BATARYA / SAMSUNG DERİN UYKU kartı ──────────────────────
        state.battery?.let { bat ->
            StatusCard(title = "Batarya Kısıtı (Samsung Device Care)") {
                StatusRow(
                    label = "Durum",
                    value = bat.state.userLabel,
                    tone = when (bat.state) {
                        com.xfolder.secure.power.BatteryReport.State.UNRESTRICTED -> Tone.OK
                        com.xfolder.secure.power.BatteryReport.State.RESTRICTED -> Tone.FAIL
                        com.xfolder.secure.power.BatteryReport.State.POWER_SAVE -> Tone.WARN
                        else -> Tone.WARN
                    },
                )
                StatusRow(label = "Ayrıntı", value = bat.detail)
                if (bat.shouldPrompt) {
                    val ctx = androidx.compose.ui.platform.LocalContext.current
                    Button(
                        onClick = {
                            vm.unrestrictedBatteryIntent()?.let { intent ->
                                runCatching { ctx.startActivity(intent) }
                            }
                        },
                    ) { Text("Kısıtlamasız batarya izni ver") }
                }
            }
        }

        // ── 1) Sanallaştırma motoru ──────────────────────────────────
        StatusCard(title = "Sanallaştırma Motoru") {
            val virt = state.virt
            StatusRow(
                label = "Motor",
                value = virt?.activeKind?.displayName ?: "seçilmedi",
                tone = when {
                    virt?.ready == true && virt.hardwareIsolated -> Tone.OK
                    virt?.ready == true -> Tone.WARN
                    virt?.phase == HybridVirtualizationEngine.Phase.UNAVAILABLE -> Tone.FAIL
                    else -> Tone.INFO
                },
            )
            StatusRow(
                label = "Donanım izolasyonu (pKVM)",
                value = if (virt?.hardwareIsolated == true) "etkin" else "yok",
                tone = if (virt?.hardwareIsolated == true) Tone.OK else Tone.INFO,
            )
            StatusRow(label = "Gerekçe", value = virt?.detail.orEmpty().ifBlank { "—" })
            virt?.capability?.let { c ->
                StatusRow(
                    label = "Cihaz",
                    value = "API ${c.apiLevel} · AVF özelliği=" +
                        (if (c.avfFeatureDeclared) "var" else "yok") +
                        " · pVM=" + (if (c.protectedVmSupported) "var" else "yok") +
                        " · payload=" + (if (state.payloadAvailable) "var" else "yok"),
                )
                if (c.note.isNotBlank()) {
                    StatusRow(label = "Ölçüm", value = c.note, mono = true)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                OutlinedButton(onClick = { scope.launch { vm.rerescanVirt() } }) {
                    Text("Yeniden tara")
                }
                Button(onClick = onOpenTerminal) { Text("Terminale git") }
            }
        }

        // ── 2) Önyükleme adımları ────────────────────────────────────
        StatusCard(title = "Önyükleme Adımları") {
            if (state.boot.steps.isEmpty()) {
                Text("kayıt yok", style = MaterialTheme.typography.bodyMedium, color = XPalette.TextDim)
            } else {
                state.boot.steps.forEach { step ->
                    StatusRow(
                        label = step.name,
                        value = if (step.ok) "tamam" else "HATA · ${step.detail}",
                        tone = if (step.ok) Tone.OK else Tone.FAIL,
                    )
                }
            }
            Text(
                "Uygulama, bir adım düşse bile açılmaya devam eder; " +
                    "sırlar kasa-kapısıyla korunur (fail-closed).",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }

        // ── 3) Son çökme ─────────────────────────────────────────────
        DevShellCard(vm)

        OtaCard(vm)

        DistroCenterCard(vm)

        RecoveryCard(vm)

        StatusCard(title = "Son Çökme Kaydı") {
            val crash = state.boot.lastCrash
            if (crash.isNullOrBlank()) {
                Text(
                    "kayıtlı çökme yok",
                    style = MaterialTheme.typography.bodyMedium,
                    color = XPalette.TextDim,
                )
            } else {
                Text(
                    crash,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = XPalette.Text,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 320.dp)
                        .verticalScroll(rememberScrollState()),
                )
                // Compose kuralı: LocalContext yalnızca @Composable bağlamında
                // okunur; onClick lambda'sı composable DEĞİLDİR → buraya çıkar.
                val shareCtx = androidx.compose.ui.platform.LocalContext.current
                Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                    OutlinedButton(onClick = { vm.clearCrash() }) { Text("Kaydı temizle") }
                    // Kullanıcı çökme kanıtını geliştiriciye iletebilsin
                    // ("hâlâ çöküyor" teşhisi için kritik kanıt yolu).
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                val send = android.content.Intent(
                                    android.content.Intent.ACTION_SEND,
                                ).apply {
                                    type = "text/plain"
                                    putExtra(
                                        android.content.Intent.EXTRA_SUBJECT,
                                        "X-Vault çökme kaydı",
                                    )
                                    putExtra(
                                        android.content.Intent.EXTRA_TEXT,
                                        crash,
                                    )
                                }
                                shareCtx.startActivity(
                                    android.content.Intent.createChooser(
                                        send,
                                        "Çökme kaydını paylaş",
                                    ),
                                )
                            }
                        },
                    ) { Text("Paylaş") }
                }
            }
        }
    }
}

/** Durum tonu (renk + erişilebilir metin). */
private enum class Tone(val color: androidx.compose.ui.graphics.Color) {
    OK(XPalette.Success),
    WARN(XPalette.Warning),
    FAIL(XPalette.Danger),
    INFO(XPalette.TextDim),
}

@Composable
private fun StatusCard(title: String, content: @Composable () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = XPalette.Surface),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.padding(XSpace.m),
            verticalArrangement = Arrangement.spacedBy(XSpace.s),
        ) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = XPalette.Neon)
            content()
        }
    }
}

@Composable
private fun StatusRow(
    label: String,
    value: String,
    tone: Tone = Tone.INFO,
    mono: Boolean = false,
) {
    Row(
        verticalAlignment = Alignment.Top,
        horizontalArrangement = Arrangement.spacedBy(XSpace.s),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Box(
            Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(tone.color),
        )
        Text(
            label,
            style = MaterialTheme.typography.labelLarge,
            color = XPalette.Text,
        )
        Text(
            value,
            style = if (mono) {
                MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace)
            } else {
                MaterialTheme.typography.bodyMedium
            },
            color = XPalette.TextDim,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}


/** Kurtarma diyaloğu türü. */
private enum class RecoveryDialogKind(val title: String) {
    ENABLE("Kurtarma parolası ayarla"),
    VERIFY("Kurtarma parolasını doğrula"),
    RESTORE("Keystore kaybında geri yükle"),
}

private data class RecoveryDialogSpec(val kind: RecoveryDialogKind, val entryName: String)

/**
 * KURTARMA PAROLASI kartı (Crypt14 modeli — dosya-seviyesi taşınabilirlik).
 *
 * Kasa girdilerine parola-türetilmiş kurtarma zarfı (`.xvf1.rec`) bağlar:
 * cihaz/Keystore kaybında parola ile kasa yeniden açılabilir. Parola
 * HİÇBİR yere yazılmaz; CharArray'ler kullanım sonrası sıfırlanır.
 */
@Composable
private fun RecoveryCard(vm: SystemStatusViewModel) {
    LaunchedEffect(Unit) { vm.refreshRecovery() }
    val rec by vm.recovery.collectAsStateWithLifecycle()

    var dialog by remember { mutableStateOf<RecoveryDialogSpec?>(null) }

    StatusCard(title = "Kurtarma Parolası (Crypt14)") {
        Text(
            "Cihaz/Keystore kaybına karşı kasa anahtarı paroladan türetilen " +
                "zarfa ikinci kez sarılır. Parola hiçbir yere yazılmaz.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Spacer(Modifier.height(XSpace.s))

        if (rec.entries.isEmpty()) {
            Text(
                "Kasa boş — önce Dosyalar → İçe Aktar ile dosya şifreleyin.",
                style = MaterialTheme.typography.bodyMedium,
                color = XPalette.TextDim,
            )
        } else {
            rec.entries.forEach { e ->
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        e.name,
                        style = MaterialTheme.typography.labelLarge,
                        color = XPalette.Text,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        if (e.hasEnvelope) "zarf: AÇIK" else "zarf: KAPALI",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (e.hasEnvelope) XPalette.Success else XPalette.TextDim,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                    // ENABLE her iki durumda da aynıdır; create() zarfı
                    // üzerine yazar → "Değiştir" semantiği.
                    TextButton(onClick = {
                        dialog = RecoveryDialogSpec(RecoveryDialogKind.ENABLE, e.name)
                    }) { Text(if (e.hasEnvelope) "Değiştir" else "Ayarla") }
                    if (e.hasEnvelope) {
                        TextButton(onClick = {
                            dialog = RecoveryDialogSpec(RecoveryDialogKind.VERIFY, e.name)
                        }) { Text("Doğrula") }
                        TextButton(onClick = {
                            dialog = RecoveryDialogSpec(RecoveryDialogKind.RESTORE, e.name)
                        }) { Text("Geri yükle") }
                        TextButton(onClick = { vm.disableRecovery(e.name) }) { Text("Kaldır") }
                    }
                }
            }
        }

        if (rec.busy) {
            Text(
                "çalışıyor…",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }
        rec.message?.let { m ->
            Text(
                m,
                style = MaterialTheme.typography.bodySmall,
                color = if (rec.isError) XPalette.Danger else XPalette.Success,
            )
        }
    }

    dialog?.let { spec ->
        RecoveryPassphraseDialog(
            spec = spec,
            onDismiss = { dialog = null },
            onConfirm = { pass, confirm ->
                when (spec.kind) {
                    RecoveryDialogKind.ENABLE -> vm.enableRecovery(spec.entryName, pass, confirm)
                    RecoveryDialogKind.VERIFY -> vm.verifyRecovery(spec.entryName, pass)
                    RecoveryDialogKind.RESTORE -> vm.restoreRecovery(spec.entryName, pass)
                }
                dialog = null
            },
        )
    }
}

/** Parola giriş diyaloğu (ENABLE: parola + onay; diğerleri: tek alan). */
@Composable
private fun RecoveryPassphraseDialog(
    spec: RecoveryDialogSpec,
    onDismiss: () -> Unit,
    onConfirm: (CharArray, CharArray) -> Unit,
) {
    var pass by remember(spec) { mutableStateOf("") }
    var confirm by remember(spec) { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(spec.kind.title) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(XSpace.s)) {
                Text(
                    if (spec.kind == RecoveryDialogKind.ENABLE) {
                        "Bu parola cihaz kaybında kasanızı kurtarır. GÜÇLÜ seçin " +
                            "(≥8 karakter). Parola saklanmaz — kendiniz hatırlamalısınız."
                    } else {
                        "${spec.entryName} için kurtarma parolasını girin."
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = XPalette.TextDim,
                )
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Kurtarma parolası") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                )
                if (spec.kind == RecoveryDialogKind.ENABLE) {
                    OutlinedTextField(
                        value = confirm,
                        onValueChange = { confirm = it },
                        label = { Text("Onay (aynı parola)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                    )
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(pass.toCharArray(), confirm.toCharArray()) }) {
                Text("Tamam")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("İptal") }
        },
    )
}


/** Geliştirici kabuğu (ağ) kartı — opt-in, varsayılan KAPALI. */
@Composable
private fun DevShellCard(vm: SystemStatusViewModel) {
    val enabled by vm.devNetShell.collectAsStateWithLifecycle()
    StatusCard(title = "Geliştirici Kabuğu (Ağ — opt-in)") {
        Text(
            "Kapalı (önerilen): izole alanda socket/connect EPERM döner. " +
                "Açık: YENİ oturumlarda ağ serbest; seccomp mount/bpf/" +
                "process_vm'i yine engeller. Çalışan oturuma geriye-dönük " +
                "uygulanmaz. Yalnız geliştirme için kullanın.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (enabled) "ağ: AÇIK (geliştirici)" else "ağ: KAPALI (önerilen)",
                style = MaterialTheme.typography.labelLarge,
                color = if (enabled) XPalette.Warning else XPalette.Success,
                modifier = Modifier.weight(1f),
            )
            Switch(checked = enabled, onCheckedChange = { vm.setDevNetShell(it) })
        }
    }
}


/** OTA güncelleme denetimi kartı (profesyonel OTM1 hattının arayüzü). */
@Composable
private fun OtaCard(vm: SystemStatusViewModel) {
    val ota by vm.ota.collectAsStateWithLifecycle()
    val savedOta = remember { vm.loadOtaUrls() }
    var manifestUrl by remember { mutableStateOf(savedOta.first) }
    var payloadUrl by remember { mutableStateOf(savedOta.second) }

    StatusCard(title = "OTA Güncellemeleri (OTM1)") {
        Text(
            "Zarf imzalı OTM1: indir → imza doğrula → sürüm kararı. " +
                "Denetleme yükü İNDİRMEZ; yükleme ayrı onayla yapılır.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Spacer(Modifier.height(XSpace.s))
        OutlinedTextField(
            value = manifestUrl,
            onValueChange = { manifestUrl = it },
            label = { Text("Zarf (manifest) URL'si") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = payloadUrl,
            onValueChange = { payloadUrl = it },
            label = { Text("Yük (payload) URL'si") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
            OutlinedButton(
                onClick = {
                    vm.saveOtaUrls(manifestUrl, payloadUrl)
                    vm.checkOta(manifestUrl, payloadUrl)
                },
                enabled = !ota.busy,
            ) { Text("Denetle") }
            Button(
                onClick = {
                    vm.saveOtaUrls(manifestUrl, payloadUrl)
                    vm.applyOta(manifestUrl, payloadUrl)
                },
                enabled = !ota.busy,
            ) { Text("İndir ve Uygula") }
        }
        if (ota.busy) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
            Text(
                ota.message ?: "işleniyor…",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        } else {
            ota.message?.let {
                Text(
                    it,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (ota.isError) XPalette.Danger else XPalette.Success,
                )
            }
        }
    }
}

/** Dağıtım Merkezi — OTA'dan bağımsız PRoot rootfs kurulumu.
 *  İstenen davranış (kullanıcı isteği):
 *   - Dağıtım adı + URL + sha256 alanları altında BÜYÜK "İndir ve Sisteme Kur" butonu
 *   - Buton: URL'den tar.gz indir → sha256 doğrula (doluysa) → context.filesDir/sandbox/<ad> altına çıkart
 *   - ProgressBar gösterilir, bitince "Kurulum tamamlandı" gösterilir
 *   - 6 dağıtım seçeneği (Ubuntu/Debian/Arch + Kali/Alpine/Fedora) tıklanınca URL otomatik dolar
 */
@Composable
private fun DistroCenterCard(vm: SystemStatusViewModel) {
    val distro by vm.distro.collectAsStateWithLifecycle()
    val install by vm.sandboxInstall.collectAsStateWithLifecycle()
    val context = androidx.compose.ui.platform.LocalContext.current
    val presets = remember { vm.distroPresets() }
    val savedDistro = remember { vm.loadDistro() }
    var label by remember { mutableStateOf(savedDistro.first.ifBlank { "ubuntu" }) }
    var url by remember { mutableStateOf(savedDistro.second) }
    var sha by remember { mutableStateOf(savedDistro.third) }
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

    StatusCard(title = "Dağıtım Merkezi (Güvenli PRoot)") {
        Text(
            "Aktif rootfs'i değiştirir (atomik; Alpine otomatik-kurulumunu " +
                "geçersiz kılar). gzip ve XZ (.tar.xz — Kali) desteklenir; " +
                "toplam açma sınırı 2 GiB. Resmî arm64 rootfs'i OLMAYAN " +
                "dağıtımlar (Linux Mint, Pardus, CachyOS) bu cihazda " +
                "kullanılamaz — Debian/Ubuntu tabanı önerilir. Andronix vb. " +
                "indirdiğin rootfs'i 'Cihazdan tar seç' ile kur; URL'yi " +
                "Terminal'de wget ile indirip de seçebilirsin.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Spacer(Modifier.height(XSpace.s))
        // ── 6 dağıtım hızlı seçim (Ubuntu/Debian/Arch + Kali/Alpine/Fedora) ──
        Text(
            "Hızlı seçim:",
            style = MaterialTheme.typography.labelMedium,
            color = XPalette.TextDim,
        )
        LazyRow(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
            items(presets) { pr ->
                OutlinedButton(onClick = {
                    // Her seçenek tıklanınca URL alanını otomatik doldur
                    label = pr.label
                    url = pr.url
                    sha = pr.sha256 ?: ""
                    presetNote = pr.note
                    vm.saveDistro(label, url, sha)
                }) { Text(pr.label) }
            }
        }
        presetNote?.let {
            Text(
                "kaynak: $it",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }
        Spacer(Modifier.height(XSpace.s))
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
            label = { Text("rootfs tar.gz URL'si") },
            placeholder = { Text("https://…/rootfs.tar.gz") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = sha,
            onValueChange = { sha = it },
            label = { Text("sha256 (önerilen; boş = atla)") },
            placeholder = { Text("64 hex karakter") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(XSpace.s))
        // ── BÜYÜK "İndir ve Sisteme Kur" butonu (alanların altında) ──
        val isInstalling = distro.busy || install is com.xfolder.secure.vault.virt.SandboxManager.InstallState.Installing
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
        // İkincil: cihazdan tar seç (ayrı satır, tam genişlik)
        OutlinedButton(
            onClick = {
                kotlin.runCatching {
                    tarPicker.launch(arrayOf("*/*"))
                }
            },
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
        // Kurulum tamamlandı bildirimi (istenen metin)
        distro.message?.let { msg ->
            Spacer(Modifier.height(XSpace.s))
            if (msg.contains("Kurulum tamamlandı")) {
                Text(
                    "Kurulum tamamlandı",
                    style = MaterialTheme.typography.titleMedium,
                    color = XPalette.Success,
                )
                Text(msg, style = MaterialTheme.typography.bodySmall, color = XPalette.Text)
            } else {
                Text(msg, style = MaterialTheme.typography.bodySmall, color = if (msg.contains("başarısız") || msg.contains("hata")) XPalette.Danger else XPalette.Text)
            }
        }
    }
}
