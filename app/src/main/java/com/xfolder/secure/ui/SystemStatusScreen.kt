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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.ui.theme.XSpace
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * X-Vault — SİSTEM DURUMU ekranı.
 *
 * Amaç: "uygulama açılmıyor/çöküyor" sınıfındaki her sorunun **tek ekranda
 * teşhis edilebilmesi**. İçerik:
 *  1. Sanallaştırma motoru: seçilen motor (pVM/pKVM veya PRoot), gerekçe,
 *     cihaz yetenekleri, "yeniden tara" eylemi.
 *  2. Önyükleme adımları: hangi adım düştü (anti-tamper, servis, …).
 *  3. X-Folder UID/PID ile filtrelenmiş gerçek Android logcat'i ve sınırlı olay tanılaması.
 *
 * Erişilebilirlik: durum renkleri TEK başına anlam taşımaz; her satırda
 * metin etiketi vardır.
 */
@Composable
fun SystemStatusScreen(
    vm: SystemStatusViewModel = hiltViewModel(),
    onOpenTerminal: () -> Unit = {},
    screenshotsAllowed: Boolean = false,
    onScreenshotsAllowedChange: (Boolean) -> Unit = {},
) {
    val state by vm.uiState.collectAsStateWithLifecycle()
    val liveLogState by vm.liveLogState.collectAsStateWithLifecycle()
    val appProcessLogState by vm.appProcessLogState.collectAsStateWithLifecycle()
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val clipboardManager = remember(context) {
        context.getSystemService(android.content.Context.CLIPBOARD_SERVICE) as android.content.ClipboardManager
    }
    var liveLogText by remember { mutableStateOf("") }
    var copiedLogs by remember { mutableStateOf(false) }
    var copiedAppLogs by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) { vm.refresh() }
    LaunchedEffect(lifecycleOwner) {
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (isActive) {
                vm.refreshAppProcessLogs()
                delay(5_000L)
            }
        }
    }
    LaunchedEffect(liveLogState.entries) {
        liveLogText = withContext(Dispatchers.Default) { vm.displayLiveLogs() }
    }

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

        StatusCard(title = "Ekran Görüntüsü (Deneysel)") {
            Text(
                "Hata ekranlarını paylaşmak için geçici olarak ekran yakalamaya izin ver. " +
                    "Açıkken Terminal ve kasa içeriği de ekran görüntüsü/kaydına açıktır. " +
                    "Uygulama süreci kapanınca koruma yeniden etkinleşir.",
                style = MaterialTheme.typography.bodySmall,
                color = XPalette.TextDim,
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(XSpace.s),
            ) {
                Text(
                    if (screenshotsAllowed) "Ekran yakalama izni açık" else "İzin kapalı (güvenli)",
                    modifier = Modifier.weight(1f),
                    style = MaterialTheme.typography.bodyMedium,
                    color = if (screenshotsAllowed) XPalette.Warning else XPalette.Text,
                )
                Switch(
                    checked = screenshotsAllowed,
                    onCheckedChange = onScreenshotsAllowedChange,
                )
            }
        }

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
                            "teşhis aşağıda. Canlı kayıt kartındaki 'Temizle' ile sıfırlayabilirsiniz.",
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

        StatusCard(title = "X-Folder Gerçek Android Logcat'i") {
            Text(
                "Android'in gerçek logcat tamponu okunur; önce X-Folder UID'siyle tüm uygulama süreçleri " +
                    "filtrelenir, gerekirse yalnız X-Folder PID'leri sorgulanır. OneUI veya başka uygulamaların " +
                    "loglarını isteyen filtresiz bir komut çalıştırılmaz. Root/ADB gerekmez; satırlar kronolojiktir ve yeniler aşağıdadır.",
                style = MaterialTheme.typography.bodySmall,
                color = XPalette.TextDim,
            )
            Text(
                "Filtre: ${appProcessLogState.filterDescription.ifBlank { "hazırlanıyor" }} · " +
                    "çalışan X-Folder PID'leri: ${appProcessLogState.runningPids.joinToString().ifBlank { "—" }} · " +
                    "${appProcessLogState.lineCount} satır" +
                    (if (appProcessLogState.truncated) " · eski satırlar boyut sınırında kesildi" else ""),
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
            if (appProcessLogState.loading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                if (appProcessLogState.text.isBlank()) {
                    Text("X-Folder süreç kayıtları okunuyor…", color = XPalette.TextDim)
                }
            }
            appProcessLogState.error?.let { error ->
                Text(error, style = MaterialTheme.typography.bodySmall, color = XPalette.Warning)
            }
            if (appProcessLogState.text.isBlank()) {
                if (appProcessLogState.error == null && !appProcessLogState.loading) {
                    Text("Bu tamponda X-Folder kaydı yok; yeni kayıtlar geldikçe otomatik yenilenir.", color = XPalette.TextDim)
                }
            } else {
                Text(
                    appProcessLogState.text,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = XPalette.Text,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 72.dp, max = 360.dp)
                        .background(XPalette.Void)
                        .verticalScroll(rememberScrollState())
                        .padding(XSpace.s),
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                OutlinedButton(
                    enabled = !appProcessLogState.loading,
                    onClick = {
                        copiedAppLogs = false
                        vm.refreshAppProcessLogs()
                    },
                ) { Text(if (appProcessLogState.loading) "Okunuyor…" else "Yenile") }
                OutlinedButton(
                    enabled = appProcessLogState.updatedAtEpochMs != null,
                    onClick = {
                        copiedAppLogs = false
                        scope.launch {
                            val text = withContext(Dispatchers.Default) { vm.exportAppProcessLogs() }
                            copiedAppLogs = withContext(Dispatchers.IO) {
                                runCatching {
                                    clipboardManager.setPrimaryClip(
                                        android.content.ClipData.newPlainText("X-Folder Android logcat", text),
                                    )
                                }.isSuccess
                            }
                        }
                    },
                ) { Text(if (copiedAppLogs) "Kopyalandı" else "Uygulama Logcat'ini Kopyala") }
            }
            Text(
                "Bu gerçek kayıtlar gizli bilgi içerebilir. Diske yazılmaz veya gönderilmez; panoya yalnızca " +
                    "kopyalama düğmesine bastığında alınır.",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }

        StatusCard(title = "X-Folder Seçilmiş Olay Tanılaması") {
            Text(
                "Açılış, güvenlik, güncelleme/dağıtım ve Terminal/PRoot için uygulamanın seçilmiş tanı olayları. " +
                    "Gerçek Android logcat'i yukarıdaki karttadır; bu ayrı akış cihazda tutulur ve otomatik gönderilmez.",
                style = MaterialTheme.typography.bodySmall,
                color = XPalette.TextDim,
            )
            Text(
                "${liveLogState.entries.size} kayıt · " +
                    "${liveLogState.entries.count { it.level == com.xfolder.secure.boot.LiveLogLevel.ERROR }} hata · " +
                    "en yeni üstte",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
            if (liveLogState.loading && liveLogState.entries.isEmpty()) {
                Text("Önceki kayıtlar yükleniyor…", color = XPalette.TextDim)
            } else if (liveLogText.isBlank()) {
                Text("Henüz kayıt yok", color = XPalette.TextDim)
            } else {
                Text(
                    liveLogText,
                    style = MaterialTheme.typography.labelSmall.copy(fontFamily = FontFamily.Monospace),
                    color = XPalette.Text,
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = 72.dp, max = 360.dp)
                        .background(XPalette.Void)
                        .verticalScroll(rememberScrollState())
                        .padding(XSpace.s),
                )
            }
            Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
                OutlinedButton(
                    enabled = liveLogState.entries.isNotEmpty(),
                    onClick = {
                        copiedLogs = false
                        scope.launch {
                            val text = withContext(Dispatchers.Default) { vm.exportLiveLogs() }
                            copiedLogs = withContext(Dispatchers.IO) {
                                runCatching {
                                    clipboardManager.setPrimaryClip(
                                        android.content.ClipData.newPlainText("X-Folder tanılama kayıtları", text),
                                    )
                                }.isSuccess
                            }
                        }
                    },
                ) { Text(if (copiedLogs) "Kopyalandı" else "Olayları Kopyala") }
                OutlinedButton(
                    enabled = liveLogState.entries.isNotEmpty(),
                    onClick = {
                        vm.clearLiveLogs()
                        copiedLogs = false
                    },
                ) { Text("Olayları Temizle") }
            }
            Text(
                "Bu olay akışında en fazla son 200 kayıt kullanılır; gerçek logcat kartından ayrıdır.",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }

        // ── Tek oturumluk PRoot syscall tanılaması ───────────────────
        ProotTraceCard(vm)

        // ── Geliştirici kabuğu ───────────────────────────────────────
        DevShellCard(vm)

        OtaCard(vm)

        DistroCenterCard(vm)

        RecoveryCard(vm)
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


/** PRoot syscall izi — kullanıcı opt-in'iyle yalnızca tek terminal oturumu. */
@Composable
private fun ProotTraceCard(vm: SystemStatusViewModel) {
    val armed by vm.prootTraceNextSession.collectAsStateWithLifecycle()
    StatusCard(title = "PRoot Syscall Tanılaması (tek oturum)") {
        Text(
            "Açıkken yalnızca bir sonraki Terminal oturumunda PRoot ayrıntılı izleme " +
                "(-v 5) kullanılır ve istek oturum başlarken otomatik kapanır. Son syscall " +
                "girişleri ile PRoot çevirisi sonrası register durumu, süreç hata/sinyalle " +
                "sonlanırsa X-Folder seçilmiş olaylarına eklenir; ayrıntı terminalde de " +
                "görünebilir. Sayısal syscall argümanları bellek adresleri içerebilir. Kayıt " +
                "cihazda kalır, otomatik gönderilmez. X-Folder seccomp filtresi ve ağ " +
                "kısıtları değişmez.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (armed) "Bir sonraki Terminal oturumu için izleme AÇIK" else "İzleme kapalı (önerilen)",
                style = MaterialTheme.typography.labelLarge,
                color = if (armed) XPalette.Warning else XPalette.Success,
                modifier = Modifier.weight(1f),
            )
            Switch(
                checked = armed,
                onCheckedChange = vm::setProotTraceNextSession,
            )
        }
    }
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


/** OTA kartı: yerleşik imzalı kaynak; kullanıcı yalnızca denetler ve uygular. */
@Composable
private fun OtaCard(vm: SystemStatusViewModel) {
    val ota by vm.ota.collectAsStateWithLifecycle()

    StatusCard(title = "Güncellemeler") {
        Text(
            "Kaynak sabittir (GitHub Releases). İndeks Ed25519 ile doğrulanır; " +
                "uygulama ve rootfs güncellemeleri ayrı doğrulanır ve yalnız onayınızla uygulanır.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Spacer(Modifier.height(XSpace.s))
        Row(horizontalArrangement = Arrangement.spacedBy(XSpace.s)) {
            TextButton(
                onClick = { vm.checkOta() },
                enabled = !ota.busy,
            ) { Text("Güncellemeleri Denetle") }
            if (ota.report != null) {
                TextButton(
                    onClick = { vm.applyOta() },
                    enabled = !ota.busy,
                ) { Text("Uygula") }
            }
        }
        if (ota.busy) {
            LinearProgressIndicator(Modifier.fillMaxWidth())
        }
        ota.message?.let {
            Text(
                it,
                style = MaterialTheme.typography.bodySmall,
                color = if (ota.isError) XPalette.Danger else XPalette.Success,
            )
        }
    }
}

/** Dağıtım Merkezi — OTA'dan bağımsız PRoot rootfs kurulumu. */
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
    var selectedPreset by remember {
        mutableStateOf<SystemStatusViewModel.DistroPreset?>(null)
    }

    val tarPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        kotlin.runCatching {
            val out = java.io.File(context.cacheDir, "picked-rootfs.archive")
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
            "Aktif rootfs'i değiştirir. Kurulu rootfs, uygulamanın özel files/sandbox " +
                "alanında kalıcıdır ve uygulamayı normal kapatmakla silinmez; ancak " +
                "X-Vault AES-256-GCM kasasının içinde değildir; Kali `/root` ve `/home` " +
                "dosyaları da şu anda otomatik şifrelenmez. Yalnızca Güvenli Depolamaya " +
                "taşınan dosyalar AES-256-GCM ile korunur. Uygulama verisini temizlemek " +
                "veya uygulamayı kaldırmak rootfs'i siler. gzip (.tar.gz), " +
                "XZ (.tar.xz — Kali) ve düz tar desteklenir; toplam açma sınırı 2 GiB. " +
                "Resmî arm64 rootfs'i OLMAYAN dağıtımlar (Linux Mint, Pardus, CachyOS) " +
                "bu cihazda kullanılamaz — Debian/Ubuntu tabanı önerilir. Andronix vb. " +
                "indirdiğin rootfs'i 'Cihazdan tar seç' ile kur; URL'yi Terminal'de " +
                "wget ile indirip de seçebilirsin.",
            style = MaterialTheme.typography.bodySmall,
            color = XPalette.TextDim,
        )
        Spacer(Modifier.height(XSpace.s))
        OutlinedTextField(
            value = label,
            onValueChange = {
                label = it
                selectedPreset = null
                presetNote = null
            },
            label = { Text("Dağıtım adı") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = url,
            onValueChange = {
                url = it
                selectedPreset = null
                presetNote = null
            },
            label = { Text("rootfs arşiv URL'si (.tar.gz/.tar.xz/.tar)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = sha,
            onValueChange = {
                sha = it
                selectedPreset = null
                presetNote = null
            },
            label = { Text("SHA-256 bütünlük pini (boş = doğrulama yok)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        // Preset listesi ayrı satırda tutulur. LazyRow'u indirme düğmesiyle
        // aynı Row'a koymak, küçük ekranlarda LazyRow'un kalan genişliği
        // tüketip eylem düğmesini ekran dışına itiyordu.
        LazyRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(XSpace.s),
        ) {
            items(presets) { pr ->
                TextButton(onClick = {
                    label = pr.label.lowercase().replace(" ", "-")
                    url = pr.url
                    sha = pr.sha256 ?: ""
                    presetNote = pr.note
                    selectedPreset = pr
                }) {
                    Text(if (selectedPreset?.label == pr.label) "✓ ${pr.label}" else pr.label)
                }
            }
        }
        Button(
            onClick = {
                vm.saveDistro(label, url, sha)
                vm.installDistro(label, url, sha)
            },
            enabled = !distro.busy && label.isNotBlank() && url.isNotBlank() &&
                selectedPreset?.networkDownloadEnabled != false,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(
                if (selectedPreset?.networkDownloadEnabled == false) {
                    "Arch için imza doğrulaması gerekli"
                } else {
                    "İndir ve Kur: ${selectedPreset?.label ?: label.ifBlank { "dağıtım" }}"
                },
            )
        }
        OutlinedButton(
            onClick = {
                kotlin.runCatching {
                    tarPicker.launch(arrayOf("*/*"))
                }
            },
            enabled = !distro.busy,
            modifier = Modifier.fillMaxWidth(),
        ) { Text("Cihazdan rootfs arşivi seç") }
        presetNote?.let {
            Text(
                "kaynak: $it",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }
        if (distro.busy || install is com.xfolder.secure.vault.virt.SandboxManager.InstallState.Installing) {
            val st = install as? com.xfolder.secure.vault.virt.SandboxManager.InstallState.Installing
            LinearProgressIndicator(Modifier.fillMaxWidth())
            Text(
                "kurulum: ${st?.phase ?: "…"}${st?.pct?.let { " (%$it)" } ?: ""}",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
        }
        distro.message?.let {
            Text(it, style = MaterialTheme.typography.bodySmall, color = XPalette.Text)
        }
    }
}
