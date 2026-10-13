package com.xfolder.secure.vault.terminal.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.input.key.KeyEventType
import androidx.compose.ui.input.key.key
import androidx.compose.ui.input.key.onKeyEvent
import androidx.compose.ui.input.key.type
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.xfolder.secure.ui.theme.XPalette
import com.xfolder.secure.vault.terminal.TerminalFault
import com.xfolder.secure.vault.terminal.PtySession
import com.xfolder.secure.vault.terminal.TerminalViewModel
import com.xfolder.secure.vault.terminal.VtFrame
import com.xfolder.secure.vault.terminal.VtTheme
import com.xfolder.secure.vault.virt.EngineKind
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.virt.SandboxManager

/**
 * X-Vault Terminal — uçbirim ekranı.
 *
 * Katmanlar: başlık şeridi (başlık + durum + yeniden-başlat) →
 * [TerminalGrid] (Canvas ızgara) → [QuickKeyBar] (geliştirici tuşları).
 * Yazılım-klavyesi görünmez bir [BasicTextField] ile yakalanır: değer
 * hep boş tutulur, her değişim PTY'ye yazılır (`\n` → CR).
 *
 * Donanım Enter/Backspace [onKeyEvent] ile yakalanır; bazı klavyeler
 * boş-alanda Backspace üretmez — o durumda çubuktaki DEL kullanılır.
 */
@Composable
fun TerminalScreen(
    vm: TerminalViewModel = hiltViewModel(),
    /** İzole alana (masaüstü/sandbox) tek-tık geçiş; verilmezse düğme yoktur. */
    onOpenIsolatedArea: (() -> Unit)? = null,
) {
    val frame by vm.frame.collectAsStateWithLifecycle()
    val title by vm.title.collectAsStateWithLifecycle()
    val status by vm.status.collectAsStateWithLifecycle()
    val installed by vm.installed.collectAsStateWithLifecycle()
    val fault by vm.fault.collectAsStateWithLifecycle()
    val install by vm.installState.collectAsStateWithLifecycle()
    val virt by vm.virtState.collectAsStateWithLifecycle()
    val netEnabled by vm.netEnabled.collectAsStateWithLifecycle()

    var ctrl by remember { mutableStateOf(false) }
    var alt by remember { mutableStateOf(false) }
    val focusRequester = remember { FocusRequester() }
    val keyboard = LocalSoftwareKeyboardController.current

    LaunchedEffect(Unit) {
        vm.start()
        focusRequester.requestFocus()
    }

    Column(
        Modifier
            .fillMaxSize()
            // KLAVYE ÜSTÜNE BİNME FIX: targetSdk 36 (Android 15+) ile
            // edge-to-edge ZORUNLU hâle geldi; `adjustResize` IME için
            // yok sayılıyor ve klavye uygulamayı kapatlıyor. Column IME
            // boşluğunu kendi tüketmeli — böylece Canvas küçülür,
            // TerminalGrid onResize tetikler, VT daha az satıra iner ve
            // imleç satırı (istem) görünür kalır.
            .imePadding()
            .background(Color(VtTheme.DEFAULT_BG)),
    ) {
        // Başlık şeridi.
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
        ) {
            Text(
                text = title.ifBlank { "Terminal" },
                style = MaterialTheme.typography.labelLarge,
                color = Color(VtTheme.DEFAULT_FG),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            // Sanallaştırma motoru rozeti (pKVM pVM ↔ PRoot fallback).
            EngineBadge(virt)
            StatusIndicator(status)
            // Ağ rozeti: KULLANICI DURUMU GÖREBİLSİN. Aksi halde "internete
            // çıkamıyorum" şikâyeti sebepsiz kalıyor — ağ kapalı mı, DNS mi
            // bozuk, ayırt edilemiyordu. Değişiklik yeni oturuma düşer.
            Text(
                text = if (netEnabled) "ağ: AÇIK" else "ağ: KAPALI",
                style = MaterialTheme.typography.labelSmall,
                color = if (netEnabled) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.error
                },
            )
            TextButton(onClick = { vm.setNetEnabled(!netEnabled) }) {
                Text(if (netEnabled) "Ağı kapat" else "Ağı aç")
            }
            if (onOpenIsolatedArea != null) {
                TextButton(onClick = onOpenIsolatedArea) { Text("İzole Alan") }
            }
            TextButton(onClick = { vm.restart() }) { Text("Yeniden") }
        }

        val failed = status as? PtySession.Status.Failed
        val exited = status as? PtySession.Status.Exited
        val currentFault = fault
        when {
            install is SandboxManager.InstallState.Installing -> TerminalInstallPane(
                state = install as SandboxManager.InstallState.Installing,
                onRetry = { vm.restart() },
            )
            currentFault != null -> TerminalFaultPane(
                fault = currentFault,
                onRetry = { vm.restart() },
                onInstall = { vm.installRootfs() },
            )
            !installed -> TerminalFaultPane(
                fault = TerminalFault.RootfsProblem("Sandbox kurulu değil."),
                onRetry = { vm.restart() },
                onInstall = { vm.installRootfs() },
            )
            failed != null -> TerminalErrorPane(
                message = failed.message,
                onRetry = { vm.restart() },
            )
            exited != null -> TerminalExitedPane(
                status = exited,
                frame = frame,
                onRestart = {
                    // Yarış durumu emniyeti: LaunchedEffect henüz koşmamış
                    // olabilir; yeniden başlatma burada da kurar (tek
                    // kullanımlık bayrak start() içinde tüketilir).
                    if (exited.bySignal || exited.code == 255) {
                        vm.armProotTraceForNextSession()
                    }
                    vm.restart()
                },
                onArmProotTrace = { vm.armProotTraceForNextSession() },
            )
            else -> Box(Modifier.weight(1f)) {
                // Kararlı referans: her karede pointerInput yeniden-kurulmasın.
                // NOT: `keyboard?.show()` `Unit?` döndürür; `onTap: () -> Unit`
                // beklediği için gövde açıkça `Unit` ile kapatılır.
                val gridTap: () -> Unit = remember(focusRequester, keyboard) {
                    {
                        focusRequester.requestFocus()
                        keyboard?.show()
                        Unit
                    }
                }
                TerminalGrid(
                    frame = frame,
                    onResize = { c, r -> vm.resize(c, r) },
                    onTap = gridTap,
                )
                // Görünmez giriş alanı (değer takip edilir — değişim PTY'ye akar).
                var fieldText by remember { mutableStateOf("") }
                BasicTextField(
                    value = fieldText,
                    onValueChange = { v ->
                        // Yazılım klavyesinin geri-silmesi KeyEvent ÜRETMEZ;
                        // yalnızca alanın kısalması olarak görünür. Silinen her
                        // karakter için DEL (0x7F) gönderilir — aksi halde
                        // yazılanlar düzeltilemez ("silme yok").
                        if (v.length < fieldText.length) {
                            repeat(fieldText.length - v.length) {
                                vm.sendBytes(byteArrayOf(0x7F))
                            }
                        } else if (v.length > fieldText.length) {
                            val added = v.substring(fieldText.length)
                            val cr = added.replace("\n", "\r")
                            vm.sendText(
                                applyKeyModifiers(cr, ctrl, alt),
                                paste = added.length > 1,
                            )
                        }
                        fieldText = v
                    },
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.None),
                    modifier = Modifier
                        .size(1.dp)
                        .alpha(0f)
                        .focusRequester(focusRequester)
                        .onKeyEvent { e ->
                            if (e.type != KeyEventType.KeyDown) return@onKeyEvent false
                            when (e.key) {
                                Key.Enter, Key.NumPadEnter -> {
                                    vm.sendBytes(byteArrayOf(0x0D))
                                    true
                                }
                                Key.Backspace -> {
                                    vm.sendBytes(byteArrayOf(0x7F))
                                    true
                                }
                                else -> false
                            }
                        },
                )
            }
        }

        if (failed == null && exited == null && installed && fault == null) {
            QuickKeyBar(
                ctrlActive = ctrl,
                altActive = alt,
                onToggleCtrl = { ctrl = !ctrl },
                onToggleAlt = { alt = !alt },
                onKey = { vm.sendBytes(it) },
                onText = { vm.sendText(applyKeyModifiers(it, ctrl, alt)) },
                onOpenIsolatedArea = onOpenIsolatedArea,
            )
        }
    }
}

/**
 * Sanallaştırma motoru rozeti.
 *
 * Kullanıcı, uçbirimin hangi izolasyon seviyesinde çalıştığını görür:
 *  - pKVM korumalı pVM → "pVM (pKVM)" yeşil
 *  - AVF korumasız VM  → "AVF VM" sarı
 *  - PRoot fallback    → "PRoot" nötr
 *  - motor yok         → "motor yok" kırmızı (uçbirim açılmaz)
 */
@Composable
private fun EngineBadge(virt: HybridVirtualizationEngine.State) {
    val (text, color) = when {
        virt.hardwareIsolated -> "pVM (pKVM)" to XPalette.Success
        virt.activeKind == EngineKind.AVF_NON_PROTECTED_VM -> "AVF VM" to XPalette.Warning
        virt.activeKind == EngineKind.PROOT_FALLBACK -> "PRoot" to XPalette.TextDim
        virt.phase == HybridVirtualizationEngine.Phase.UNAVAILABLE -> "motor yok" to XPalette.Danger
        else -> "hazırlanıyor…" to XPalette.TextDim
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color),
        )
        Text(
            text = text,
            style = MaterialTheme.typography.labelSmall,
            color = color,
            maxLines = 1,
        )
    }
}

/**
 * Durum göstergesi: renkli nokta + metin.
 *
 * Nokta rengi durumun önem derecesini, metin ise tam durumu verir;
 * yalnızca renge bağlı bilgi aktarımı YOK (erişilebilirlik).
 */
@Composable
private fun StatusIndicator(status: PtySession.Status) {
    val dot = when (status) {
        is PtySession.Status.Running -> XPalette.Success
        is PtySession.Status.Starting -> XPalette.Warning
        is PtySession.Status.Failed -> XPalette.Danger
        is PtySession.Status.Exited -> XPalette.TextDim
    }
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Box(
            Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(dot),
        )
        Text(
            text = statusLabel(status),
            style = MaterialTheme.typography.labelSmall,
            color = Color(VtTheme.DEFAULT_FG).copy(alpha = 0.75f),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun statusLabel(status: PtySession.Status): String =
    when (status) {
        is PtySession.Status.Starting -> "başlatılıyor…"
        is PtySession.Status.Running -> "çalışıyor"
        is PtySession.Status.Failed -> "hata"
        is PtySession.Status.Exited -> when {
            status.bySignal && status.code == 11 -> "PRoot SIGSEGV (sinyal 11)"
            status.bySignal -> "sinyal ${status.code}"
            status.code >= 0 -> "çıkış ${status.code}"
            else -> "kapandı"
        }
    }

/**
 * Açılış hatası paneli. Rootfs/kurulum sorunlarında "Rootfs İndir ve Kur"
 * (sha256 pinli yeniden kurulum) sunulur; çalışma zamanı sorunlarında eksik
 * bileşenler listelenir (yeniden kurulum bu durumda yardımcı olmaz).
 */
@Composable
private fun TerminalFaultPane(
    fault: TerminalFault,
    onRetry: () -> Unit,
    onInstall: () -> Unit,
) {
    val rootfsIssue = fault is TerminalFault.RootfsProblem || fault is TerminalFault.InstallFailed
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text(
                "Terminal açılamadı",
                style = MaterialTheme.typography.titleLarge,
                color = Color(VtTheme.DEFAULT_FG),
            )
            Text(
                fault.message,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                color = Color(VtTheme.DEFAULT_FG).copy(alpha = 0.7f),
            )
            if (fault is TerminalFault.RuntimeProblem && fault.problems.isNotEmpty()) {
                Text(
                    "Eksik bileşen: " + fault.problems.joinToString { it.name },
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    color = Color(VtTheme.DEFAULT_FG).copy(alpha = 0.6f),
                )
            }
            if (rootfsIssue) {
                Button(onClick = onInstall) { Text("Rootfs İndir ve Kur") }
                TextButton(onClick = onRetry) { Text("Yeniden dene") }
            } else {
                Button(onClick = onRetry) { Text("Yeniden dene") }
            }
        }
    }
}

@Composable
private fun TerminalErrorPane(message: String, onRetry: () -> Unit) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text(
                "Terminal açılamadı",
                style = MaterialTheme.typography.titleLarge,
                color = Color(VtTheme.DEFAULT_FG),
            )
            Text(
                message,
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                color = Color(VtTheme.DEFAULT_FG).copy(alpha = 0.7f),
            )
            Button(onClick = onRetry) { Text("Yeniden dene") }
        }
    }
}

/** İzole Alan ilk-açılış kurulumu ilerlemesi (indir → sha256 doğrula → aç). */
@Composable
private fun TerminalInstallPane(
    state: SandboxManager.InstallState.Installing,
    onRetry: () -> Unit,
) {
    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.padding(24.dp),
        ) {
            Text(
                "İzole Alan kuruluyor",
                style = MaterialTheme.typography.titleLarge,
                color = Color(VtTheme.DEFAULT_FG),
            )
            Text(
                state.phase + (if (state.pct != null) " — ${state.pct}%" else "…"),
                style = MaterialTheme.typography.bodyMedium,
                textAlign = TextAlign.Center,
                color = Color(VtTheme.DEFAULT_FG).copy(alpha = 0.7f),
            )
            val pct = state.pct
            if (pct != null) {
                LinearProgressIndicator(
                    progress = { pct / 100f },
                    modifier = Modifier.fillMaxWidth(),
                )
            } else {
                LinearProgressIndicator(Modifier.fillMaxWidth())
            }
            TextButton(onClick = onRetry) { Text("Yenile") }
        }
    }
}

@Composable
private fun TerminalExitedPane(
    status: PtySession.Status.Exited,
    frame: VtFrame?,
    onRestart: () -> Unit,
    onArmProotTrace: () -> Unit,
) {
    val prootSignal11Warning = frame?.rows?.any { row ->
        row.joinToString(separator = "") { it.text }
            .contains("proot warning: signal 11 received from process", ignoreCase = true)
    } == true
    // Konuğun sinyalle ölmesi (SIGSYS=31 vb.) ya da PRoot'un 255 dönmesi
    // BAŞLANGIÇ ÇÖKMESİDİR: kullanıcı "exit" yazmadı. Bir sonraki oturumda
    // PRoot syscall izini (verbose 5) kendiliğinden kur, böylece hangi
    // syscall'ın öldürdüğü ekranda görünür. Tek kullanımlıktır (TerminalPrefs).
    val abnormalExit = status.bySignal || status.code == 255
    LaunchedEffect(status.code, status.bySignal) {
        if (abnormalExit) onArmProotTrace()
    }
    Column(Modifier.fillMaxSize()) {
        // Süreç kapansa da son terminal çıktısını koru; PRoot uyarısı kaybolmasın.
        Box(Modifier.weight(1f).fillMaxWidth()) {
            TerminalGrid(frame = frame, onResize = { _, _ -> }, onTap = {})
        }
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.fillMaxWidth().padding(16.dp),
        ) {
            Text(
                "Kabuk sonlandı — ${statusLabel(status)}",
                style = MaterialTheme.typography.titleMedium,
                color = Color(VtTheme.DEFAULT_FG),
                textAlign = TextAlign.Center,
            )
            if (status.bySignal && status.code == 11) {
                Text(
                    "PRoot yerel süreci sinyal 11 ile sonlandı. Rootfs'i tekrar indirmek " +
                        "tek başına çözmeyebilir; cihaz/çekirdek uyumluluğu için son " +
                        "terminal çıktısını paylaşın.",
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    color = XPalette.Warning,
                )
            } else if (prootSignal11Warning) {
                Text(
                    "PRoot signal 11 uyarısının ardından çıkış ${status.code} verdi. " +
                        "Son çıktı korunuyor; kök neden için rootfs ve çekirdek bilgisi gerekir.",
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    color = XPalette.Warning,
                )
            } else if (abnormalExit) {
                Text(
                    "Konuk beklenmedik şekilde sonlandı. Bir sonraki oturumda PRoot " +
                        "syscall izi açılacak; hangi syscall'ın öldürdüğünü görmek için " +
                        "\"Yeniden başlat\"a dokunun.",
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                    color = XPalette.Warning,
                )
            }
            Button(onClick = onRestart) { Text("Yeniden başlat") }
        }
    }
}
