package com.xfolder.secure.vault.tamper

import android.content.Context
import android.os.SystemClock
import android.util.Log
import com.xfolder.secure.BuildConfig
import com.xfolder.secure.boot.LiveLogRepository
import com.xfolder.secure.vault.crypto.VaultException
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * X-Vault Modül 4 — güvenlik-durumu yöneticisi (tekil).
 *
 * Sorumluluk:
 *  - Uygulama-açılışında native anti-tamper çekirdeğini başlatmak
 *    ([ensureStarted]; idempotent, thread-safe).
 *  - Mandallı bulgu-durumunu [StateFlow] ile yayınlamak.
 *  - [VaultCrypto][com.xfolder.secure.vault.crypto.VaultCrypto] kapısına
 *    ([TamperGate]) kilit-kapama sinyalini vermek.
 *
 * Fail-closed: native kitaplık yüklenemezse durum FATAL'a yükseltilir
 * (kasa açılmaz). Strict (release) derlemede FATAL bulgu native tarafta
 * SİL+ÇIK ile sonuçlanır — bu fonksiyonlar o noktada DÖNMEZ.
 * Debug-derlemelerinde zorlama KAPALIdır (log-only).
 */
@Singleton
class AntiTamperManager @Inject constructor(
    @ApplicationContext private val appContext: Context,
    private val liveLogs: LiveLogRepository,
    private val bootProbe: BootIntegrityProbe,
) {

    companion object {
        private const val TAG = "XVault:Tamper"
        const val WATCHDOG_INTERVAL_SEC = 5

        /** Yazilim-sezgi (fatal=false) root bitleri — yalnizca bunlar bastirilabilir. */
        private val SOFT_ROOT_MASK =
            TamperFinding.ROOT_SU.mask or
                TamperFinding.ROOT_MAGISK.mask or
                TamperFinding.ROOT_KSU.mask
    }

    private val startLock = Any()

    @Volatile
    private var started = false

    private val _state = MutableStateFlow(TamperState())
    /** Canlı güvenlik-durumu (UI katmanı burayı dinler). */
    val state: StateFlow<TamperState> = _state.asStateFlow()

    /** Son-bilinen durum (akışsız okuma). */
    val currentState: TamperState get() = _state.value

    /** Kasa işlemleri engellensin mi? */
    val isLockedDown: Boolean get() = _state.value.isLockedDown

    /** Donanim-destekli boot butunlugu kaniti (UI/teshis icin). */
    private val _bootIntegrity = MutableStateFlow(BootIntegrity.unavailable("henuz olculmedi"))
    val bootIntegrity: StateFlow<BootIntegrity> = _bootIntegrity.asStateFlow()

    /**
     * Donanim AVB kaniti "dogrulanmis + kilitli + TEE/StrongBox" ise true olur.
     * True iken [publish] yalnizca yazilim su/Magisk/KernelSU sezgi-bitlerini bastirir
     * (yanlis-pozitif); FATAL bulgulara ASLA dokunulmaz. Tek-yonlu mandal.
     */
    @Volatile
    private var suppressSoftwareRoot = false

    /** Kisa-omurlu boot-kaniti olcumu icin kapsam (uygulama omru). */
    private val probeScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * Çekirdeği başlatır + bekçiyi kurar. İlk çağrıda tam-tarama yapar.
     * FATAL bulguda native `_exit` YALNIZCA `processExitOnFatal`
     * açıkken yapılır; varsayılan (fail-safe) modda bulgular mandallanır
     * ve kasa-kapısı kilitlenir.
     *
     * @param apkPath imza-denetlenecek APK yolu (varsayılan:
     * `packageCodePath`); null → imza atlanır (testler için).
     */
    fun ensureStarted(
        apkPath: String? = appContext.packageCodePath,
        // ── FAIL-SAFE (açılış çökmesi düzeltmesi) ────────────────────────
        // `processExitOnFatal`: native tarafta FATAL bulguda süreci
        // sonlandır (_exit). VARSAYILAN: KAPALI (BuildConfig.TAMPER_EXIT_ON_FATAL).
        //
        // Gerekçe: strict modda tek bir bulgu (örn. cihazda root/özel ROM
        // göstergesi ya da yanlış-pozitif bir maps taraması) tüm süreci
        // düşürüyor ve uygulama HİÇ AÇILMIYORDU. Artık bulgular MANDALLANIR
        // ve `enforced` ile KASA-KAPISI kilitlenir (fail-closed: sırlar
        // korunur) ama uygulama açılır ve durumu gösterir.
        // Sertleştirilmiş dağıtım için: -PxvaultTamperExitOnFatal=true
        processExitOnFatal: Boolean = BuildConfig.TAMPER_EXIT_ON_FATAL,
    ) {
        if (started) return
        synchronized(startLock) {
            if (started) return
            val strict = processExitOnFatal
            // Kasa-kapısı zorlaması: release'te TEMİZ-dışı her seviye kilitler.
            val enforced = !BuildConfig.DEBUG
            try {
                NativeTamper.ensureLoaded()
                // Native çökme yakalayıcı: kütüphane yüklendiği anda kur (en
                // erken bu noktada mümkün). Başarısızlık akışı etkilemez.
                com.xfolder.secure.boot.NativeCrashCapture
                    .install(appContext.filesDir)
                val mask = NativeTamper.nativeInit(apkPath, strict)
                publish(
                    mask = mask,
                    enforced = enforced,
                    signatureChecked = apkPath != null,
                )
                if (!NativeTamper.nativeStartWatchdog(WATCHDOG_INTERVAL_SEC)) {
                    Log.w(TAG, "bekçi başlatılamadı; periyodik-tarama yok")
                }
                Log.i(
                    TAG,
                    "başlatıldı süreç-sonlandırma=$strict level=${_state.value.level} " +
                        "mask=0x${mask.toString(16)}",
                )
                measureBootIntegrityAsync()
            } catch (e: VaultException) {
                // Native YOK → fail-closed FATAL.
                Log.e(TAG, "native yüklenemedi — fail-closed FATAL", e)
                publishLinkFailure(e.message ?: "link")
            } catch (e: UnsatisfiedLinkError) {
                Log.e(TAG, "JNI çözümlenemedi — fail-closed FATAL", e)
                publishLinkFailure(e.message ?: "jni")
            }
            started = true
        }
    }

    /**
     * Anlık dinamik-tarama tetikler ve durumu günceller.
     * Strict-derlemede FATAL yakalanırsa DÖNMEZ (native _exit).
     */
    fun checkNow(): TamperState {
        ensureStarted()
        if (_state.value.linkFailed) return _state.value
        return try {
            publish(
                mask = NativeTamper.nativeCheckNow(),
                enforced = !BuildConfig.DEBUG,
                signatureChecked = _state.value.signatureChecked,
            )
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "checkNow JNI arızası — fail-closed FATAL", e)
            publishLinkFailure(e.message ?: "jni")
        }
    }

    /** Native mandalı akışa yansıtır (taramasız hafif-yoklama için). */
    fun refresh(): TamperState {
        ensureStarted()
        if (_state.value.linkFailed) return _state.value
        return try {
            publish(
                mask = NativeTamper.nativeGetFindings(),
                enforced = !BuildConfig.DEBUG,
                signatureChecked = _state.value.signatureChecked,
            )
        } catch (e: UnsatisfiedLinkError) {
            publishLinkFailure(e.message ?: "jni")
        }
    }

    private fun publish(
        mask: Int,
        enforced: Boolean,
        signatureChecked: Boolean,
    ): TamperState {
        val effectiveMask = if (suppressSoftwareRoot) mask and SOFT_ROOT_MASK.inv() else mask
        val level = TamperFinding.levelFor(effectiveMask)
        val next = TamperState(
            findingsMask = effectiveMask,
            level = level,
            decoded = TamperFinding.decode(effectiveMask),
            enforced = enforced,
            signatureChecked = signatureChecked,
            observedAtMs = SystemClock.elapsedRealtime(),
        )
        _state.value = next
        TamperGate.publish(next)
        if (level != SecurityLevel.CLEAN) {
            val details = "level=$level mask=0x${mask.toString(16)} " +
                "bulgular=${next.decoded.map { it.name }}"
            Log.w(TAG, "güvenlik-durumu: $details")
            liveLogs.warning("anti-tamper", details)
        }
        return next
    }

    /**
     * Donanim-destekli boot kanitini arka planda olcer. Tamamen guvenli: herhangi bir
     * hata yutulur; yalnizca kanit gercekten "dogrulanmis + kilitli + TEE/StrongBox" ise
     * yazilim su/Magisk/KernelSU sezgileri bastirilir (tek-yonlu mandal).
     */
    private fun measureBootIntegrityAsync() {
        probeScope.launch {
            val integrity = runCatching {
                withContext(Dispatchers.IO) { bootProbe.probe() }
            }.getOrElse { BootIntegrity.unavailable("olcum hatasi: ${it.javaClass.simpleName}") }
            _bootIntegrity.value = integrity
            val strongHardware =
                integrity.securityLevel == AttestationSecurityLevel.TRUSTED_ENVIRONMENT ||
                    integrity.securityLevel == AttestationSecurityLevel.STRONGBOX
            val cleanVerifiedBoot =
                integrity.attested &&
                    integrity.state == VerifiedBootState.VERIFIED &&
                    integrity.deviceLocked == true &&
                    strongHardware
            if (cleanVerifiedBoot) {
                val already = suppressSoftwareRoot
                suppressSoftwareRoot = true
                bootProbe.clearProbeKey()
                liveLogs.info(
                    "anti-tamper",
                    "Donanim AVB kaniti GEÇERLİ (${integrity.detail}); " +
                        "yazilim su/Magisk/KernelSU sezgileri yanlis-pozitif olarak bastirildi.",
                )
                if (!already) {
                    val cur = _state.value
                    if (!cur.linkFailed) {
                        publish(cur.findingsMask, cur.enforced, cur.signatureChecked)
                    }
                }
            } else {
                liveLogs.info(
                    "anti-tamper",
                    "Donanim boot kaniti yazilim-root sezgilerini bastirmadi: ${integrity.detail}",
                )
            }
        }
    }

    private fun publishLinkFailure(cause: String): TamperState {
        val next = TamperState.linkFailure(cause)
        _state.value = next
        TamperGate.publish(next)
        liveLogs.error("anti-tamper", "Native güvenlik çekirdeği yüklenemedi: $cause")
        return next
    }
}
