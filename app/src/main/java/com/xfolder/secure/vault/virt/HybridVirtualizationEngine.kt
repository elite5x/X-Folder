package com.xfolder.secure.vault.virt

import android.util.Log
import com.xfolder.secure.boot.LiveLogRepository
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * X-Vault — ESNEK SANALLAŞTIRMA MOTORU (Hybrid Virtualization Engine).
 *
 * Yaptığı iş, sırayla:
 *  1. Cihazı ölç ([VirtProbe.capability]).
 *  2. Politikaya göre motor seç ([EngineSelectionPolicy.select]):
 *     pKVM varsa **pVM**, yoksa **PRoot fallback**.
 *  3. Seçilen motoru başlat; başlatma düşerse **otomatik olarak** PRoot'a
 *     geç (fallback zinciri) — kullanıcıya gerekçesiyle gösterilir.
 *  4. Durumu [state] (StateFlow) ve olayları [events] (SharedFlow) ile
 *     yayınlar; UI bunları toplar (thread-safe, coroutine tabanlı akış).
 *
 * İlkeler:
 *  - **Asla fırlatmaz**: tüm yollar gerekçeli duruma dönüşür.
 *  - **İdempotent**: `ensureStarted()` tekrar çağrılırsa yeniden başlatmaz.
 *  - **Sızıntısız**: `stop()` motorları serbest bırakır; iç kapsam
 *    `SupervisorJob` ile izole edilir ve hata diğer işleri düşürmez.
 */
@Singleton
class HybridVirtualizationEngine @Inject constructor(
    private val probe: VirtProbe,
    private val avfEngine: AvfEngine,
    private val prootEngine: ProotEngine,
    private val liveLogs: LiveLogRepository,
) {

    /** Motor yaşam döngüsü aşaması. */
    enum class Phase { IDLE, PROBING, STARTING, READY, UNAVAILABLE }

    /**
     * Motor durumu (UI modeli).
     *
     * @param phase yaşam döngüsü.
     * @param capability ölçülen yetenekler (null → ölçüm yapılmadı).
     * @param decision politika kararı (tür + gerekçe).
     * @param activeKind başarıyla ayağa kalkan motor (READY ise).
     * @param detail insan-okur ayrıntı (hata/fallback gerekçesi).
     */
    data class State(
        val phase: Phase = Phase.IDLE,
        val capability: VirtCapability? = null,
        val decision: EngineDecision? = null,
        val activeKind: EngineKind? = null,
        val detail: String = "",
    ) {
        val ready: Boolean get() = phase == Phase.READY

        /** Donanım izolasyonu (pKVM) etkin mi? */
        val hardwareIsolated: Boolean
            get() = activeKind?.hardwareIsolated == true
    }

    /** Tek-seferlik motor olayları (günlük/telemetri/UI snackbar). */
    sealed interface Event {
        data class Selected(val decision: EngineDecision) : Event
        data class Started(val kind: EngineKind) : Event
        data class FellBack(val from: EngineKind, val to: EngineKind, val reason: String) : Event
        data class Unavailable(val reason: String) : Event
    }

    private val _state = MutableStateFlow(State())
    val state: StateFlow<State> = _state.asStateFlow()

    private val _events = MutableSharedFlow<Event>(extraBufferCapacity = 16)
    val events: SharedFlow<Event> = _events.asSharedFlow()

    private val lock = Mutex()

    /** Olay yayını için izole kapsam (UI ömründen bağımsız). */
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    /**
     * Motoru (gerekiyorsa) başlatır. İdempotent; asla fırlatmaz.
     *
     * @param force true → READY olsa bile yeniden seç.
     * @param requireHardwareIsolation true → korumasız AVF yolu reddedilir.
     */
    suspend fun ensureStarted(
        force: Boolean = false,
        requireHardwareIsolation: Boolean = false,
    ): State {
        lock.withLock {
            if (!force && _state.value.phase == Phase.READY) return _state.value

            _state.value = _state.value.copy(phase = Phase.PROBING, detail = "yetenek ölçülüyor")

            val capability = runCatching { probe.capability() }
                .getOrElse {
                    liveLogs.warning("virtualization", "Cihaz yetenekleri ölçülemedi; fallback denenecek", it)
                    VirtCapability.unknown(apiLevel = 0, note = "ölçüm hatası")
                }

            val payloadAvailable = runCatching { avfEngine.payloadReady() }.getOrDefault(false)
            val prootAvailable = runCatching { prootEngine.isAvailable() }.getOrDefault(false)

            val decision = EngineSelectionPolicy.select(
                capability = capability,
                payloadAvailable = payloadAvailable,
                prootAvailable = prootAvailable,
                requireHardwareIsolation = requireHardwareIsolation,
            )
            emit(Event.Selected(decision))

            _state.value = _state.value.copy(
                phase = Phase.STARTING,
                capability = capability,
                decision = decision,
                detail = decision.reason,
            )

            val primary = runCatching { startEngine(decision.kind) }
                .getOrElse { EngineStartResult.Failed("motor çağrısı düştü: ${it.message}") }

            when (primary) {
                is EngineStartResult.Started -> return ready(decision.kind, decision.reason)

                is EngineStartResult.Unavailable -> {
                    // Bu cihazda bu yol yok → PRoot'a geç (varsa).
                    return fallbackOrUnavailable(
                        from = decision.kind,
                        reason = primary.reason,
                        payloadAvailable = payloadAvailable,
                        prootAvailable = prootAvailable,
                    )
                }

                is EngineStartResult.Failed -> {
                    Log.e(TAG, "motor başlatma hatası: ${primary.reason}", primary.cause)
                    liveLogs.error("virtualization", "Motor başlatma hatası: ${primary.reason}", primary.cause)
                    return fallbackOrUnavailable(
                        from = decision.kind,
                        reason = primary.reason,
                        payloadAvailable = payloadAvailable,
                        prootAvailable = prootAvailable,
                    )
                }
            }
        }
    }

    /** Seçili motoru durdurur (kaynakları bırakır). */
    suspend fun stop() {
        lock.withLock {
            runCatching { avfEngine.stop() }
            runCatching { prootEngine.stop() }
            _state.value = _state.value.copy(phase = Phase.IDLE, activeKind = null)
        }
    }

    /** Yeniden ölçüm + yeniden seçim (UI "yeniden tara" düğmesi). */
    suspend fun refresh(requireHardwareIsolation: Boolean = false): State {
        runCatching { probe.invalidate() }
        runCatching { avfEngine.stop() }
        return ensureStarted(force = true, requireHardwareIsolation = requireHardwareIsolation)
    }

    // ────────────────────────────────────────────────────────────────
    //  İç yardımcılar
    // ────────────────────────────────────────────────────────────────

    private suspend fun startEngine(kind: EngineKind): EngineStartResult = when (kind) {
        EngineKind.AVF_PROTECTED_VM, EngineKind.AVF_NON_PROTECTED_VM -> avfEngine.start()
        EngineKind.PROOT_FALLBACK -> prootEngine.start()
        EngineKind.NONE -> EngineStartResult.Unavailable("seçilebilir motor yok")
    }

    private suspend fun fallbackOrUnavailable(
        from: EngineKind,
        reason: String,
        payloadAvailable: Boolean,
        prootAvailable: Boolean,
    ): State {
        // Fallback: başlatılamayan AVF yolundan PRoot'a geç.
        if (from != EngineKind.PROOT_FALLBACK && prootAvailable) {
            when (val sec = runCatching { prootEngine.start() }
                .getOrElse { EngineStartResult.Failed("fallback çağrısı düştü: ${it.message}") }) {
                is EngineStartResult.Started -> {
                    emit(Event.FellBack(from, EngineKind.PROOT_FALLBACK, reason))
                    return ready(
                        EngineKind.PROOT_FALLBACK,
                        "AVF başlatılamadı → PRoot fallback ($reason)",
                    )
                }
                is EngineStartResult.Unavailable -> return unavailable(sec.reason)
                is EngineStartResult.Failed -> return unavailable("${sec.reason} ($reason)")
            }
        }
        val detail = buildString {
            append(reason)
            if (!payloadAvailable) append(" · payload yok")
            if (!prootAvailable) append(" · PRoot rootfs kurulu değil")
        }
        return unavailable(detail)
    }

    private fun ready(kind: EngineKind, detail: String): State {
        emit(Event.Started(kind))
        Log.i(TAG, "motor hazır: ${kind.displayName} — $detail")
        liveLogs.info("virtualization", "Motor hazır: ${kind.displayName} — $detail")
        val state = _state.value.copy(
            phase = Phase.READY,
            activeKind = kind,
            detail = detail,
        )
        _state.value = state
        return state
    }

    private fun unavailable(reason: String): State {
        emit(Event.Unavailable(reason))
        Log.w(TAG, "motor kullanılamıyor: $reason")
        liveLogs.error("virtualization", "Motor kullanılamıyor: $reason")
        val state = _state.value.copy(
            phase = Phase.UNAVAILABLE,
            activeKind = null,
            detail = reason,
        )
        _state.value = state
        return state
    }

    /** Olayları bloklamadan yayınlar (tampon dolarsa düşer, akış bozulmaz). */
    private fun emit(event: Event) {
        scope.launch { runCatching { _events.emit(event) } }
    }

    private companion object {
        const val TAG = "XVault:Virt"
    }
}
