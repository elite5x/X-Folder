package com.xfolder.secure.vault.web

import android.annotation.SuppressLint
import android.webkit.CookieManager
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.xfolder.secure.ui.theme.XPalette
import java.io.ByteArrayInputStream

/**
 * X-Vault — izole hafif web motoru (WebView tabanlı).
 *
 * TERMİNAL/SANDBOX İÇİNDEN kullanılmak üzere tasarlandı; amaç "tarayıcı"
 * değil, izole bir belge görüntüleyicisidir. Gizlilik ve izolasyon
 * varsayılanları KATIDIR:
 *
 *  İzolasyon
 *   - `allowFileAccess = false`, `allowContentAccess = false`
 *     → `file://` ve `content://` üzerinden uygulama özel dosyalarına
 *       (kasa!) erişim imkânsız.
 *   - Yalnızca `https://` (ve `about:blank`) gezinmesi; `http://` ve
 *     `javascript:`/`data:` gibi şemalar BLOKLANIR (açık-metin sızıntısı yok).
 *   - JavaScript varsayılan AÇIK (`javaScriptEnabled = true`); kullanıcı
 *     kapatabilir ve kapattığında DOM depolaması da kapatılır.
 *
 *  İzleme yok
 *   - `LOAD_DEFAULT` (normal önbellek — `ERR_CACHE_MISS` düzeltmesi) +
 *     çerezler varsayılan RED.
 *   - Bilinen izleyici/telemetri alan adları (analytics, reklam, crash
 *     reporter) ağ katmanında KESİLİR — sayaç kullanıcıya gösterilir.
 *   - Sayfa kapanınca çerezler ve oturum verisi TEMİZLENİR.
 *
 *  Çökme dayanıklılığı
 *   - `onRenderProcessGone` yakalanır (WebView render süreci ölürse uygulama
 *     ÇÖKMEZ; izole alan "yeniden başlat" durumuna geçer).
 */

/** Ağ katmanında kesilen bilinen izleyici/telemetri alan adı kökleri. */
private val TRACKER_HOST_SUFFIXES: List<String> = listOf(
    "google-analytics.com",
    "analytics.google.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "scorecardresearch.com",
    "connect.facebook.net",
    "amplitude.com",
    "mixpanel.com",
    "segment.io",
    "sentry.io",
    "crashlytics.com",
    "appsflyer.com",
    "branch.io",
    "adjust.com",
    "hotjar.com",
    "fullstory.com",
    "newrelic.com",
    "bugsnag.com",
)

/**
 * Bilinen izleyici alan adı mı? (saf mantık — birim testine uygun)
 *
 * Tam eşleşme veya alt alan adı eşleşmesi (`a.google-analytics.com`).
 * Alt-dize eşleşmesi KULLANILMAZ: `myadjust.com` gibi meşru alan adları
 * yanlışlıkla engellenmesin.
 */
internal fun isTrackerHost(host: String?): Boolean {
    if (host.isNullOrEmpty()) return false
    val h = host.lowercase().trimEnd('.')
    return TRACKER_HOST_SUFFIXES.any { h == it || h.endsWith(".$it") }
}

/**
 * Gezinmeye izin verilen şema mı?
 *  - `https://` → izinli
 *  - `about:blank` (ilk sayfa) → izinli
 *  - diğer her şey (http, file, content, javascript, data, intent) → RED
 */
internal fun isAllowedNavigation(url: String?): Boolean {
    if (url.isNullOrBlank()) return false
    val u = url.trim().lowercase()
    return u.startsWith("https://") || u == "about:blank"
}

/**
 * İzole web alanı.
 *
 * @param startUrl Başlangıç adresi (`https://` ya da `about:blank`).
 */
@SuppressLint("SetJavaScriptEnabled")
@Composable
fun IsolatedWebPane(
    modifier: Modifier = Modifier,
    startUrl: String = "about:blank",
) {
    val safeStart = if (isAllowedNavigation(startUrl)) startUrl else "about:blank"

    var address by remember { mutableStateOf(safeStart) }
    var currentUrl by remember { mutableStateOf(safeStart) }
    var jsEnabled by remember { mutableStateOf(true) }
    var blockedTrackers by remember { mutableIntStateOf(0) }
    var notice by remember { mutableStateOf<String?>(null) }
    var crashed by remember { mutableStateOf(false) }

    // Render süreci ölürse çökmeyi önlemek için WebView'ı elden bırakırız.
    var webRef by remember { mutableStateOf<WebView?>(null) }

    DisposableEffect(Unit) {
        CookieManager.getInstance().setAcceptCookie(false)
        WebView.setWebContentsDebuggingEnabled(false)
        onDispose {
            webRef?.let { w ->
                runCatching {
                    w.stopLoading()
                    w.loadUrl("about:blank")
                    CookieManager.getInstance().removeAllCookies(null)
                    CookieManager.getInstance().flush()
                    w.destroy()
                }
            }
            webRef = null
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        // ── Adres çubuğu + izolasyon anahtarları ──────────────────────
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 6.dp),
        ) {
            OutlinedTextField(
                value = address,
                onValueChange = { address = it },
                singleLine = true,
                label = { Text("https:// adres") },
                modifier = Modifier.weight(1f),
            )
            Button(onClick = {
                val url = address.trim()
                if (isAllowedNavigation(url)) {
                    notice = null
                    crashed = false
                    webRef?.loadUrl(url)
                } else {
                    notice = "Yalnızca https:// adresleri izole alanda açılabilir"
                }
            }) { Text("Git") }
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 2.dp),
        ) {
            Text(
                "JS",
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.TextDim,
            )
            Switch(
                checked = jsEnabled,
                onCheckedChange = { on ->
                    jsEnabled = on
                    webRef?.settings?.javaScriptEnabled = on
                    // JS ile birlikte DOM depolaması açılır/kapanır.
                    webRef?.settings?.domStorageEnabled = on
                },
            )
            Text(
                "izleyici engellendi: $blockedTrackers",
                style = MaterialTheme.typography.labelSmall,
                color = if (blockedTrackers > 0) XPalette.Success else XPalette.TextDim,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f),
            )
            TextButton(onClick = { webRef?.reload() }) { Text("Yenile") }
        }

        notice?.let {
            Text(
                it,
                style = MaterialTheme.typography.labelSmall,
                color = XPalette.Warning,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
            )
        }

        if (crashed) {
            Text(
                "İzole web süreci kapandı (kaynak sınırı). Alanı yeniden açabilirsiniz.",
                style = MaterialTheme.typography.bodyMedium,
                color = XPalette.Danger,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }

        // ── WebView (katı ayarlarla) ──────────────────────────────────
        AndroidView(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            factory = { ctx ->
                WebView(ctx).apply {
                    settings.apply {
                        // ── İzolasyon ──
                        allowFileAccess = false
                        allowContentAccess = false
                        javaScriptEnabled = true
                        domStorageEnabled = true
                        // ── Önbellek: ERR_CACHE_MISS düzeltmesi ──
                        cacheMode = WebSettings.LOAD_DEFAULT
                        // ── Karışık içerik ve şema kısıtı ──
                        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
                        setSupportZoom(true)
                        builtInZoomControls = true
                        displayZoomControls = false
                        loadsImagesAutomatically = true
                        // Güvenli gezinme (API 26+).
                        setSafeBrowsingEnabled(true)
                        userAgentString = "$userAgentString XVaultIsolated/1.0"
                    }
                    CookieManager.getInstance().setAcceptThirdPartyCookies(this, false)

                    webViewClient = object : WebViewClient() {
                        override fun shouldOverrideUrlLoading(
                            view: WebView,
                            request: WebResourceRequest,
                        ): Boolean {
                            val url = request.url?.toString()
                            return if (isAllowedNavigation(url)) {
                                currentUrl = url ?: currentUrl
                                address = currentUrl
                                false
                            } else {
                                notice = "Engellendi (izinli şema yok): ${url ?: "?"}"
                                true
                            }
                        }

                        override fun shouldInterceptRequest(
                            view: WebView,
                            request: WebResourceRequest,
                        ): WebResourceResponse? {
                            val host = request.url?.host
                            if (isTrackerHost(host)) {
                                blockedTrackers += 1
                                // Boş gövde döndür → istek ağa ÇIKMAZ.
                                return WebResourceResponse(
                                    "text/plain",
                                    "utf-8",
                                    ByteArrayInputStream(ByteArray(0)),
                                )
                            }
                            return null
                        }

                        override fun onPageFinished(view: WebView, url: String) {
                            currentUrl = url
                            address = url
                        }

                        override fun onReceivedError(
                            view: WebView,
                            request: WebResourceRequest,
                            error: android.webkit.WebResourceError,
                        ) {
                            if (request.isForMainFrame) {
                                notice = "Yükleme hatası: ${error.description}"
                            }
                        }

                        override fun onRenderProcessGone(
                            view: WebView,
                            detail: android.webkit.RenderProcessGoneDetail,
                        ): Boolean {
                            // true → uygulama ÇÖKMEZ; görünümü bırakıp durumu göster.
                            runCatching { view.destroy() }
                            webRef = null
                            crashed = true
                            return true
                        }
                    }

                    loadUrl(safeStart)
                    webRef = this
                }
            },
        )

        Text(
            "İzole görünüm: dosya/çerez/kripto oturumu kapalı, yalnızca https.",
            style = MaterialTheme.typography.labelSmall,
            color = XPalette.TextDim,
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 4.dp),
        )
    }
}
