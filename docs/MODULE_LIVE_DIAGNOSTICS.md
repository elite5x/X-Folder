# X-Folder uygulama içi canlı kayıtlar

Bu özellik, Terminal/PRoot sorunlarında ADB veya Android'in genel `logcat` erişimi olmadan X-Folder'ın kendi tanılama olaylarını görmeyi sağlar.

## Kullanım

1. X-Folder'da **Sistem Durumu** sekmesini açın.
2. **Canlı X-Folder Kayıtları** kartında son olayları inceleyin (en yeniler üstte).
3. **Kayıtları Kopyala** ile son tanılama paketini panoya alın. Kart içindeki **Temizle**, canlı kayıt dosyasını ve önceki Java/native çökme raporlarını siler.

## Neler kaydedilir

- Uygulama açılışı, Android API/ABI bilgisi ve önyükleme adımlarının sonucu.
- Anti-tamper uyarıları, OTA/dağıtım işlemlerinin başarı veya hata özeti.
- Terminal başlangıç/önkoşul hataları, PTY çıkış kodları ve bilinen PRoot/loader tanı satırları (özellikle `proot warning: signal 11 ...`).
- Terminal açılırken `sysconf(_SC_PAGESIZE)` ile okunan gerçek kernel bellek sayfa boyutu ve `libproot.so`/`libproot-loader.so` ELF `PT_LOAD` hizalama denetimi.
- Rootfs indiriminin HTTP durumu, bayt sayısı, varsa `Content-Length` ve SHA-256 pin sonucu (URL'nin kendisi kayda yazılmaz); yerel arşivler için bayt sayısı ve pin uygulanmadığı bilgisi.
- Rootfs yapısı bozuksa `/bin/sh` denetimiyle birlikte üst düzey dosya/dizinler ve olası shell sembolik bağ hedefleri.
- Yakalanmamış Java istisnaları; varsa bir önceki çalıştırmanın native çökme raporu.

Sayfa boyutu Android API sürümünden çıkarılmaz. ELF denetimi yalnızca mevcut ikililerin hizalamasını raporlar; kernel sayfa boyutunu değiştirmez ve başka PRoot ikilisi seçmez. İkili uyumluluğu kesin değilse kayıt uyarı verir.

Terminale yazılan komutlar ve olağan terminal çıktısı kaydedilmez. PTY tarayıcısı yalnızca bilinen runtime/PRoot hata imzalarını seçer.

## Kaynak ve sınırlar

- Kayıtlar uygulamanın özel `files/diag/live_xfolder.log` dosyasındadır; ağ üzerinden gönderilmez.
- X-Folder genel Android `logcat`'ini okuyamaz ve bu özellik de onu okumaz. Yalnızca uygulamanın açıkça kaydettiği olayları içerir.
- Ana süreçte yazılır; dosya I/O'su tek arka plan iş parçacığındadır. UI, en fazla 80 girdiyi ve 24 KiB metni gösterir; kopya en fazla 200 girdiyi ve 64 KiB metni içerir. Bellek halkası 200 girdide, disk dosyası 256 KiB'ta döndürülür.
- Uzun hata metinleri ve istisna yığınları kısaltılır; yaygın parola/token/Authorization alanları ve URL kullanıcı bilgileri kaydedilmeden önce maskelenir. Tanılama kopyası kullanıcı eylemiyle panoya yazılır.
- ADB `logcat`, kernel tombstone'ları veya X-Folder tarafından yakalanmayan native süreç çökmeleri bu kartta görünmeyebilir.
