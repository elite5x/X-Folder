# X-Folder uygulama içi logcat ve tanılama kayıtları

Sistem Durumu ekranında iki ayrı kayıt akışı bulunur:

1. **X-Folder Gerçek Android Logcat'i**: Android'in gerçek log tamponundaki X-Folder kayıtlarını gösterir. Önce X-Folder uygulama UID'siyle filtreler (ana süreç ve aynı UID'deki X-Folder servis süreçleri); cihazdaki `logcat` sürümü UID filtresini desteklemiyorsa yalnızca X-Folder'a ait çalışan PID'leri tek tek sorgular. Filtresiz `logcat -d` çalıştırılmaz; OneUI ve diğer uygulamaların logları istenmez.
2. **X-Folder Seçilmiş Olay Tanılaması**: X-Folder'ın hata/başlangıç/terminal olaylarından oluşturduğu sınırlı, kalıcı tanı günlüğüdür.

## Kullanım

1. X-Folder'da **Sistem Durumu** sekmesini açın.
2. **X-Folder Gerçek Android Logcat'i** kartı görünürken kayıtlar yaklaşık beş saniyede bir yenilenir. **Yenile** ile elle de okunabilir.
3. **Uygulama Logcat'ini Kopyala**, yalnızca Android'in X-Folder UID/PID filtresinden dönen anlık görüntüyü panoya alır. **Olayları Kopyala**, seçilmiş tanı olaylarını kopyalar.
4. **Olayları Temizle** yalnızca seçilmiş tanı akışını ve önceki çökme raporunu temizler; Android logcat tamponunu silmez.

Gerçek logcat akışı cihazda kalır, X-Folder tarafından dosyaya yazılmaz veya otomatik gönderilmez. Log satırları gizli bilgi içerebileceğinden panoya yalnızca kullanıcı kopyalama düğmesine bastığında alınır. Android kendi UID/PID kayıtlarına erişimi reddederse ekranda hata gösterilir; uygulama daha geniş logları okumaya çalışmaz.

## Gerçek Android logcat akışının kapsamı

- `logcat -b all -d -v threadtime --uid=<X-Folder UID>` ile tamponun X-Folder UID'sine ait satırları istenir. Bu, uygulamanın ana süreci ve aynı uygulama UID'sindeki `:xfolder_core` / `:xfolder_crypto` süreçlerini kapsar.
- `--uid` seçeneği yoksa, ActivityManager'dan X-Folder paketine ait çalışan PID'ler alınır ve her biri için ayrı `--pid=<PID>` filtresi kullanılır. Bu eski sürüm geri dönüşü yalnız çalışan PID'leri kapsayabilir.
- Hiçbir durumda UID/PID filtresi olmadan genel logcat dökümü alınmaz; `READ_LOGS`, root veya ADB izni istenmez.
- Ekran/bellek kullanımı sınırlıdır: en fazla 3.000 satır veya 350.000 karakter tutulur; sınır aşılırsa eski satırlar atılır ve arayüzde belirtilir. Bu, Android'in kendi halka log tamponunun dışında ayrıca oluşturulmuş kalıcı bir arşiv değildir.
- Android sürümünün kendi süreç kayıtlarını okuma erişimini vermediği cihazlarda gerçek logcat kartı açık hata gösterir. Bu durumda seçilmiş tanı olayı akışı kullanılabilir; genel logları okumak için izin yükseltilmez.

## Seçilmiş olay akışında neler kaydedilir

- Uygulama açılışı, Android API/ABI bilgisi ve önyükleme adımlarının sonucu.
- Anti-tamper uyarıları, OTA/dağıtım işlemlerinin başarı veya hata özeti.
- Terminal başlangıç/önkoşul hataları, PTY çıkış kodları ve bilinen PRoot/loader tanı satırları (özellikle `proot warning: signal 11 ...`). PRoot ön denetimi kısa ömürlü çocukta `TRACEME` ile birlikte `PEEKDATA/POKEDATA` okuma-yazmasını dener; JNI libc'sinin başarılı PEEKDATA sonrası errno sentinel'ını koruması ayrıca kaydedilir (statik PRoot ikilisinin kendi libc'si farklı olabilir).
- Sistem Durumu'ndan açıkça etkinleştirilen tek oturumluk PRoot izi: yalnız son sekiz syscall girişi bellekte tutulur; her giriş için varsa PRoot'un yeniden yazdığı register durumu da eşlenir. Süreç hata/sinyalle sonlanınca bu pencere seçilmiş olaylara eklenir. PRoot `-v 5` terminalde ek çıktı üretebilir; istek bir oturum sonra otomatik sıfırlanır. Sayısal argümanlar/bellek adresleri görünebilir. X-Folder seccomp/ağ politikası değişmez; iz otomatik gönderilmez.
- Terminal açılırken `sysconf(_SC_PAGESIZE)` ile okunan gerçek kernel bellek sayfa boyutu ve `libproot.so`/`libproot-loader.so` ELF `PT_LOAD` hizalama denetimi.
- Rootfs indiriminin HTTP durumu, bayt sayısı, varsa `Content-Length` ve SHA-256 pin sonucu (URL'nin kendisi kayda yazılmaz); yerel arşivler için bayt sayısı ve pin uygulanmadığı bilgisi.
- Rootfs yapısı bozuksa `/bin/sh` denetimiyle birlikte üst düzey dosya/dizinler ve olası shell sembolik bağ hedefleri.
- Yakalanmamış Java istisnaları; varsa bir önceki çalıştırmanın native çökme raporu.

Sayfa boyutu Android API sürümünden çıkarılmaz. ELF denetimi yalnızca mevcut ikililerin hizalamasını raporlar; kernel sayfa boyutunu değiştirmez ve başka PRoot ikilisi seçmez. İkili uyumluluğu kesin değilse kayıt uyarı verir.

Terminale yazılan komutlar ve olağan terminal çıktısı seçilmiş olay dosyasına kaydedilmez. PTY tanı akışı varsayılan olarak yalnızca bilinen runtime/PRoot hata imzalarını seçer; tek oturumluk syscall izi kapalıdır. İz kullanıcı tarafından açılırsa son syscall girişleri yalnızca sonlanma sınırında ve belirtilen sayıyla kaydedilir. Android logcat kartı ise cihazın gerçek Android logcat satırlarını gösterir; bu iki akış farklı amaçlar içindir.

## PRoot `execve` çevirisi: `-EFAULT` kaynağı ve test edilen düzeltme

Cihazın PRoot `-v5` izi, `execve(...)` girişinin hemen ardından `sysenter end: void(...)=...fff2` gösterdi. `...fff2`, AArch64'te signed 64-bit olarak `-14` (`-EFAULT`) değeridir. PRoot v5.3.0 kaynak akışı, bu değerin **çeviri sırasında** üretildiğini doğrular:

- `src/syscall/syscall.c` içindeki `translate_syscall()` girişte `translate_syscall_enter()` sonucunu alır; hata negatifse syscall numarasını `PR_void` yapıp aynı errno'yu sonuç register'ına yazar.
- `src/syscall/enter.c` `PR_execve` için `translate_execve_enter()` çağırır. Yol ve argüman dizileri `src/tracee/mem.c` içindeki `read_string()` / `read_data()` ile okunur; çevrilmiş path ve diziler `write_data()` ile tracee belleğine yazılır. Log bu alt adımlardan hangisinin başarısız olduğunu ayırmıyor.
- `read_data()` / `read_string()` önce `process_vm_readv()` dener. X-Folder'ın mevcut seccomp allowlist'i bunu `EPERM` ile reddeder; PRoot `PTRACE_PEEKDATA` geri dönüşüne geçer. v5.3.0'daki beş bulk-memory PEEKDATA yolunun öncesinde `errno=0` yoktur; hemen ardından `errno != 0` denetlenir. `errno`'yu koruyan libc'de geçerli peek sonucu eski errno yüzünden sahte `-EFAULT` olabilir. Benzer durum, `process_vm_writev()` reddinden sonraki kısmi `write_data()` geri dönüşünde de mümkündür. PRoot'un dağıtılan statik ikilisinin libc davranışı bu çalışma alanındaki kanıttan henüz doğrulanamadı; dolayısıyla bu, kaynakta doğrulanmış bir kusur ve güçlü bir düzeltme adayıdır, fakat cihazdaki tek kesin kök neden olduğu henüz kanıtlanmış değildir.
- PRoot v5.5.0 changelog'u aynı `errno` kusurunu (geçerli `-1` PEEKDATA değerinin hata sanılması) kaydeder. X-Folder, v5.3.0 kaynağını SHA-256 ile sabitleyip `errno=0` eklerini derleme sırasında uyguluyor; `process_vm_readv/writev` engeli veya başka seccomp kuralı değiştirilmez. Yama `app/src/main/cpp/third_party/proot-patches/proot-v5.3.0-peek-errno.patch`, derleme betiği `scripts/build_patched_proot.sh`.

`PR_void`, PRoot'un özel bir syscall-avoidance işaretidir ve `detranslate_sysnum()` onu `SYSCALL_AVOIDER` (`-1`) olarak yazar. X-Folder filtresinin varsayılan reddi `EPERM`'dir; öldürücü kuralları mimari uyuşmazlığı/x32 içindir. Bu nedenle cihazdaki AArch64 `execve` izi ile `SIGSYS` arasındaki bağ henüz kanıtlanmadı: Android'in başka seccomp katmanı veya izde görünmeyen sonraki bir syscall hâlâ olasıdır. `v5.3.0` yamasıyla yeni APK'da tekrar test edilmesi gerekir. PRoot'un kendi `signal 11` fatal yolu da bundan ayrı tutulmalıdır.


## Seçilmiş olay akışının kaynak ve sınırları

- Kayıtlar uygulamanın özel `files/diag/live_xfolder.log` dosyasındadır; ağ üzerinden gönderilmez.
- Ana süreçte yazılır; dosya I/O'su tek arka plan iş parçacığındadır. UI en fazla 80 girdiyi ve 24 KiB metni gösterir; olay kopyası en fazla 200 girdiyi ve 64 KiB metni içerir. Bellek halkası 200 girdide, disk dosyası 256 KiB'ta döndürülür.
- Uzun hata metinleri ve istisna yığınları kısaltılır; yaygın parola/token/Authorization alanları ve URL kullanıcı bilgileri kaydedilmeden önce maskelenir.
- ADB `logcat`, kernel tombstone'ları veya X-Folder tarafından yakalanmayan native süreç çökmeleri seçilmiş olay akışında görünmeyebilir; gerçek logcat kartı yalnızca X-Folder UID/PID kayıtlarına erişebildiği ölçüde bunları gösterebilir.
