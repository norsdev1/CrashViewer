# CrashViewer

[English](README.md) · **Türkçe**

CrashViewer, bir Windows bilgisayardaki tüm uygulama çökmelerini tek listede gösterir. FiveM ve diğer oyunlarda manuel PC kontrolü için yapıldı.

made by Nors

## İndirme
`CrashViewer.exe`'yi **Releases** sayfasından indirip çalıştır. Windows yönetici izni ister, çünkü CrashViewer bilgisayardaki tüm kullanıcıların çökme raporlarını okur. Windows 10 veya 11 (64 bit) yeterli, başka bir şey gerekmez.

## Neleri okur
- **Windows hata raporları**: `ProgramData` ve her kullanıcının `AppData` klasöründeki tüm `Report.wer` dosyaları (ReportArchive ve ReportQueue).
- **Application event log**: "Application Error" kayıtları (ID 1000). Her kayıt, WER raporuyla rapor ID'sinden, ID yoksa program adı ve saatten eşleştirilir.
- **Crash dump dosyaları** (`.dmp`, `.mdmp`, `.hdmp`): WER rapor klasörlerinde, her kullanıcının `AppData\Local\CrashDumps` klasöründe ve registry'de ayarlanmış özel `LocalDumps` klasörlerinde. CrashViewer exception'ı, hatalı modülü ve yüklü modül listesini doğrudan dump'ın içinden okur.

Windows aynı çökme için iki rapor yazdığında CrashViewer bunları tek satırda gösterir. Program adı, yolu veya modül listesi olmayan boş "bad_module_info" kayıtlarını gizler; kaç tane gizlendiği alt çubukta yazar.

## Neler gösterir
- **Liste**: saat, program, olay türü, hatalı modül, durum, imza ve program yolu.
- **Status (durum)**: On disk (diskte), Deleted (silinmiş, taşınmış, adı değişmiş veya şu an takılı olmayan bir sürücüde) veya Unknown (bilinmiyor).
- **Signature (imza)**: Signed (gömülü veya katalog imzası, imzalayanın adıyla), Unsigned (imzasız) veya Invalid (geçersiz, sebebiyle; örneğin "File was modified after signing").
- **Crash details (çökme detayları)**: program ve hatalı modülün sürümü, yolu, durumu ve imzası; exception kodu ve açıklaması; exception offset; kaynak (WER, Event Log, Dump); kullanıcı; process ID; rapor ID; rapor klasörü ve dump dosyası.
- **Loaded Modules sekmesi**: çökme anında yüklü olan tüm modüller, her birinin durumu ve imzasıyla; filtre kutusu da var.
- **Raw Report sekmesi**: `Report.wer` metninin tamamı, event log alanları ve dump özeti.

## Filtreler
Bir filtreye tıklayınca açılır veya kapanır. Açık filtreler birlikte uygulanır: **On disk** + **Unsigned**, diskte duran **ve** imzasız programları gösterir.

| Filtre | Gösterdiği |
|---|---|
| APPCRASH | Sadece uygulama çökmeleri (donma, kurulum logu veya diğer raporlar hariç) |
| Deleted | Artık yerinde olmayan çöken programlar |
| Unsigned | Geçerli dijital imzası olmayan çöken programlar |
| On disk | Hâlâ yerinde duran çöken programlar |
| Since logon | Kullanıcının son girişinden sonraki çökmeler |
| One per app | Her program bir kere, en son çökmesiyle |

Arama kutusu program, yol, hatalı modül, exception, kullanıcı ve rapor ID'sinde arar.

## Crash File Bypass
Refresh'in yanındaki **Crash File Bypass** butonu, çökme izlerinin silindiğine dair işaretleri kontrol eder:
- **Crash dumps removed**: sistem sürücüsünün NTFS değişiklik kaydından (USN journal) silinmiş `.dmp`, `.mdmp` ve `.hdmp` dosyaları, saati ve tam yoluyla.
- **Crash reports removed**: aynı kayıttan silinmiş `Report.wer` dosyaları. Windows eski raporları kendisi de sildiği için uyarı (WARN) olarak gösterilir.
- **Application event log cleared**: Application log'unun temizlendiği kayıtlar (System log, ID 104), saati ve kullanıcısıyla.
- **Error reporting turned off**: Windows hata raporlamanın registry'den veya policy'den kapatılması, servisinin kapatılması ya da dump sayısının sıfıra çekilmesi.

Windows'un kendi sildiği dosyalar sayılmaz: geçici ve kuyruk dosyaları, oluşturulduktan sonra 5 saniye içinde silinenler, yeniden yazdıkları ve yenisi gelince silinen eski dump'lar. Bunların sayısı sonuçların altında yazar.

## Kullanım
- Sıralamak için sütun başlığına tıkla.
- Liste ile detaylar arasındaki çizgiyi, ya da iki detay paneli arasındaki çizgiyi sürükleyerek boyutlarını değiştir.
- Bir çökmeye sağ tıklayınca detaylarını veya yolunu kopyalayabilir; programın, hatalı modülün, raporun veya dump'ın klasörünü açabilirsin.
- Bir modüle sağ tıklayınca adını veya yolunu kopyalayabilir, klasörünü açabilirsin.
- Detay satırına veya raw report satırına sağ tıklayınca kopyalayabilirsin.
- Bir çökmeye veya modüle çift tıklayınca klasörü açılır.
- Kısayollar: F5 yenile · Ctrl+F ara · Ctrl+C seçili çökmeyi kopyala · Ctrl+S dışa aktar (HTML, CSV, TXT veya JSON) · Yukarı / Aşağı / PgUp / PgDn gezin · Tab sekme değiştir · Esc menüyü kapat veya aramayı temizle.

CrashViewer beklenmedik şekilde kapanırsa exe'nin yanına `CrashViewer-error.txt` yazar. Sorunun bulunması için o dosyayı gönder.

## Kaynak kod
- `src/common.h`: ortak include'lar, renkler ve küçük yardımcılar.
- `src/crash.h`: çökme modeli; dump, Report.wer ve event log okuyucuları; yükleyici.
- `src/signature.h`: dijital imza kontrolü.
- `src/checks.h`: Crash File Bypass kontrolleri.
- `src/main.cpp`: arka plan işçisi, filtreler, dışa aktarma, çizim ve pencereler.

## Derleme
Hiçbir dış kütüphane kullanmaz, sadece Windows'un kendisini.

- MinGW-w64: `build.bat`'ı çalıştır
- Visual Studio 2022: `cmake -B build && cmake --build build --config Release`
