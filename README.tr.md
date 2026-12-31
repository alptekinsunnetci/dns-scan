# DNS-SCAN

[![CI](https://github.com/alptekinsunnetci/dns-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/alptekinsunnetci/dns-scan/actions/workflows/ci.yml)

Keşfet. Analiz et. Anla.

[English](README.md)

DNS-SCAN bir alan adının DNS altyapısını bulur, güvenliğini denetler, adreslerin
hangi ağlarda olduğunu gösterir ve değişiklikleri izler. Windows, macOS ve
Linux'ta hem masaüstü uygulaması hem de komut satırı aracı olarak çalışır. İkisi
aynı motoru, ayarları ve geçmişi kullanır.

![Masaüstü uygulamasında bir taramanın özeti](docs/images/summary-tr.png)

| | |
|---|---|
| **Kayıtlar** | Varsayılan olarak 11 yaygın kayıt türü, istenirse fazlası; UDP, TCP, DNS over TLS veya DNS over HTTPS ile |
| **Keşif** | Kelime listesinden ve isteğe bağlı olarak sertifika şeffaflığı günlüklerinden alt alan adları; joker kayıt algılama |
| **Denetim** | DNSSEC, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, CAA, MX, ad sunucuları ve boşta kalan CNAME'ler için 61 kural |
| **Ağ** | ASN, prefix, ters DNS, ad sunucusu gecikmesi, IPv4/IPv6 kapsamı, çözümleyici karşılaştırması, alan adı kaydı |
| **İzleme** | Yinelenen taramalar, değişiklik geçmişi ve webhook |
| **Rapor** | Terminal, JSON, CSV ve HTML |

## Yalnızca yetkiniz olan yerde kullanın

Keşif ve denetim, başkasına ait olabilecek bir altyapıya çok sayıda sorgu
gönderir. Yalnızca size ait olan veya denetleme izniniz bulunan alan adlarını
tarayın. `--authorized` vermediyseniz ve alan adı `scope.authorized_domains`
altında değilse DNS-SCAN onay ister. Bölge aktarımı (AXFR) yalnızca siz
isterseniz denenir.

DNS-SCAN'i kullanmanın riski ve nasıl kullandığınızın sorumluluğu size aittir.

## Kurulum

[Son sürümden](https://github.com/alptekinsunnetci/dns-scan/releases/latest) bir
paket indirip açın:

| Paket | İçerik | Sistemler |
|---|---|---|
| `dns-scan-desktop_…` | Masaüstü uygulaması ve komut satırı aracı | Windows ve Linux (x64), macOS (Intel ve Apple silicon) |
| `dns-scan-cli_…` | Yalnızca komut satırı aracı | Windows, Linux ve macOS (x64 ve ARM64) |

Sağlama toplamları `SHA256SUMS` dosyasındadır. Programlar imzalı olmadığı için
Windows ve macOS ilk açılışta uyarır. macOS'ta uygulamaya Sistem Ayarları →
Gizlilik ve Güvenlik bölümünden izin verin.

Masaüstü uygulaması sistemin web görünümünü kullanır. macOS ve Windows 11'de
hazır gelir. Windows Server'da
[WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)
kurmanız gerekebilir. Linux'ta GTK 3 ve WebKitGTK 4.1 gerekir; örneğin
`libgtk-3-0` ve `libwebkit2gtk-4.1-0` paketleri.

### Kaynaktan derleme

Go 1.26 veya üzeri gerekir:

```sh
git clone https://github.com/alptekinsunnetci/dns-scan
cd dns-scan
go build -o dist/ ./cmd/dns-scan
```

Komut satırı aracı tek dosyadır ve başka bir şeye bağımlı değildir.

Masaüstü uygulaması için ayrıca Node.js 20.19 veya üzeri gerekir:

```sh
cd cmd/dns-scan-desktop
go run github.com/wailsapp/wails/v2/cmd/wails@v2.17.8 build
```

Sonuç `cmd/dns-scan-desktop/build/bin` klasörüne yazılır. Bazı
sistemlerde derlemek için ek araçlar gerekir:

- **macOS:** Xcode komut satırı araçları.
- **Linux:** GTK 3 ve WebKitGTK geliştirme paketleri, örneğin `libgtk-3-dev libwebkit2gtk-4.1-dev`. WebKitGTK 4.1 kullanıyorsanız
  derleme komutuna `-tags webkit2_41` ekleyin.

Masaüstü uygulaması, çalışacağı sistemde derlenmelidir. Komut satırı aracı ise
her sistem için derlenebilir, örneğin `make cross` ile.

İki dosya aynı klasördeyse `dns-scan desktop` masaüstü uygulamasını açar.

## Komut satırı

```sh
dns-scan scan example.com                       # hepsi
dns-scan records example.com --type A,MX,TXT    # kayıt sorgula
dns-scan discover example.com --passive         # alt alan adlarını bul
dns-scan audit example.com --axfr               # denetle, bölge aktarımını da dene
dns-scan intelligence example.com               # ağlar ve ad sunucuları
dns-scan resolver test                          # çözümleyicileri ölç
```

`records` dışındaki sonuçlar bilgisayarınızda saklanır:

```sh
dns-scan history
dns-scan report scan-001 --output rapor.html    # veya .json, .csv
```

`-f json` standart çıktıya JSON yazar; bildirimler standart hataya gider. Biçim
sürümlüdür ve [docs/json-schema.md](docs/json-schema.md) dosyasında anlatılır.

### Betiklerde kullanım

```sh
dns-scan audit example.com --authorized --fail-on high -f json > denetim.json
```

| Çıkış kodu | Anlamı |
|---|---|
| 0 | Başarılı |
| 1 | Tarama başarısız oldu |
| 2 | Hatalı kullanım |
| 3 | Bir bulgu `--fail-on` düzeyine ulaştı |
| 130 | Durduruldu |

### İzleme

```sh
dns-scan monitor add example.com --every 6h --webhook https://hooks.example/dns
dns-scan monitor run            # sürekli çalışır
dns-scan monitor run --once     # cron veya Windows Görev Zamanlayıcı için
dns-scan monitor history example.com
```

İzlemeler, masaüstü uygulaması açıkken de çalışır.

## v0.0.1'den geçiş

Sürüm 2 baştan yazıldı ve komutları yenidir:

| v0.0.1 | v2 |
|---|---|
| `dns-scan.exe --domain=example.com` | alt alan adları için `dns-scan discover example.com`, hepsi için `dns-scan scan example.com` |

Eski program [v0.0.1 sürümünde](https://github.com/alptekinsunnetci/dns-scan/releases/tag/v0.0.1)
durmaya devam ediyor.

## Ayarlar

`dns-scan config init`, varsayılan değerlerle `~/.dns-scan/config.yaml` dosyasını
oluşturur. Bütün değerler [configs/config.example.yaml](configs/config.example.yaml)
içinde açıklanır. Geçmiş `~/.dns-scan/dns-scan.db` dosyasındadır.

DNS-SCAN varsayılan olarak bir sunucuya saniyede en çok 50, toplamda en çok 150
sorgu gönderir. Herkese açık çözümleyiciler, bundan çok daha fazlasını gönderen
istemcilere yanıt vermeyi kesebilir.

## Bağlandığı servisler

| Servis | Ne zaman | Ne öğrenir |
|---|---|---|
| Ayarlı çözümleyiciler (varsayılan: 1.1.1.1, 8.8.8.8, 9.9.9.9) | her zaman | sorgulanan adları |
| Alan adının ad sunucuları | denetim, ağ | alan adına ait sorguları |
| HTTPS ile `mta-sts.<alan adı>` | denetim | politika dosyasının indirildiğini |
| DNS üzerinden Team Cymru | ağ | çözümleyiciniz aracılığıyla IP adreslerini |
| rdap.org ve alan adı kayıt otoritesi | ağ, `--no-rdap` yoksa | alan adını |
| crt.sh ve Cert Spotter | yalnızca `--passive` ile | alan adını |

Telemetri yoktur.

## Sınırlar

- Keşif yalnızca kelime listesindeki veya açık günlüklerdeki adları bulur. Sonucun
  boş olması başka sunucu olmadığı anlamına gelmez.
- DKIM seçicileri listelenemez. DNS-SCAN yaygın olanları dener; kendinizinkini
  `--dkim-selector` ile ekleyin.
- Tamamlanamayan bir denetim, alan adının sorunu olarak değil hata olarak
  bildirilir.

## Geliştirme

```sh
go test ./internal/...
go test ./internal/reporting -update    # değişen JSON biçimini kabul et
```

Arayüzü normal bir tarayıcıda geliştirmek için `cmd/dns-scan-desktop/frontend`
klasöründe `npm run build`, ardından `go run ./cmd/dns-scan-desktop/uidev`
çalıştırın.

Paketler [docs/architecture.md](docs/architecture.md) dosyasında anlatılır.

## Lisans

[MIT](LICENSE)
