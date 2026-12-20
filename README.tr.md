# Bosphorus

[![build](https://github.com/Dark-Hunter-TR/Bosphorus/actions/workflows/build.yml/badge.svg)](https://github.com/Dark-Hunter-TR/Bosphorus/actions/workflows/build.yml)

**Windows için kendi kendine öğrenen bir DPI (Derin Paket İncelemesi) atlatma motoru; deneysel Linux çalışma zamanı da sunar.**
Bosphorus, giden HTTPS bağlantılarınızı izler, *sizin* ağınızda *her* site için
sansürü yenen paket hilesini otomatik olarak bulur, o hileyi kilitler ve ağ
bazında hatırlar — elle hiçbir ayar yapmadan.

**Diller:** [English](README.md) · **Türkçe** · [Русский](README.ru.md)

> ⚠️ **Yasal not.** Bosphorus bir ağ araştırma ve sansür atlatma aracıdır.
> Yalnızca test etme yetkiniz olan ağlarda ve trafikte kullanın. Size
> uygulanan yasa ve düzenlemelere uymaktan siz sorumlusunuz.

---

## İçindekiler

- [Bosphorus nedir](#bosphorus-nedir)
- [Kısaca nasıl çalışır](#kısaca-nasıl-çalışır)
- [Ayrıntılı olarak nasıl çalışır](#ayrıntılı-olarak-nasıl-çalışır)
  - [Yakalama yolu](#yakalama-yolu)
  - [Bağlantı takibi ve kararlar](#bağlantı-takibi-ve-kararlar)
  - [Keşif yaşam döngüsü](#keşif-yaşam-döngüsü)
  - [Ağ bazında hafıza (NetKey)](#ağ-bazında-hafıza-netkey)
  - [ISS tohum havuzu](#iss-tohum-havuzu---isp-name-opt-in)
  - [QUIC ve HTTP/3](#quic-ve-http3)
  - [Canlı ağ değişimi](#canlı-ağ-değişimi)
- [Atlatma araç kutusu](#atlatma-araç-kutusu)
- [Keşif gridi](#keşif-gridi)
- [Proje yapısı](#proje-yapısı)
- [Gereksinimler](#gereksinimler)
- [Kaynaktan derleme](#kaynaktan-derleme)
- [Build almak](#build-almak)
- [Linux kurulumu](#linux-kurulumu)
- [Komut satırı kullanımı](#komut-satırı-kullanımı)
- [Windows Hizmeti olarak çalıştırma](#windows-hizmeti-olarak-çalıştırma)
- [Dosyalar, klasörler ve günlükler](#dosyalar-klasörler-ve-günlükler)
- [Güvenlik ve tasarım kararları](#güvenlik-ve-tasarım-kararları)
- [Sınırlamalar ve kapsam dışı](#sınırlamalar-ve-kapsam-dışı)
- [Teşekkürler ve atıf](#teşekkürler-ve-atıf)
- [Lisans](#lisans)

## Bosphorus nedir

Birçok ağ, TLS `ClientHello`'sundaki açık **SNI** (sunucu adı) alanını
inceleyip engelli sitelere giden bağlantıları düşüren ya da sıfırlayan bir
ara kutu (middlebox) çalıştırır. **GoodbyeDPI** ve **zapret** gibi araçlar bu
ilk paketi bölerek, sırasını değiştirerek veya gölgeleyerek bunu yener — ama
size bir strateji seçip ISS'nizin sansürüne uymasını ummanızı bekletirler.

Bosphorus bu adımı ortadan kaldırır: izler, öğrenir ve otomatik olarak
hatırlar — aşağıda [nasıl çalıştığına](#kısaca-nasıl-çalışır) bakın.

Bir Rust workspace'i olarak dağıtılır: taşınabilir bir çekirdek motor, ince
bir WinDivert sarmalayıcısı ve kendini Windows Hizmeti olarak da kurabilen
bir CLI.

## Kısaca nasıl çalışır

![Beş adımlı akış: ilk paketi izle, sitenin engelli olup olmadığını tespit et, yaklaşık 166 paket hilesini dene, art arda iki kez kazananı kilitle, ve ağa göre hatırla](docs/diagrams/how-it-works-tr.svg)

1. **İzle.** Bir HTTPS bağlantısının ilk paketi — site adını açık metin olarak
   taşıyan `ClientHello` — dokunulmadan geçirilir ve Bosphorus karşılığında ne
   geldiğini izler.
2. **Tespit et.** Normal bir yanıt, sitenin engellenmediği anlamına gelir;
   başka bir şey olmaz. Bir sıfırlama ya da sessizlik, o siteyi engelli
   olarak işaretler.
3. **Ara.** Engelli bir site için Bosphorus, yaklaşık 166 paket hilesinden
   oluşan bir listeyi otomatik olarak dener — el sıkışmayı bölmek, yem paket
   göndermek, paketin TTL'iyle oynamak. Kendi test bağlantılarını asla açmaz:
   tarayıcınızın ya da uygulamanızın zaten yaptığı yeniden denemeleri
   kullanır.
4. **Kilitle.** O site için üst üste iki kez kendini kanıtlayan ilk hile
   kaydedilir ve o siteye açılan her sonraki bağlantıda yeniden kullanılır.
5. **Hatırla.** Öğrenilen hileler, bulunduğunuz ağa bağlı küçük bir dosyaya
   yazılır. O Wi-Fi'ye daha sonra tekrar katıldığınızda hileler zaten
   hazırdır — hiçbir şey sıfırdan yeniden öğrenilmez.

Bu bölümün geri kalanı iç işleyişe iniyor; yalnızca hile listesini görmek
istiyorsanız [atlatma araç kutusuna](#atlatma-araç-kutusu) geçebilirsiniz.

## Ayrıntılı olarak nasıl çalışır

Her paket — gelen ya da giden — ana bir WinDivert yakalama tanıtıcısından ve üç iç
aşamadan geçer:

- **conntrack**, bir bağlantının ham paketlerini bir karara dönüştürür:
  handshake başarılı mı oldu, sıfırlandı mı, yoksa zaman mı aşıldı?
- **keşif**, bu kararı kullanarak o site için grid'den bir sonraki adayı
  seçer, ya da zaten kendini kanıtlamış birini kilitler.
- **dönüşümler**, seçilen stratejiyi, orijinal paketin yerine (ya da
  yanında) gönderilecek gerçek paket yığınına çevirir.

Keşfin öğrendiği her şey, o an bağlı olduğunuz ağa göre anahtarlanmış küçük
bir JSON dosyasına periyodik olarak yazılır (bkz.
[NetKey](#ağ-bazında-hafıza-netkey)).

### Yakalama yolu

`NETWORK` katmanındaki ana WinDivert tanıtıcısı, bilinçli olarak dar bir
trafik dilimini yakalar (GoodbyeDPI'dan bire bir alınmış filtre parçalarıyla):

- **Yapılandırılmış bir TLS portuna** (varsayılan olarak 443 ve Cloudflare'un HTTPS alt portları 2053, 2083, 2087, 2096, 8443) giden **TCP**, yalnızca bir TLS ClientHello handshake kaydı (`0x16`, sürüm `0x03`, handshake türü `0x01`) taşıyorsa yakalanır. Saf ACK'ler, toplu TLS uygulama verisi ve düz HTTP kuyruğa girmez.
- Yapılandırılmış bir TLS portundan gelen ve bir karar sinyali taşıyan **gelen** trafik: `SYN`+`ACK`
  (TTL'i sunucunun yığınını ve atlama sayısını söyler), bir `RST`, bir `FIN`, ya da
  conntrack'in okuduğu ilk TLS kayıt baytı (`0x16` handshake, `0x17` uygulama
  verisi, `0x15` alert); büyük uygulama verisi parçaları dışarıda kalır.
- Loopback ve özel/link-local adres aralıkları her iki yönde de dışlanır.

Makinedeki diğer her şeye dokunulmaz. IP olmayan ve TCP olmayan paketler
doğrudan geçer. Paket başına döngü `catch_unwind` içinde çalışır; bozuk tek
bir paket süreci öldürmek yerine tek satırlık bir günlüğe düşer.

### Bağlantı takibi ve kararlar

Yakalanan her paket, bağlantı bazında bir durum makinesini günceller. Sonuç
kesinleştiğinde bağlantı sınıflandırılır:

| Karar | Anlamı |
|---|---|
| `Success` | Handshake geçti **ve tuttu** — ya gerçek veri aktı, ya da kısa bir bekleme penceresi teardown olmadan doldu. |
| `DpiReset` | `ClientHello`'muzdan sonra, herhangi bir `ServerHello` gelmeden sunucudan bir `RST` geldi — klasik yol-içi sıfırlama. |
| `LateReset` | `ServerHello` geçti, ardından bekleme penceresi içinde bir sıfırlama bağlantıyı kopardı — "gecikmeli sıfırlama" yapan bir sansür. Başarısızlık sayılır. |
| `Blackhole` | `ClientHello` gönderildi, hiçbir yanıt gelmedi. |
| `TlsError` | Temiz bir DPI sıfırlaması olmayan bir kurulum hatası. |
| `Inconclusive` | Belirleyici bir şey olmadan bağlantı zaman aşımına uğradı. |

`Success` bilinçli olarak kısa (~1 sn) bir bekleme penceresiyle ertelenir;
böylece `ServerHello`'yu geçirip *sonra* bağlantıyı sıfırlayan bir sansür,
erkenden başarı sayılmak yerine `LateReset` olarak yakalanır. Gerçek gelen
veri bu beklemeyi hemen kısa keser.

### Keşif yaşam döngüsü

Keşif, durumu **hedef bazında** izler; hedef, `ClientHello`'dan gelen küçük
harfe çevrilmiş site adıdır (SNI). Okunabilir bir site adı olmayan bir
handshake (zaten parçalanmış, ya da Şifreli Client Hello kullanan) asla
dokunulmaz ve asla hedef olmaz.

Bir hedef dört fazdan geçer:

![Keşif durum makinesi: Probe, başarıda Active'e, reset veya blackhole'da Discover'a geçer; Discover art arda 2 başarıdan sonra Active'e terfi eder, Active art arda 3 başarısızlıktan sonra Discover'a düşer; Discover tüm adaylar denendiğinde Exhausted'a geçer, daha büyük bir grid onu tekrar Discover'a döndürür](docs/diagrams/discovery-lifecycle-tr.svg)

1. **Probe** — yeni bir siteye ilk bağlantı, gerçekten engelli olup olmadığını
   görmek için değiştirilmeden geçer. Başarı, hedefi strateji gerektirmeden
   **Active**'e taşır. Bir `DpiReset` ya da `Blackhole`, hedefi
   **Discover**'a taşır.
2. **Discover** — grid bir seferde bir aday olacak şekilde taranır. Aynı
   siteye eşzamanlı bağlantılara *farklı*, denenmemiş adaylar verilir; böylece
   tarama, uygulamanın kendi yeniden denemeleri kadar hızlı ilerler. *Tek bir*
   belirli aday üst üste iki kez kendi başarısını ürettiğinde (paralel bir
   bağlantıda başka bir adayın bir kez başarması buna sayılmaz), o aday terfi
   eder ve hedef **Active**'e taşınır.
3. **Active** — terfi eden strateji (ya da hiç engellenmemiş bir site için düz
   geçiş) her bağlantıda kullanılır. Üst üste üç başarısızlık, hedefi tekrar
   **Discover**'a düşürür ve tarama yeniden başlar.
4. **Exhausted** — her aday denendi ve hiçbiri işe yaramadı. Daha sonraki bir
   sürüm daha büyük bir grid gönderirse, tükenmiş bir hedef otomatik olarak
   **Discover**'a canlanır ve yalnızca yeni adayları dener — eski denemeler
   tekrarlanmaz.

Taramayı pratik kılan birkaç ayrıntı:

- **Geçici başarısızlıklar bir kez affedilir.** `DpiReset` (kasıtlı bir
  sıfırlama) bir adayı hemen eler, ama anlık paket kaybı olabilen
  `Blackhole`, elenmeden önce bir kez daha denenir.
- **Yeniden iletim farkındalığı.** Bir bağlantı için strateji gönderildikten
  sonra, aynı `ClientHello`'nun sonraki bir yeniden iletimi dokunulmadan
  iletilir; böylece iki kez desync edilip daha da bozulmaz.
- **Sınırlı bellek.** Boşta duran, hiç engellenmemiş hedefler 24 saat sonra,
  herhangi bir hedef 7 gün sonra düşürülür ve 4096 hedeflik sabit bir üst
  sınır en-düşük-değer-önce uygulanır — böylece haftalarca çalışan bir hizmet,
  temas edilen her site için bir kayıt biriktirmez.

### Ağ bazında hafıza (NetKey)

Öğrenilen durum, ağ başına bir JSON dosyası olarak kaydedilir. **NetKey**, ağ
geçidi adresinin, alt ağın ve DNS sonekinin bir hash'idir — adaptör
listenizde yalnızca ilk sırada olan bir VPN ya da sanal adaptörün yanlış bir
anahtar üretmemesi için böyle seçilmiştir.

- Yalnızca yeniden öğrenmeye değer hedefler kaydedilir: devam eden bir
  tarama, terfi etmiş bir strateji, ya da tükenmiş bir hedef. Hiç
  engellenmemiş siteler bedavaya yeniden kurulur, bu yüzden hiç yazılmazlar.
- Sürümler arasında grid değişirse (aday eklenir ya da yeniden sıralanırsa),
  eski girdiler zarifçe düşer — Bosphorus, yeniden numaralandırılmış
  kimliklere güvenmek yerine elindekini (öğrenilmiş bir TTL gibi) korur.
- **Bir ağın dosyası asla silinmez ya da başka biriyle birleştirilmez.**
  Aylarca ev, ofis ve telefon hotspot'u arasında dolaşın; her ağ, diğerlerine
  dokunulmadan tam olarak öğrendiğini korur.

### ISS tohum havuzu (`--isp NAME`, opt-in)

NetKey hafızası *ağ* bazındadır. `--isp NAME`, üstüne isteğe bağlı bir katman
ekler: aynı adı etiketlediğiniz her ağda işe yarayan stratejileri havuzlar ve
bunları — dikkatlice — aynı etiket altındaki **yeni** bir ağa, denenmemiş
grid'den önce sunar.

- **Türetilir, asla otoriter değildir.** Havuz dosyası, ağ bazlı
  profillerinizden yeniden inşa edilir; silmek yalnızca soğuk başlangıç
  demektir, hiçbir öğrenilmiş durum gerçekten kaybolmaz.
- **En zayıf tohum katmanıdır.** Aynı-ağ ipucundan farklı olarak, bir
  ISS-havuzu adayı ilk probe'u atlamaz ve terfi etmek için normal iki-başarı
  eşiğine ihtiyaç duyar.
- **Doğrulama gerekir.** Bir strateji ancak o etiket altında **en az iki
  farklı ağda** kendini kanıtladıysa ve sağlıklı bir genel başarı oranına
  sahipse sunulur.
- Etiket, ona ne isim vermeyi seçtiğinizdir — Bosphorus ISS'nizi asla kendi
  başına çıkarmaz. "Yanlış" etiketlemek en fazla bir israf denemeye mal olur.

### QUIC ve HTTP/3

Yukarıdaki her şey TCP üzerindeki TLS için geçerlidir. Ancak modern bir
tarayıcı bir siteye çoğu zaman **QUIC** üzerinden ulaşır — ve siteyi
engelleyen bir sansürcü genellikle orayı da engeller. Tarayıcı böylece
Bosphorus'un yardım edemeyeceği bir protokolde takılı kalır ve çalışan bir
TCP stratejisi çoktan öğrenilmiş olsa bile site açılmaz.

Bir QUIC el sıkışmasında oynanacak eşdeğer bir oyun yoktur: içindeki site
adı şifrelidir, yani bölünecek, gölgelenecek ya da kaydırılacak bir şey
yoktur. Bosphorus bunun yerine **QUIC denemesini reddeder**; bu da tarayıcıyı
TCP'ye — yani cevabını *bildiği* yola — düşürür.

Bunun kime uygulandığı ise işin bütün özüdür:

| `--quic` | Ne olur |
|---|---|
| `blocked` *(varsayılan)* | Yalnızca bir sansürcünün gerçekten bağlantı sıfırladığı yakalanan hedefler HTTP/3'ü kaybeder. Diğer her şey onu korur. |
| `all` | Makinedeki her HTTP/3 bağlantısı reddedilir — GoodbyeDPI'ın yaklaşımı. Öğrenme gerektirmez; QUIC'i her yerde kaybettirir (ayrı bir yalnızca-bırak WinDivert tanıtıcısı üzerinden). |
| `off` | QUIC'e hiç dokunulmaz. Engelli bir site HTTP/3 üzerinden açılmamaya devam edebilir. |

Varsayılanda bir hedef yalnızca TCP tarafında görülen **gerçek bir sıfırlama**
(`DpiReset` ya da `LateReset`) ile işaretlenir — sessizlik kanıt değildir,
çünkü sıradan paket kaybından ayırt edilemez. İşaretler yaklaşık on beş dakika
sonra kendiliğinden düşer, böylece sansürü kesen bir ağ hiçbir şey yeniden
başlatılmadan HTTP/3'ü geri kazanır; ayrıca ağ bazında tutulur ve diske hiç
yazılmazlar, çünkü bir CDN arkasında öğrenilen adres yakında bir başkasına
ait olur.

Buradaki birim alan adı değil adrestir, çünkü bir QUIC el sıkışması okunabilir
bir isim taşımaz. Dolayısıyla bir CDN adresini izinli sitelerle paylaşan
engelli bir site, o sitelere de HTTP/3'e mal olur — onlar TCP'ye düşer ve
çalışmaya devam eder, yalnızca QUIC'in hız avantajı olmadan.

### Canlı ağ değişimi

Wi-Fi'de dolaşmak, bir VPN'i açıp kapatmak ya da bir DHCP kirasını
yenilemek bir yeniden kontrolü tetikler. Kısa bir bekleme (debounce)
sonrasında Bosphorus NetKey'i yeniden hesaplar; değiştiyse, eski ağın
öğrenilen durumu kendi dosyasına boşaltılır, yeni ağın dosyası (varsa)
yüklenir ve eski bağlantı-takip durumu temizlenir — arada yeniden başlatma
yok, kesilen trafik yok. Eski ağın sansürcüsünün yakalanan davranışı da
onunla birlikte düşer.

## Atlatma araç kutusu

Bir **strateji**, tek bir `ClientHello`'ya uygulanan bir tariftir. Keşif
gridi tarafından karıştırılıp eşleştirilen şu parçalardan kurulur:

**Yem paket** — gerçek paketin yanında gönderilen, ara kutunun kabul edip
gerçek sunucunun attığı fazladan bir paket:

| Yöntem | Ne yapar |
|---|---|
| `WrongSeq` | Sıra numarası geçmişe kaydırılmış yem. |
| `WrongChecksum` | Bilerek bozulmuş TCP sağlama toplamına sahip yem. |
| `TtlLimited` | Düşük TTL'li yem; gerçek sunucuya varmadan önce süresi dolar. |
| `SeqPlusTtl` | `WrongSeq` + düşük TTL. |
| `ChecksumPlusTtl` | `WrongChecksum` + düşük TTL. |
| `OverlapDisorder` | Ayrı bir yem yok: gerçek handshake bölünüp sırası bozularak gönderilir, ikinci yarının önüne yalnızca "son alınan kazanır" bir sunucunun attığı çöp baytlar eklenir. Yalnızca isteğe bağlı. |

**Parçalama** — TCP yükünü bir veya daha fazla noktada böl: sabit bir bayt
konumunda, TLS kayıt başlığından hemen sonra, site adından hemen önce, ya da
site adının ortasında. Birden fazla noktada bölmek ikiden fazla parça
üretir; parçalar isteğe bağlı olarak ters sırayla gönderilebilir.

**Yem yük** — GoodbyeDPI'nin bire bir statik `ClientHello`'su, ya da bir ara
kutunun yeniden birleştirme tamponunu sınırının ötesine itmek için daha da
doldurulmuş "agresif" bir varyant.

**Yem için TTL politikası.** Bosphorus, elle sabitlediğiniz bir değeri;
gerçek sunucunun ölçülen atlama sayısından türetilen kaba bir otomatik
tahmini; ya da belirli bir siteden gelen bir DPI sıfırlaması gerçekten
gözlemlendiyse, onu gönderen cihaza olan *tam olarak ölçülmüş* mesafeyi
kullanabilir — bu, tıpkı bir sunucunun atlama sayısının `SYN`+`ACK`'inden
okunması gibi, doğrudan o sıfırlama paketinin kendi TTL'inden okunur. Bu
ölçüm, hiçbir yapılandırma gerekmeden ve yalnızca ölçüldüğü site için, kaba
tahminin yerini otomatik olarak alır.

**TLS dolgusu** — parçalamadan önce `ClientHello`'ya eklenen bir RFC 7685
dolgu uzantısı; kaydı, DPI'nin yeniden birleştirme mantığının ayırdığı sabit
tamponun ötesine büyütür.

**Gönderim sırası ve tekrarlar** — önce-yem-sonra-gerçek ya da tersi;
isteğe bağlı olarak yemi birden fazla kez gönder.

**Sunucu yığını farkındalığı.** `OverlapDisorder`, yalnızca aldığı çakışan
verinin *son* kopyasını tutan bir sunucuya karşı çalışır. Bosphorus, sunucu
yığınını `SYN`+`ACK`'inin TTL'inden okur ve bir Windows tarzı,
ilk-alınanı-kabul-eden sunucuya asla bir overlap adayı vermez.

## Keşif gridi

Varsayılan grid **166 stratejidir** ve en sık işe yarayan hamlelerin önce
denenmesi için sıralanmıştır:

| Aile | Adet | Neyden kurulur |
|---|---|---|
| Tekli bölme + yem | 142 | 7 bölme noktası × {ileri, ters} × 6 yem türü × {1, 2} tekrar, tekilleştirilmiş. |
| Çok parçalı yerel bölme | 12 | 3 seçilmiş kesim deseni × {ileri, ters} × {yem yok, wrong-seq yem}. |
| RFC 7685 dolgusu | 6 | 3 bölme noktası × {wrong-seq, wrong-checksum} yem, 512 baytlık dolgu. |
| "Agresif" yem | 6 | Daha büyük dolgulu yem × 3 bölme noktası × {wrong-seq, wrong-checksum}. |
| Overlap/disorder | +8 | Yalnızca isteğe bağlı (`--enable-overlap`) → toplam 174. 4 bölme noktası × 2 overlap boyutu. |

Derlemenizin gönderdiği tam gridi yazdırmak için
`bosphorus --engine --strategy list` çalıştırın.

## Proje yapısı

Cargo workspace'i beş crate'ten oluşur:

| Crate | Rolü |
|---|---|
| `bosphorus-core` | Ortak motor: paket ayrıştırma, bağlantı takibi, strateji üretimi, keşif ve ağ bazında profil saklama. |
| `bosphorus-divert` | Windows için WinDivert 2.2 etrafında ince ve güvenli bir sarmalayıcı. |
| `bosphorus-cli` | Windows `bosphorus.exe` uygulaması, WinDivert arka ucu, Windows Hizmeti ve CLI. |
| `bosphorus-linux` | Linux ağ kimliği ve rota takibi, NFQUEUE paket yakalama/karar mekanizması, işaretli raw-packet gönderimi ve checksum onarımı. |
| `bosphorus-linux-cli` | Linux `bosphorus` çalışma zamanı. NFQUEUE'yu ortak motora bağlar, profilleri saklar, rota değişikliklerini izler ve systemd ile çalışır. |

## Gereksinimler

### Windows

- **Windows x64.**
- WinDivert sürücüsünü açan komutlar için **Yönetici hakları** gerekir
  (`--engine`, `--selftest`, `--passthru`, `--observe` ve
  `service install`). `--check-filters`, `--discovery-demo`,
  `--mem-bench` ve `service status` gibi tanılama komutları yükseltme
  gerektirmez.
- **WinDivert 2.2.2 sürücüsü yüklenebilmelidir.** HVCI/Bellek Bütünlüğü,
  Smart App Control veya WDAC politikası, imzasız kabul ettiği sürücüyü
  engelleyebilir. Hizmet yükleyicisi, kaydetmeden önce sürücünün
  yüklenebildiğini kontrol eder.
- **Korumalı bir kurulum yolu.** `service install`, `bosphorus.exe`,
  `WinDivert.dll` ve `WinDivert64.sys` dosyalarını `%ProgramFiles%\Bosphorus`
  altına kopyalar (isteğe bağlı `--install-dir` de Program Files altında
  olmalıdır) ve hedef ACL'sini doğrular. Bu klasörü sonradan taşımak veya
  değiştirmek hizmeti bozabilir.
- Kaynaktan derlemek için `x86_64-pc-windows-msvc` hedefli **Rust stable**
  gerekir.

### Linux (deneysel)

- **Linux x86_64** ve Netfilter NFQUEUE (`nfnetlink_queue`) ile nftables
  (`nf_tables`) desteği olan bir çekirdek.
- Paketli kurulum için **systemd, nftables ve dağıtımın paket yöneticisi**.
- NFQUEUE soketini açmak ve raw socket kullanmak için root yetkisi veya
  gerekli yetenekler (`CAP_NET_ADMIN` ve `CAP_NET_RAW`).
- Linux desteği henüz üretim kullanımı için hazır kabul edilmez. Güncel
  sınırlamalar için [Linux destek notlarına](docs/linux-support.md) bakın.
## Kaynaktan derleme

> **Windows makineniz yok mu?** `main` dalına yapılan push'lar, pull
> request'ler ve [build iş akışının](.github/workflows/build.yml) manuel
> çalıştırmaları Windows ikili dosyasını GitHub Actions üzerinde derler.
> Çıktıyı ilgili çalışmanın **Summary** sayfasından indirebilirsiniz.
> Belirli bir sürüm oluşturmak için [build alma](#build-almak) bölümüne bakın.

1. **WinDivert 2.2.2 dosyalarını edinin.** Resmî
   [WinDivert v2.2.2 sürümünden](https://github.com/basil00/WinDivert/releases/tag/v2.2.2)
   `WinDivert-2.2.2-A.zip` dosyasını indirin ve şu dosyalar oluşacak şekilde
   açın:

   ```
   assets/WinDivert-2.2.2-A/x64/WinDivert.dll
   assets/WinDivert-2.2.2-A/x64/WinDivert64.sys
   assets/WinDivert-2.2.2-A/x64/WinDivert.lib
   ```

   `assets/` Git tarafından yok sayılır. `.cargo/config.toml`, 
   `WINDIVERT_PATH` değişkenini workspace köküne göre bu dizine yönlendirir.

2. **Windows üzerinde derleyin ve test edin.**

   ```powershell
   cargo build --release
   cargo build --profile release-dist
   cargo test
   ```

### Linux çalışma zamanını derleme

Linux üzerinde WinDivert dosyalarına ihtiyaç yoktur. Rust stable aracını
kurduktan sonra şu komutları çalıştırın:

```bash
cargo fmt --all --check
cargo test -p bosphorus-core -p bosphorus-linux -p bosphorus-linux-cli --features linux-runtime --locked
cargo clippy -p bosphorus-core -p bosphorus-linux -p bosphorus-linux-cli --features linux-runtime --all-targets --locked -- -D warnings
cargo build -p bosphorus-linux-cli --features linux-runtime --release --locked
```

Çalıştırılabilir dosya `target/release/bosphorus` konumunda oluşturulur.
Linux çalışma zamanı, ilgili yerel trafiğin NFQUEUE'ya yönlendirilmesi için
nftables kurallarına ihtiyaç duyar. Paketle gelen systemd hizmeti, kendisine
ait kuralları yönetir.
## Build almak

Sürümler, [manual build iş akışında](.github/workflows/manual-build.yml)
crate başına belirlenir. **Run workflow** seçeneğine basın, yalnızca
değiştirdiğiniz crate'lerin sürümünü girin; diğer alanları boş bırakın.

| Crate | Nedir? | Ne zaman artırılır? |
|---|---|---|
| `bosphorus-core` | Ortak paket işleme ve keşif motoru. | Tespit, keşif veya atlatma davranışı değiştiğinde. |
| `bosphorus-divert` | Windows WinDivert arka ucu. | Windows yakalama/enjeksiyon katmanı değiştiğinde. |
| `bosphorus-cli` | Windows uygulaması. Windows release'inin sürümünü belirler. | Windows CLI veya hizmet davranışı değiştiğinde. |
| `bosphorus-linux` | Linux ağ ve NFQUEUE arka ucu. | Linux paket yakalama, verdict, rota veya yeniden enjeksiyon davranışı değiştiğinde. |
| `bosphorus-linux-cli` | Linux çalışma zamanı ve CLI. | Linux çalışma zamanı, hizmet veya komut davranışı değiştiğinde. |

İş akışında `bosphorus-linux` ve `bosphorus-linux-cli` için ayrı sürüm
alanları bulunur. Boş bırakılan alanlar mevcut sürümü korur. `test` modu,
Windows ve Linux çıktıları oluşturur ancak commit veya tag oluşturmaz.
`release` modu sürüm değişikliklerini commit'ler, Windows release'ini
`bosphorus-cli` sürümüyle etiketler ve hem Windows hem Linux çalışma zamanı
çıktılarını GitHub Release'e ekler.

Linux dağıtım paketleri, `linux-vX.Y.Z` etiketi gönderildiğinde ayrı
[Linux packages iş akışı](.github/workflows/linux-packages.yml) tarafından
yayınlanır. İş akışı x86_64 için Arch tabanlı, Debian tabanlı ve RPM tabanlı
dağıtımların paketlerini ve taşınabilir bir tar arşivini üretir. Manuel
çalıştırma test paketlerini workflow artifact olarak yükler.

Sürümler yalnızca ileri gider; iş akışları crate manifestinde kayıtlı mevcut
sürümden daha düşük bir sürümü reddeder.

## Linux kurulumu

**Deneysel destek**

Linux desteği şu anda deneysel durumdadır ve x86_64 sistemleri hedefler.
Kurulumdan önce aynı trafiği yakalayan başka paket müdahale araçlarını
geçici olarak durdurun. Bosphorus yalnızca kendisine ait
`inet bosphorus` nftables tablosunu yönetir; diğer nftables tablolarını veya
kurallarını temizlemez.

### Paketi indirme

Dağıtımınıza uygun Linux paketini
[Bosphorus Releases](https://github.com/Dark-Hunter-TR/Bosphorus/releases)
sayfasından indirin. Bir sürüm yayınlanmadan son dalı denemek için
[Linux packages iş akışındaki](.github/workflows/linux-packages.yml)
başarılı çalışmanın artifact çıktısını kullanabilirsiniz.

### Kurulum

**Arch Linux, CachyOS ve EndeavourOS**

```bash
sudo pacman -U ./bosphorus-*.pkg.tar.zst
```

**Debian, Ubuntu ve Linux Mint**

```bash
sudo apt install ./bosphorus_*_amd64.deb
```

**Fedora ve uyumlu RPM dağıtımları**

```bash
sudo dnf install ./bosphorus-*.rpm
```

### Hizmeti başlatma

Paket; çalıştırılabilir dosyayı, systemd birimini, nftables kurallarını ve
güvenlik duvarı yardımcı aracını yükler. Hizmeti etkinleştirip başlatın:

```bash
sudo systemctl enable --now bosphorus
```

Durumu, günlükleri ve sürümü kontrol edin:

```bash
systemctl status bosphorus
journalctl -u bosphorus -b
bosphorus --version
```

Hizmet, çalışma zamanını başlatmadan önce kendisine ait nftables tablosunu
yükler ve durdurulduğunda bu tabloyu kaldırır. Bosphorus'a ait olduğunu
belirten sahiplik işareti bulunmayan mevcut bir tabloyu değiştirmeyi reddeder.
Kurulum veya kaldırma sırasında güvenlik duvarınızı elle temizlemeyin.

### Durdurma ve kaldırma

Paketi kaldırmadan önce hizmeti durdurup devre dışı bırakın:

```bash
sudo systemctl disable --now bosphorus
```

Ardından dağıtımınızın paket yöneticisiyle kaldırın:

```bash
# Arch Linux, CachyOS, EndeavourOS
sudo pacman -Rns bosphorus

# Debian, Ubuntu, Linux Mint
sudo apt remove bosphorus

# Fedora
sudo dnf remove bosphorus
```

### Bilinen sınırlamalar

Linux paket yolu ve çalışma zamanı hâlâ doğrulama aşamasındadır. Network
namespace entegrasyon testleri, güvenlik duvarı geri alma testleri, checksum
offload ve diğer uç durum kontrolleri tamamlanmamıştır. Bu nedenle Linux
sürümünü üretime hazır kabul etmeyin. Ayrıntılar için
[docs/linux-support.md](docs/linux-support.md) dosyasına bakın.

## Komut satırı kullanımı

```
bosphorus <komut> [seçenekler]
```

**`--engine [--secs N] [--strategy S] [--enable-overlap] [--quic P] [--profile-dir DIR] [--isp NAME]`**
*Yönetici gerektirir.* Motoru çalıştırır. `--strategy` yoksa bu, ağ bazında
kalıcılık ve canlı ağ-değişimi işleme ile tam otomatik keşiftir.
`--strategy` ile bunun yerine tek bir sabit strateji zorlanır (hiçbir ağa
bağlı değil, kaydedilmez). `--secs N`, N saniye sonra otomatik durur —
aksi hâlde `Ctrl+C` ile durdurun. `--profile-dir`, profillerin nereden
okunup nereye yazılacağını geçersiz kılar. `--isp NAME`,
[ISS tohum havuzuna](#iss-tohum-havuzu---isp-name-opt-in) opt-in yapar.
`--quic off|blocked|all` ise [QUIC politikasını](#quic-ve-http3) seçer
(varsayılan `blocked`).

**`--check-filters`**
*Yükseltme gerekmez.* WinDivert filtre dizgelerini kurar ve sözdizimlerini
kontrol eder.

**`--discovery-demo [--fresh]`**
*Yükseltme gerekmez.* Keşif döngüsünün çalıştığının ve ilerlemesinin süreç
yeniden başlatmalarına dayandığının sürücüsüz bir kanıtı. `--fresh` önce
demo profilini siler.

**`--mem-bench [N]`**
*Yükseltme gerekmez.* Motoru `N` sentetik hedefle (varsayılan 2000) sürer ve
bellek ayak izini yazdırır.

**`--observe [--secs N]`**
*Yönetici gerektirir.* Yalnızca analiz — tüm TCP ve UDP trafiğini dinler,
hiçbir şeyi değiştirmez ve hedef başına bir özet tablo yazdırır. Bir
uygulamanın gerçekte neye bağlandığını görmek için kullanışlıdır.

**`--passthru [--secs N]`**
*Yönetici gerektirir.* Her `:443` TCP paketini yakalar, günlükler ve
değiştirmeden yeniden enjekte eder — yakalama ve yeniden enjeksiyonun
interneti bozmadığını kanıtlayan bir duman testi.

**`--selftest`**
*Yönetici gerektirir.* WinDivert doğrulama düzeneği: yeni-akış işlemeyi,
`ClientHello` boyutlarını, sağlama toplamı işlemeyi ve sürücünün yüklendiğini
kontrol eder.

**`--selftest-m7`**
*Yönetici gerektirir.* Overlap/disorder tekniği için fizibilite probları.

**`service <install|uninstall|run|status>`**
*Yükseltme alt komuta bağlıdır* — bkz.
[Windows Hizmeti olarak çalıştırma](#windows-hizmeti-olarak-çalıştırma).

**Dil.** Bu README birkaç dile çevrilmiştir, ama *programın kendi* mesajları
— `--engine` yolunda ve hizmet komutlarında — şu an yalnızca İngilizce ve
Türkçe olarak gönderilir: varsayılan olarak İngilizce, Windows arayüz diliniz
Türkçeyse Türkçe. Her iki durumda da `--lang en|tr` ya da `BOSPHORUS_LANG`
ortam değişkeni ile geçersiz kılın. Geliştirici günlük çıktısı ve tanılama
alt komutları her zaman İngilizce kalır.

**Çıktı uyumluluğu.** İnsan tarafından okunan konsol metinleri sürümler
arasında değişebilir; betikler yalnızca çıkış kodlarına, `--version` satırına
ve hizmet durumu satırındaki ham hizmet durumu belirtecine (`Running` vb.)
güvenmelidir.

**Windows PowerShell 5 kodlaması.** Bosphorus çıktısını Windows PowerShell 5
üzerinden boru hattına aktarırken Türkçe karakterlerin eski konsol kod
sayfasıyla çözülmemesi için önce `[Console]::OutputEncoding` değerini UTF-8
yapın (örneğin `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()`).

**Günlük ayrıntısı.** `RUST_LOG` ortam değişkenini ayarlayın, örn.
`RUST_LOG=bosphorus::discovery=info,bosphorus::strategy=info`.
`bosphorus::mem=debug`, periyodik bir bellek-ayak-izi özetini açar.

### `--strategy` dilbilgisi

```
--strategy list                       varsayılan gridi satır satır yazdır
--strategy grid:<i>                    <i> numaralı grid girdisini çalıştır
--strategy overlap:<seqovl>/<anchor>   zorlanmış overlap/disorder
--strategy <frag>[/<desync>]           elle bir strateji kur
```

- `<frag>` = tek bir bölme noktası, çok parçalı bölme için virgülle ayrılmış
  bir liste, ya da `none`. Bir bölme noktası bir bayt konumu, `sni`,
  `sni-mid` ya da `tls`'tir.
- `<desync>` = `wrongseq` (varsayılan), `wrongsum`, `ttl:<değer>`, ya da
  `none`.
- Herhangi bir biçime `+pad:<n>` ekleyerek `n` baytlık bir TLS dolgusu
  zorlayın.

Örnekler:

```powershell
bosphorus --engine --strategy sni                 # site adından hemen önce böl
bosphorus --engine --strategy tls,sni             # üçe bölme
bosphorus --engine --strategy 2/wrongsum          # konum 2'de böl, bozuk-sağlama yemi
bosphorus --engine --strategy sni-mid/ttl:6       # site adının içinde böl, TTL-6 yemi
bosphorus --engine --strategy grid:0              # ilk grid girdisi neyse
```

## Windows Hizmeti olarak çalıştırma

```powershell
# Kurulum: "Bosphorus" hizmetini oluşturur ve başlatır (LocalSystem,
# otomatik başlangıç, hata sonrası yeniden başlatma). Önce sürücünün
# yüklendiğini kontrol eder.
bosphorus service install [--lang en|tr] [--enable-overlap] [--quic P]
                          [--profile-dir <yol>] [--install-dir <yol>]
                          [--start auto|demand] [--force]

bosphorus service status                # yükseltme gerekmez
bosphorus service uninstall [--purge]   # --purge kaydedilmiş veriyi de siler
bosphorus service run                   # yalnızca SCM giriş noktası, etkileşimli kullanım için değil
```

- Kurulum programı varsayılan olarak `bosphorus.exe`, `WinDivert.dll` ve
  `WinDivert64.sys` dosyalarını `%ProgramFiles%\Bosphorus` altına kopyalar ve
  hizmeti bu korumalı kopyadan kaydeder. `--install-dir` yalnızca Program Files
  altındaki başka bir korumalı dizin için kabul edilir; sembolik bağlantılar,
  junction bağlantıları, yeniden ayrıştırma noktaları ve yazılabilir ACL'ler
  reddedilir.
- `Bosphorus` hizmeti zaten varsa, yönetici olarak çalıştırılan
  `service install` hizmeti durdurur, `WinDivert` sürücü kaydını sıfırlar
  (sürücü korumalı `WinDivert64.sys` dosyasından yeniden oluşturulur), mevcut
  hizmet bağımsız değişkenlerini ve yapılandırmasını korur, kurulu ikilileri
  değiştirir ve hizmeti yeniden başlatır. Kullanıcı tarafından yazılabilir bir
  yoldan çalışan mevcut hizmet de aynı yolla `%ProgramFiles%\Bosphorus`
  altına taşınır. Başarısızlıkta önceki ikililer ve hizmet yapılandırması geri
  yüklenir; hizmet önceden çalışıyorsa eski hizmet yeniden başlatılır.
- Başka bir süreç WinDivert kullanıyorsa ve sürücü kaydının sıfırlanmasını
  engelliyorsa, kurulum işlem raporunda bir uyarıyla devam eder ve kurulum
  sonrası sürücü yolu denetimi korumalı kurulum konumu dışındaki her sürücü
  yolunu işaretler.
- Kurulum programı, hizmetin ve sürücünün gerçekten geldiğini doğrulayan
  kısa bir PowerShell komut bloğu yazdırır — bir kez çalıştırmaya değer,
  çünkü boot zamanı bir sürücü engeli aksi hâlde sessizdir.
- Hizmet, `--strategy`'siz `--engine` ile aynı otomatik keşif motorunu, kendi
  ağ bazlı profil deposu ve günlük klasörüyle çalıştırır. Yaşam döngüsü
  olayları ayrıca Windows Application olay günlüğüne `Bosphorus` sağlayıcı
  adıyla yazılır.

### Geliştirici yükseltme döngüsü

Kurmak istediğiniz derlemenin yanında WinDivert dosyalarını bulundurun, ardından
yeni ikiliyi yönetici olarak açılmış bir PowerShell'de çalıştırın:

```powershell
cargo build --profile release-dist
.\target\release-dist\bosphorus.exe service install --lang tr
.\target\release-dist\bosphorus.exe service status
```

Hizmet zaten `%ProgramFiles%\Bosphorus` altından çalışıyorsa, `service install`
hizmeti durdurur, sürücü kaydını sıfırlar, korumalı dizindeki dosyaları
yedekleyip değiştirir, kayıtlı hizmet bağımsız değişkenlerini korur ve yeni
ikiliyi korumalı yoldan başlatır. Başlatma başarısız olursa önceki dosyalar ve
hizmet yapılandırması otomatik olarak geri yüklenir. Atlatma, ilk durdurmadan
yeniden başlatılan hizmet `Çalışıyor` bildirene kadar devre dışıdır (yerel
diskte genellikle birkaç saniye). Hizmet çalışırken `%ProgramFiles%\Bosphorus`
klasörünün üzerine elle yazmayın.

## Dosyalar, klasörler ve günlükler

| Yol | Nedir |
|---|---|
| `assets/WinDivert-2.2.2-A/x64/` | Derleme sırasında sağladığınız WinDivert dosyaları. |
| `%LOCALAPPDATA%\Bosphorus\profiles\*.json` | Etkileşimli bir `--engine` çalışması için öğrenilen profiller, ağ başına bir dosya. |
| `%ProgramData%\Bosphorus\profiles\*.json` | Aynısı, hizmet için (`SYSTEM` `%LOCALAPPDATA%` kullanamaz). |
| `%ProgramData%\Bosphorus\logs\` | Döngüsel hizmet günlük dosyaları. |
| Olay Görüntüleyici → Windows Günlükleri → Application, `Bosphorus` sağlayıcısı | Hizmet başlatma/durdurma ve sürücü hatası kırıntıları. |

**Hangi depo kullanılır?** `--profile-dir` verirseniz her zaman kazanır.
Aksi hâlde, etkileşimli bir `--engine` çalışması, hizmet kuruluysa ve mevcut
ağınız için zaten bir profili varsa hizmetin deposunu paylaşır — böylece
ikisi aynı ağı iki kez öğrenmez — yoksa kendi kullanıcıya özel deposuna
düşer. Hizmeti ve uzun bir etkileşimli oturumu aynı depoya aynı anda
çalıştırmak güvenlidir (yazmalar atomiktir) ama birbirlerinin adımsal
öğrenmesini ezebilirler, çünkü profil bir önbellek, kalıcı bir kayıt değil.

Çalışan bir örneği PowerShell'den inceleyin:

```powershell
Get-Service Bosphorus
Get-WinEvent -ProviderName Bosphorus
Get-ChildItem "$env:ProgramData\Bosphorus\profiles\*.json" | Select Name, LastWriteTime
```

## Güvenlik ve tasarım kararları

- **İnternet çalışmaya devam etmeli.** Yeni bir siteye ilk bağlantı
  değiştirilmeden geçirilir. IP olmayan ve TCP olmayan trafik asla
  incelenmez. Okunabilir bir site adı olmayan bir `ClientHello` asla
  değiştirilmez. `--passthru`, yakalama-ve-yeniden-enjeksiyonun şeffaf
  olduğunun sürekli bir kanıtı olarak vardır.
- **En riskli teknik isteğe bağlıdır.** `OverlapDisorder`, yanlış tür bir
  sunucuya karşı handshake'i tıkayabilir; bu yüzden otomatik keşif,
  `--enable-overlap` vermedikçe onu asla denemez — verseniz bile Windows
  tarzı sunuculardan uzak tutulur.
- **Temiz kapanış yük taşır.** Hizmetin durdurma işleyicisi, son profil
  kaydı ve sürücü temizliği hepsi Rust'ın unwind yolunda çalışır; bu yüzden
  yayın derlemesi `"abort"` yerine `panic = "unwind"`'i korur. Her paket de
  bir panik korumasının içinde işlenir; bozuk tek bir paket süreci
  düşürmek yerine bir günlük satırına düşer.
- **Üçüncü taraf baytları öyle işaretlenir.** WinDivert filtre parçaları ve
  statik yem `ClientHello`, GoodbyeDPI'dan bayt bayt kopyalanmıştır ve
  bilerek öyle tutulur.
- **Yükseltme, kopyaladığını doğrular ve hizmet WinDivert'i tam yolla
  yükler.** UAC'den önce başlatıcı, çalışan `bosphorus.exe` ile yanındaki
  `WinDivert.dll` / `WinDivert64.sys` dosyalarının SHA-256 özetini alır;
  yükseltilmiş alt süreç tam bu baytları okuyup özetleri yeniden doğrular ve
  ancak ondan sonra korumalı kopyaları yazar. Exe'nin kendisi UAC istemiyle
  (yolu ve yayıncısı) güvenilir; çünkü onu değiştirebilen yerel bir saldırgan
  özetleri de değiştirebilir. Yükseltilmiş süreç `WinDivert.dll` dosyasını
  yalnızca doğrulanmış korumalı kopyadan tam yolla yükler, varsayılan DLL
  arama sırasını kullanmaz.
- **Uzun süreli kullanım için sınırlı bellek.** Boşta duran hedefler
  tahliye edilir, sabit bir üst sınır aynı anda kaç tanesinin izlendiğini
  sınırlar ve periyodik bir özet günlerce süren bir çalışmada ayak izini
  izlemenizi sağlar.

## Sınırlamalar ve kapsam dışı

- **Windows ve Linux çalışma zamanları** TCP üzerinden TLS trafiğini **her portta** işler: filtre yalnızca TLS handshake/record baytları ile bağlantı sinyallerini seçer, böylece özel portlardaki TLS servisleri de keşfedilir. Düz HTTP işlenmez. QUIC/HTTP-3 yakalama kapsamı yapılandırılmış TLS portlarını (varsayılan 443, 2053, 2083, 2087, 2096, 8443) kullanır. IPv4 ve IPv6 birlikte desteklenir; IPv4/IPv6 parçaları yeniden birleştirilmez ve dokunulmadan geçirilir.
- **Linux çalışma zamanı deneysel durumdadır** ve henüz doğrulanmamış, daha sınırlı bir paket işleme yoluna sahiptir. Ayrıntılar için [Linux destek notlarına](docs/linux-support.md) bakın.
- **QUIC/HTTP-3 atlatılmaz, reddedilir.** Bosphorus engelli bir siteyi TCP'ye
  geri düşürebilir ([QUIC politikası](#quic-ve-http3)) — orada bir stratejisi
  vardır — ama QUIC'in kendisi için bir atlatma stratejisi yoktur, çünkü QUIC
  el sıkışmasındaki isim şifrelidir ve bölünecek ya da gölgelenecek bir şey
  kalmaz.
- **DNS**: Windows çalışma zamanı `--dns auto` (varsayılan) ile UDP/53
  A/AAAA yanıtlarını güvenilir DoH kaynaklarıyla (IP-literal uç noktalar,
  sertifika doğrulamalı) karşılaştırır; zehirli/sinkhole yanıtları düzeltir,
  öğrendiği sinkhole IP'lerini izler ve başarısız DoH sorgularında trafiği
  olduğu gibi geçirir. `--dns off` DNS'e dokunmaz. Özel DNS sunucusu
  yönlendirmesi ve Linux çalışma zamanında güvenilir DoH sağlayıcısı henüz
  bağlı değildir.
- **IP katmanı parçalama** değerlendirildi ve bilinçli olarak rafa
  kaldırıldı (karadelik riski yüksek ve desteklenen platformlarda henüz doğrulanmadı).
- **Domain fronting** kapsam dışıdır — yalnızca paket manipülasyonunun tek
  başına sağlayamayacağı istemci uygulama iş birliği gerektirir.
- **Şifreli Client Hello (ECH)** bağlantıları okunabilir bir site adı
  taşımaz, bu yüzden keşfin anahtaralayacağı bir şey yoktur; doğrudan
  geçirilirler.

## Teşekkürler ve atıf

- ValdikSS tarafından **[GoodbyeDPI](https://github.com/ValdikSS/GoodbyeDPI)** —
  WinDivert filtre parçaları ve statik yem `ClientHello` bire bir kullanılır;
  yem-paket teknikleri buradan modellenmiştir.
- bol-van tarafından **[zapret](https://github.com/bol-van/zapret)** —
  overlap/disorder tekniği ve otomatik-TTL sezgisel biçimi.
- basil00 tarafından **[WinDivert](https://github.com/basil00/WinDivert)** —
  paket yakalama/enjeksiyon sürücüsü, kendi lisansı altında ayrıca
  paketlenir.
- FFI bağlamaları için `windivert-sys` crate'i.

## Lisans

**Apache-2.0** lisanslıdır (`LICENSE` dosyasına ve `Cargo.toml` bildirimine
bakın). WinDivert kendi şartları altında dağıtılır — bkz.
`assets/WinDivert-2.2.2-A/LICENSE`.
