# QR Güvenlik

QR kodlarını açmadan önce inceleyen Android uygulaması. Kamera ve görselden QR okuma, manuel veri inceleme, çevrimdışı risk göstergeleri ve kullanıcı onaylı HTTP(S) bağlantısı açma.

Analiz sezgiseldir; düşük risk sonucu bir sitenin güvenilirliğini garanti etmez. Çevrimdışı analiz varsayılandır. v1.3'te kullanıcı tarafından açıkça onaylanan çevrimiçi analiz Cloudflare DNS filtresi ve IANA/RDAP kayıt servislerini sorgular; isteğe bağlı TLS el sıkışması doğrudan hedefin genel IP adresine 443 portundan yapılır. Hedef web sayfası ve tam QR/URL sorgu servislerine gönderilmez. Olumlu sonuç güvenlik garantisi değildir; başarısız kontroller belirsiz olarak gösterilir.

v1.2: Başlığa dokunarak aktif analizi sıfırlama, yerel son 500 analiz raporu, risk filtreleme, Excel (.xlsx) ve PDF dışa aktarım. Rapor geçmişi ham QR içeriği, görsel veya URL sorgularını saklamaz. Gösterge puanı güvenlik olasılığı değildir. Yüksek riskli bağlantılar uygulama içinden açılmaz.

APK: GitHub Actions > Android APK > Artifacts. İlk yapı debug imzalı test paketidir.
