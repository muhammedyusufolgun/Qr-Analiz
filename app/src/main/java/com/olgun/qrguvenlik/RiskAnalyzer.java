package com.olgun.qrguvenlik;

import java.net.URI;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class RiskAnalyzer {
    private static final Set<String> SHORTENERS = new java.util.HashSet<>(java.util.Arrays.asList("bit.ly","t.co","tinyurl.com","goo.gl","ow.ly","is.gd","cutt.ly","rebrand.ly","buff.ly","shorturl.at"));
    public static final class Result {
        public String type = "Metin";
        public String host = "";
        public String safeUrl = null;
        public final List<String> findings = new ArrayList<>();
        public int risk = 0;
        void warn(int level, String message) { risk = Math.max(risk, level); findings.add(message); }
        public String label() {
            return risk == 2 ? "Yüksek risk göstergesi" : risk == 1 ? "Dikkat gerekli" : "Belirgin risk göstergesi yok";
        }
    }

    public static Result analyze(String raw) {
        Result r = new Result();
        if (raw == null || raw.trim().isEmpty()) { r.warn(1,"İçerik boş."); return r; }
        String s = raw.trim();
        String lower = s.toLowerCase(Locale.ROOT);
        boolean invisible = raw.codePoints().anyMatch(c -> Character.isISOControl(c) || Character.getType(c) == Character.FORMAT);
        if (invisible) r.warn(1,"İçerikte kontrol veya görünmez biçimlendirme karakterleri var.");
        if (lower.startsWith("wifi:")) { r.type="Wi-Fi"; r.warn(1,"Ağ adı ve parola içerebilir; güvenmediğiniz ağa bağlanmayın."); return r; }
        if (lower.startsWith("begin:vcard") || lower.startsWith("mecard:")) { r.type="Kişi kartı"; r.warn(1,"Kişisel bilgiler içerebilir; otomatik olarak kaydedilmez."); return r; }
        if (lower.startsWith("mailto:") || lower.startsWith("matmsg:")) { r.type="E-posta"; r.warn(1,"Adres ve mesaj içeriğini doğrulayın. E-posta gönderilmez."); return r; }
        if (lower.startsWith("sms:") || lower.startsWith("smsto:") || lower.startsWith("mms:")) { r.type="SMS"; r.warn(1,"Numarayı ve olası ücretleri doğrulayın. Mesaj gönderilmez."); return r; }
        if (lower.startsWith("tel:")) { r.type="Telefon"; r.warn(1,"Numarayı doğrulayın; arama yapılmaz."); return r; }
        if (lower.startsWith("geo:")) { r.type="Konum"; r.warn(1,"Konum verisini doğrulayın; harita açılmaz."); return r; }
        if (lower.startsWith("bitcoin:") || lower.startsWith("ethereum:") || lower.startsWith("upi:") || lower.startsWith("payto:") || lower.startsWith("lightning:") || lower.startsWith("000201")) {
            r.type="Ödeme"; r.warn(2,"Finansal işlem içeriği olabilir. Alıcıyı ve tutarı bağımsız olarak doğrulayın."); return r;
        }
        if (lower.startsWith("http:") || lower.startsWith("https:")) {
            r.type="İnternet bağlantısı";
            try {
                URI uri = new URI(s);
                String host = uri.getHost();
                if (host == null || host.isEmpty() || uri.getRawAuthority() == null || !uri.isAbsolute() || s.indexOf('\\') >= 0) {
                    r.warn(2,"Adres geçerli ve açık bir alan adı içermiyor. Otomatik açma engellendi."); return r;
                }
                r.host=host.toLowerCase(Locale.ROOT);
                String normalizedHost=r.host.endsWith(".") ? r.host.substring(0,r.host.length()-1) : r.host;
                if (uri.getRawUserInfo()!=null) r.warn(2,"Adres, gerçek hedefi gizleyebilecek kullanıcı bilgisi (@) içeriyor.");
                if (!"https".equalsIgnoreCase(uri.getScheme())) r.warn(2,"HTTP bağlantısı şifrelenmemiş olabilir.");
                if (r.host.startsWith("[") || r.host.matches("[0-9.]+")) r.warn(1,"Alan adı yerine doğrudan IP veya sayısal adres kullanılıyor.");
                if (normalizedHost.contains("xn--")) r.warn(1,"Uluslararasılaştırılmış alan adı (Punycode); görsel taklit riskine karşı doğrulayın.");
                if (SHORTENERS.contains(normalizedHost)) r.warn(1,"Kısaltılmış bağlantı; gerçek hedef çevrimdışı belirlenemez.");
                if (uri.getPort()!=-1 && uri.getPort()!=80 && uri.getPort()!=443) r.warn(1,"Standart dışı bağlantı noktası kullanılıyor.");
                String path=uri.getPath()==null?"":uri.getPath().toLowerCase(Locale.ROOT);
                if (path.matches(".*\\.(apk|exe|msi|bat|cmd|scr|jar|ps1|zip|rar|7z|dmg|iso)(/.*)?$")) r.warn(2,"Dosya indirme veya çalıştırılabilir içerik bağlantısı olabilir.");
                String query=uri.getQuery()==null?"":uri.getQuery().toLowerCase(Locale.ROOT);
                if (query.matches(".*(^|[&?])(redirect|redirect_uri|next|return|url|continue|target|dest)=.*") || query.contains("http://") || query.contains("https://")) r.warn(1,"Adres yönlendirme parametresi içerebilir.");
                if (s.length()>300) r.warn(1,"Uzun adres, gerçek hedefin okunmasını zorlaştırabilir.");
                if (normalizedHost.split("\\.").length>4) r.warn(1,"Çok sayıda alt alan adı var. Gerçek alan adını dikkatle inceleyin.");
                if (path.matches(".*(login|signin|verify|password|odeme|dogrula|giris|payment).*")) r.warn(1,"Oturum açma, doğrulama veya ödeme ifadesi içeriyor; kimlik bilgisi girmeden önce doğrulayın.");
                if (uri.getRawUserInfo()==null && !invisible) r.safeUrl=uri.toASCIIString();
            } catch (Exception e) { r.warn(2,"URL biçimi geçersiz. Bağlantı açılmaz."); }
            if (r.findings.isEmpty()) r.findings.add("Yapısal kontrollerde belirgin gösterge bulunmadı; hedefin güvenilirliği doğrulanmadı.");
            return r;
        }
        if (s.matches("(?is)^[a-z][a-z0-9+.-]*:.*")) {
            r.type="Özel protokol / uygulama bağlantısı";
            r.warn(2,"Bu protokol otomatik olarak çalıştırılmaz.");
            return r;
        }
        if (lower.startsWith("www.") || lower.startsWith("//")) {
            r.type="Olası bağlantı";
            r.warn(1,"Açık HTTP(S) protokolü yok; bağlantı otomatik açılmaz.");
            return r;
        }
        if (r.findings.isEmpty()) r.findings.add("Metin içeriği; herhangi bir işlem otomatik uygulanmaz.");
        return r;
    }
}
