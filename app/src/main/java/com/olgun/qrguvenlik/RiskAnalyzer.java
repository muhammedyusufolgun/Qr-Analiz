package com.olgun.qrguvenlik;
import java.net.URI;
import java.net.IDN;
import java.util.*;

public final class RiskAnalyzer {
    private static final Set<String> SHORTENERS=new HashSet<>(Arrays.asList("bit.ly","t.co","tinyurl.com","goo.gl","ow.ly","is.gd","cutt.ly","rebrand.ly","buff.ly","shorturl.at","rb.gy","s.id","t.ly","lnkd.in","tiny.cc","v.gd","soo.gd"));
    private static final String[][] BRANDS={{"paypal","paypal.com"},{"microsoft","microsoft.com"},{"google","google.com"},{"apple","apple.com"},{"whatsapp","whatsapp.com"},{"instagram","instagram.com"},{"netflix","netflix.com"},{"amazon","amazon.com"},{"trendyol","trendyol.com"},{"ziraatbank","ziraatbank.com.tr"},{"isbank","isbank.com.tr"},{"akbank","akbank.com"},{"garanti","garantibbva.com.tr"},{"e-devlet","turkiye.gov.tr"},{"turkiye.gov.tr","turkiye.gov.tr"}};
    public static final class Result {
        public String type="Metin",host="",safeUrl=null;
        public final List<String> findings=new ArrayList<>(), recommendations=new ArrayList<>();
        public int risk=0, score=0;
        public final Map<String,String> details=new LinkedHashMap<>();
        public int serious=0, caution=0;
        void detail(String key,String value){details.put(key,value);}
        public String decision(){return risk==2?"Açmayın / işlemi uygulamayın":risk==1?"Bağımsız doğrulama gerekli":"Belirgin risk yok; kaynağı yine de doğrulayın";}
        void warn(int level,String message,String recommendation) {
            if(level==2)serious++;else if(level==1)caution++;
            risk=Math.max(risk,level);
            score=Math.min(100,score+(level==2?70:25));
            if(score>=70) risk=2;
            findings.add(message);
            advise(recommendation);
        }
        void advise(String message) { if(!recommendations.contains(message)) recommendations.add(message); }
        public String label() { return risk==2?"Yüksek risk göstergesi":risk==1?"Dikkat gerekli":"Belirgin risk göstergesi yok"; }
    }
    private static boolean domain(String host,String domain) { return host.equals(domain)||host.endsWith("."+domain); }
    private static boolean any(String s,String... tokens){for(String t:tokens)if(s.contains(t))return true;return false;}
    private static boolean localHost(String h) {
        if(h.equals("localhost") || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") ) return true;
        // Only inspect textual addresses; never perform DNS lookups.
        if(h.startsWith("[")) return h.equals("[::1]")||h.equals("[::]")||h.startsWith("[fc")||h.startsWith("[fd")||h.startsWith("[fe8")||h.startsWith("[fe9")||h.startsWith("[fea")||h.startsWith("[feb")||h.startsWith("[::ffff:");
        return !h.contains(".") || h.matches("^(127|10|0)\\..*")||h.startsWith("192.168.")||h.startsWith("169.254.")||h.matches("^172\\.(1[6-9]|2[0-9]|3[01])\\..*")||h.matches("^100\\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\\..*");
    }
    public static Result analyze(String raw) {
        if(raw!=null&&raw.length()>32768){
            Result large=new Result();large.warn(2,"İçerik analiz boyutu sınırını aşıyor.","İçeriği küçük parçalara ayırın; bu veriyi doğrudan çalıştırmayın.");return large;
        }
        Result r=basic(raw);
        AdvancedAnalysis.inspect(raw,r);
        if(r.risk>0)r.findings.remove("Yapısal kontrollerde belirgin gösterge bulunmadı.");
        if(r.risk==2)r.safeUrl=null;
        return r;
    }
    private static Result basic(String raw) {
        Result r=new Result();
        if(raw==null||raw.trim().isEmpty()){r.warn(1,"İçerik boş.","QR kodunu yeniden okutun.");return r;}
        String s=raw.trim(),lower=s.toLowerCase(Locale.ROOT);
        boolean invisible=raw.codePoints().anyMatch(c->Character.getType(c)==Character.FORMAT || (Character.isISOControl(c)&&c!='\n'&&c!='\r'&&c!='\t'));
        if(invisible)r.warn(2,"Görünmez veya yön değiştiren kontrol karakterleri bulundu.","Görünen metne güvenmeyin; kaynağı bağımsız doğrulayın.");
        if(lower.startsWith("wifi:")){
            r.type="Wi-Fi";r.warn(1,"Ağ bilgisi ve parola içerebilir.","Yalnızca tanıdığınız ağa bağlanın; parolayı paylaşmayın.");
            return r;
        }
        if(lower.startsWith("begin:vcard")||lower.startsWith("mecard:")){r.type="Kişi kartı";r.warn(1,"Kişisel iletişim bilgileri içeriyor olabilir.","Kişiyi doğrulamadan kaydetmeyin; kişisel verileri paylaşmayın.");return r;}
        if(lower.startsWith("mailto:")||lower.startsWith("matmsg:")){r.type="E-posta";r.warn(1,"Adres ve ileti içeriği bulunabilir.","Alıcıyı doğrulayın; parola veya doğrulama kodu göndermeyin.");return r;}
        if(lower.startsWith("sms:")||lower.startsWith("smsto:")||lower.startsWith("mms:")){r.type="SMS";r.warn(1,"Mesaj gönderme talebi içeriyor olabilir.","Numarayı ve olası ücretleri doğrulayın; onay kodlarını göndermeyin.");return r;}
        if(lower.startsWith("tel:")){r.type="Telefon";r.warn(1,"Telefon araması yönlendirmesi.","Numarayı kurumun resmî iletişim kanalından doğrulayın.");return r;}
        if(lower.startsWith("geo:")){r.type="Konum";r.warn(1,"Konum bilgisi içeriyor.","Konumun doğruluğunu kontrol edin; özel konum verilerini paylaşmayın.");return r;}
        if(anyPrefix(lower,"bitcoin:","ethereum:","upi:","payto:","lightning:","000201","iban:")){r.type="Ödeme";r.warn(2,"Finansal işlem veya ödeme bilgisi olabilir.","Alıcı, hesap ve tutarı bağımsız doğrulayın; doğrudan ödeme yapmayın.");return r;}
        if(lower.startsWith("http:")||lower.startsWith("https:")) {
            r.type="İnternet bağlantısı";
            try {
                URI uri=new URI(s);
                String host=uri.getHost();
                boolean rawControl=raw.codePoints().anyMatch(c->Character.isISOControl(c)||Character.getType(c)==Character.FORMAT);
                if(host==null||host.isEmpty()||uri.getRawAuthority()==null||!uri.isAbsolute()||s.indexOf('\\')>=0){
                    r.warn(2,"URL biçimi belirsiz veya geçersiz; gerçek sunucu güvenle ayrıştırılamıyor.","Bağlantıyı açmayın; adresi resmî kaynaktan alın.");return r;
                }
                r.host=host.toLowerCase(Locale.ROOT);
                String h=r.host.endsWith(".")?r.host.substring(0,r.host.length()-1):r.host;
                String path=uri.getPath()==null?"":uri.getPath().toLowerCase(Locale.ROOT);
                String query=uri.getQuery()==null?"":uri.getQuery().toLowerCase(Locale.ROOT);
                String rawLower=lower;
                boolean block=rawControl;
                if(uri.getRawUserInfo()!=null){r.warn(2,"Adres kullanıcı bilgisi (@) ile gerçek hedefi gizleyebilir.","@ işaretinden sonraki hedefi inceleyin; bağlantıyı açmayın.");block=true;}
                if(!"https".equalsIgnoreCase(uri.getScheme()))r.warn(2,"Şifrelenmemiş HTTP kullanılıyor.","Resmî HTTPS adresini kullanın; kimlik veya ödeme bilgisi girmeyin.");
                if(localHost(h)){r.warn(2,"Yerel/özel ağ veya yerel sunucu adresi olabilir.","Tanımadığınız ağ cihazlarına erişmeyin.");block=true;}
                if(h.startsWith("[")||h.matches("[0-9.]+")||h.matches("(?i)(0x[0-9a-f]+|[0-9]+)(\\.(0x[0-9a-f]+|[0-9]+))*"))r.warn(1,"Alan adı yerine IP veya belirsiz sayısal adres kullanılıyor.","Hedef adresini kurumun bilinen alan adıyla karşılaştırın.");
                if(h.contains("xn--")){r.warn(1,"Uluslararası alan adı (Punycode): "+IDN.toUnicode(h),"Benzer harflerle yapılan alan adı taklitlerine dikkat edin.");}
                if(SHORTENERS.contains(h))r.warn(1,"Kısaltılmış adres; nihai hedef bilinmiyor.","Gönderenden açık, kısaltılmamış adres isteyin.");
                if(uri.getPort()!=-1&&uri.getPort()!=80&&uri.getPort()!=443)r.warn(1,"Standart dışı bağlantı noktası kullanılıyor.","Bu portun gerçekten ilgili hizmete ait olduğunu doğrulayın.");
                if(uri.getPort()>65535){r.warn(2,"Bağlantı noktası geçersiz.","Bağlantıyı açmayın.");block=true;}
                if(path.matches("(?s).*\\.(apk|apks|xapk|exe|msi|bat|cmd|scr|jar|ps1|zip|rar|7z|dmg|iso|vbs|js|lnk|html|hta)([;/].*)?$")){
                    r.warn(2,"Dosya/çalıştırılabilir içerik indirme belirtisi var.","Dosyayı indirmeyin veya çalıştırmayın; yalnızca resmî kaynaktan kurulum yapın.");block=true;
                }
                if(any(rawLower,"%00","%0a","%0d","%1b","%5c","%e2%80%ae","%e2%80%8b","%e2%81%a6","%e2%81%a7","%e2%81%a8","%e2%81%a9")){
                    r.warn(2,"Kodlanmış kontrol karakteri veya gizleyici karakter tespit edildi.","Bağlantıyı açmayın; temiz adresi doğrulayın.");block=true;
                }
                if(any(rawLower,"%25","%2f%2f","%40","%252e"))r.warn(1,"Çift kodlama veya gizlenmiş URL işareti var.","Kodlanmış hedefi doğrulamadan açmayın.");
                if(query.matches("(?s).*(^|[&?;])(redirect|redirect_uri|next|return|returnurl|url|continue|target|dest|destination|goto|callback|forward|link)=.*")||any(query,"http://","https://","//"))r.warn(1,"Yönlendirme parametresi veya başka bir URL bulundu.","Nihai hedef bilinmiyor; resmî siteye doğrudan girin.");
                if(query.matches("(?s).*(^|[&?;])(token|access_token|auth|password|session|otp|code|key|secret)=.*"))r.warn(1,"URL hassas oturum veya doğrulama parametresi içerebilir.","URL'yi paylaşmayın; erişim anahtarlarını ve kodları koruyun.");
                if(s.length()>300||h.length()>70)r.warn(1,"Uzun adres veya uzun alan adı hedefi gizleyebilir.","Sunucuyu dikkatle okuyun; kısa ve resmî adresi tercih edin.");
                if(h.split("\\.").length>4)r.warn(1,"Çok sayıda alt alan adı kullanılıyor.","En sağdaki alan adı yapısını kontrol edin; marka adı tek başına güven kanıtı değildir.");
                if(h.contains("--")&&!h.contains("xn--"))r.warn(1,"Alan adında olağandışı tire dizisi bulunuyor.","Yazım ve alan adı taklitlerini kontrol edin.");
                for(String[] b:BRANDS)if(h.contains(b[0])&&!domain(h,b[1])){r.warn(1,"Alan adında bilinen marka/kurum ifadesi ve farklı alan adı bulunuyor: "+b[0],"Marka ifadesi güvenilirlik kanıtı değildir; ilgili hizmetin resmî adresinden işlem yapın.");break;}
                if(any(path+"?"+query,"login","signin","sign-in","verify","password","reset","odeme","dogrula","giris","payment","hesap","credential","otp"))r.warn(1,"Oturum, doğrulama, ödeme veya hassas işlem ifadesi bulunuyor.","Kimlik bilgileri, kart verileri ve doğrulama kodlarını şüpheli sayfalara girmeyin.");
                if(uri.getRawFragment()!=null&&any(uri.getRawFragment().toLowerCase(Locale.ROOT),"http","login","token","redirect"))r.warn(1,"URL parçasında bağlantı veya oturum ifadesi bulundu.","Adresin tamamını doğrulamadan açmayın.");
                if(rawControl){r.warn(2,"URL kontrol veya satır karakteri içeriyor.","Bağlantıyı açmayın.");block=true;}
                if(!block&&r.risk!=2) r.safeUrl=uri.toASCIIString();
            }catch(Exception e){r.warn(2,"URL biçimi geçersiz; bağlantı açılmaz.","QR kodunun kaynağını doğrulayın.");}
            if(r.findings.isEmpty())r.findings.add("Yapısal kontrollerde belirgin gösterge bulunmadı.");
            r.advise("HTTPS tek başına güvenilirlik kanıtı değildir; kurumun resmî adresini bağımsız doğrulayın.");
            return r;
        }
        if(s.matches("(?is)^[a-z][a-z0-9+.-]*:.*")){r.type="Özel protokol / uygulama bağlantısı";r.warn(2,"Özel protokol otomatik çalıştırılmaz.","Uygulama kurma, komut veya yönlendirme taleplerini çalıştırmayın.");return r;}
        if(lower.startsWith("www.")||lower.startsWith("//")||any(lower,"https://","http://")){r.type="Olası bağlantı / metin";r.warn(1,"Tamamı açık ve tek bir HTTP(S) adresi değil.","Bağlantıyı doğrudan açmayın; güvenilir kaynaktan doğrulayın.");return r;}
        if(any(lower,"şifre","parola","doğrulama kodu","hesabınız","hemen ödeme","acil ödeme","password","urgent","verify account"))r.warn(1,"Hassas bilgi veya aciliyet çağrıştıran ifade var.","Talebin gerçekliğini bağımsız bir kanaldan doğrulayın.");
        if(r.findings.isEmpty())r.findings.add("Metin içeriği; otomatik işlem uygulanmaz.");
        r.advise("Kaynağı doğrulayın; kişisel veya hassas verileri paylaşmayın.");
        return r;
    }
    private static boolean anyPrefix(String s,String... prefixes){for(String p:prefixes)if(s.startsWith(p))return true;return false;}
}
