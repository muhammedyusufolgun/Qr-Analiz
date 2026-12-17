package com.olgun.qrguvenlik;

import com.google.common.net.InternetDomainName;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.text.Normalizer;
import java.util.*;
import java.util.regex.*;

final class AdvancedAnalysis {
    private static final String[][] BRANDS={{"paypal","paypal.com"},{"google","google.com"},{"microsoft","microsoft.com"},{"apple","apple.com"},{"whatsapp","whatsapp.com"},{"instagram","instagram.com"},{"netflix","netflix.com"},{"amazon","amazon.com"},{"trendyol","trendyol.com"},{"ziraatbank","ziraatbank.com.tr"},{"isbank","isbank.com.tr"},{"akbank","akbank.com"},{"garantibbva","garantibbva.com.tr"},{"turkiye","turkiye.gov.tr"},{"e-devlet","turkiye.gov.tr"},{"vakifbank","vakifbank.com.tr"},{"halkbank","halkbank.com.tr"},{"ptt","ptt.gov.tr"}};
    private static final Pattern URL=Pattern.compile("(?i)https?://[^\\s<>\"'\\\\]+");
    static void inspect(String raw,RiskAnalyzer.Result r){
        if(raw==null||raw.trim().isEmpty())return;
        String s=raw.trim(), lower=s.toLowerCase(Locale.ROOT);
        r.detail("İçerik boyutu",s.getBytes(StandardCharsets.UTF_8).length+" bayt");
        if(r.type.equals("İnternet bağlantısı")) inspectUrl(s,r);
        else if(lower.startsWith("wifi:"))wifi(s,r);
        else if(lower.startsWith("000201"))payment(s,r);
        else if(lower.startsWith("iban:")||s.matches("(?i)^TR[0-9 ]{24,40}$"))iban(s,r);
        else if(lower.startsWith("otpauth:")||lower.startsWith("otpauth-migration:")){
            r.type="Kimlik doğrulama anahtarı";
            r.detail("Hassas veri","OTP/TOTP veya hesap aktarım içeriği");
            r.warn(2,"Kimlik doğrulama anahtarı içeren QR olabilir.","Bu QR'ı paylaşmayın, ekran görüntüsü almayın veya bilinmeyen uygulamalara aktarmayın.");
        }else if(lower.startsWith("dpp:")||lower.startsWith("fido:")){
            r.type="Cihaz / kimlik eşleştirme";
            r.warn(2,"Güvenlik veya cihaz eşleştirme isteği olabilir.","Yalnızca kendi başlattığınız ve tanıdığınız eşleştirmeyi onaylayın.");
        }else if(lower.startsWith("tel:")&&(s.contains("*")||s.contains("#")||lower.contains("%2a")||lower.contains("%23"))){
            r.detail("Telefon işlemi","Servis/USSD kodu olasılığı");
            r.warn(2,"Telefon servis kodu içerebilir.","Bu kodu arama uygulamasında çalıştırmayın; operatörünüzden doğrulayın.");
        }else if(lower.startsWith("begin:vcard")||lower.startsWith("mecard:")){
            if(URL.matcher(s).find())r.warn(1,"Kişi kartında dış bağlantı bulundu.","Kişi kartındaki bağlantıları ayrıca inceleyin.");
            r.detail("İçerik özelliği","Kişisel veri; otomatik kayıt yok");
        }else if(lower.startsWith("sms:")||lower.startsWith("smsto:")||lower.startsWith("mailto:")||lower.startsWith("matmsg:")){
            if(URL.matcher(s).find())r.warn(1,"İleti metninde internet bağlantısı bulundu.","Mesajı göndermeden ve bağlantıyı açmadan önce doğrulayın.");
            if(containsAny(lower,"otp","password","parola","şifre","doğrulama kodu","kart numarası"))r.warn(1,"İletide hassas bilgi talebi belirtisi var.","Parola veya tek kullanımlık kod paylaşmayın.");
        }else if(r.type.equals("Metin")||r.type.equals("Olası bağlantı / metin")){
            int count=0;Matcher mt=URL.matcher(s);while(mt.find()&&count<100)count++;
            if(count>0)r.detail("Metindeki bağlantılar",count+" adet (otomatik açılmaz)");
            boolean urgency=containsAny(lower,"acil","hemen","son şans","son uyarı","urgent","immediately","24 saat","hesabınız kapat");
            boolean demand=containsAny(lower,"ödeme","para","şifre","parola","doğrulama kodu","kart","password","payment","verify");
            if(urgency&&demand)r.warn(2,"Aciliyet ve hassas işlem talebi birlikte bulundu; sosyal mühendislik belirtisi.","Talebi başka bir kanaldan doğrulayın, ödeme veya bilgi paylaşımı yapmayın.");
        }
        if(r.risk==2)r.safeUrl=null;
    }
    private static void inspectUrl(String s,RiskAnalyzer.Result r){
        try{
            URI u=new URI(s);
            if(u.getHost()==null)return;
            String h=u.getHost().toLowerCase(Locale.ROOT);if(h.endsWith("."))h=h.substring(0,h.length()-1);
            r.detail("Protokol",u.getScheme().toUpperCase(Locale.ROOT));
            r.detail("Hedef port",String.valueOf(u.getPort()<0?("https".equalsIgnoreCase(u.getScheme())?443:80):u.getPort()));
            String reg=domain(h), privateDomain=tenant(h);
            if(reg!=null)r.detail("Kayıtlı ana alan adı",reg);
            else r.detail("Kayıtlı ana alan adı","Belirlenemedi / IP veya özel uzantı");
            if(privateDomain!=null&&!privateDomain.equals(reg))r.detail("Paylaşımlı platform alan adı",privateDomain);
            String decoded=IDN.toUnicode(h);
            if(!decoded.equals(h)){
                r.detail("Unicode alan adı",decoded);
                if(mixedLetters(decoded))r.warn(2,"Uluslararası alan adında aynı etiket içinde farklı yazı sistemleri kullanılıyor.","Görsel olarak benzer harflerle yapılan taklitlere dikkat edin; resmî adresi kendiniz girin.");
            }
            brandCheck(h,reg,privateDomain,r);
            if(h.startsWith("[")||h.matches("[0-9.]+")){
                String numeric=h.startsWith("[")?h.substring(1,h.length()-1):h;
                if(!OnlineCheck.publicAddress(OnlineCheck.numericAddress(numeric)))r.warn(2,"IP adresi genel internet adresi olarak doğrulanamadı.","Özel, ayrılmış veya belirsiz IP adresini açmayın.");
            }
            String path=u.getRawPath()==null?"":u.getRawPath(),query=u.getRawQuery()==null?"":u.getRawQuery(),fragment=u.getRawFragment()==null?"":u.getRawFragment();
            r.detail("URL bileşenleri","Yol: "+(path.isEmpty()?"yok":"var")+"; sorgu parametresi: "+(query.isEmpty()?0:query.split("[&;]",-1).length)+"; parça: "+(fragment.isEmpty()?"yok":"var"));
            String decodedPath=decode(path),decodedQuery=decode(query),decodedFragment=decode(fragment);
            String all=(decodedPath+"?"+decodedQuery+"#"+decodedFragment).toLowerCase(Locale.ROOT);
            String lowerPath=decodedPath.toLowerCase(Locale.ROOT);
            if(containsAny(lowerPath,"/../","/./","\\")||lowerPath.endsWith("/.."))r.warn(1,"URL yolunda olağandışı dizin veya ayırıcı kodlaması var.","Gerçek kaynak yolunu doğrulayın.");
            if(containsAny(all,String.valueOf((char)0),"\r","\n",String.valueOf((char)27),"\u202e","\u200b"))r.warn(2,"Birden fazla kod çözme sonrasında kontrol/yön değiştirme karakteri oluşuyor.","Bağlantıyı açmayın.");
            if(lowerPath.matches("(?s).*\\.(pdf|jpg|jpeg|png|docx?|xlsx?|txt)\\.(apk|apks|xapk|exe|msi|bat|cmd|scr|jar|js|vbs|lnk|ps1|hta)([;/].*)?$"))r.warn(2,"Çift dosya uzantısı, çalıştırılabilir dosyayı belge veya resim gibi gösterebilir.","Dosyayı indirmeyin veya çalıştırmayın.");
            else if(lowerPath.matches("(?s).*\\.(apk|apks|xapk|exe|msi|bat|cmd|scr|jar|js|vbs|lnk|ps1|hta)([;/].*)?$")&&!u.getPath().toLowerCase(Locale.ROOT).matches("(?s).*\\.(apk|apks|xapk|exe|msi|bat|cmd|scr|jar|js|vbs|lnk|ps1|hta)([;/].*)?$"))r.warn(2,"Birden fazla kod çözme sonrasında çalıştırılabilir dosya uzantısı oluşuyor.","Dosyayı indirmeyin veya çalıştırmayın.");
            if(containsAny(all,"javascript:","data:text/html","intent:","file://","vbscript:"))r.warn(2,"URL bileşeninde özel veya çalıştırılabilir protokol ifadesi bulunuyor.","Gizlenmiş yönlendirmeyi çalıştırmayın.");
            Set<String> nested=new LinkedHashSet<>();
            Matcher matcher=URL.matcher(decodedQuery+" "+decodedFragment);
            while(matcher.find()&&nested.size()<30){try{String nh=new URI(matcher.group()).getHost();if(nh!=null)nested.add(nh.toLowerCase(Locale.ROOT));}catch(Exception ignored){}}
            for(String p:query.split("[&;]",-1)){
                int eq=p.indexOf('=');if(eq<0)continue;
                String key=decode(p.substring(0,eq)).toLowerCase(Locale.ROOT);
                if(!key.matches("url|redirect|redirect_uri|next|return|returnurl|target|dest|destination|goto|callback|forward|link|continue"))continue;
                String value=decode(p.substring(eq+1));String b64=base64Url(value);
                if(b64!=null)try{String nh=new URI(b64).getHost();if(nh!=null){nested.add(nh.toLowerCase(Locale.ROOT));r.warn(1,"Yönlendirme parametresinde Base64 kodlu internet adresi bulundu.","Gizlenmiş hedefi doğrulamadan açmayın.");}}catch(Exception ignored){}
            }
            if(!nested.isEmpty()){
                r.detail("İç içe URL",""+nested.size()+" farklı sunucu belirtisi (tam hedefler raporda saklanmaz)");
                String base=privateDomain==null?h:privateDomain;
                for(String nh:nested){String other=tenant(nh);if(!(other==null?nh:other).equals(base)){r.warn(1,"URL içinde farklı bir alan adına yönlendirme belirtisi bulundu.","Nihai adres ziyaret edilmedi; resmî siteye doğrudan girin.");break;}}
            }
            if(query.length()>0&&query.split("[&;]",-1).length>15)r.warn(1,"Çok sayıda URL parametresi bulunuyor.","Gizli yönlendirme ve izleme parametreleri olabileceğini dikkate alın.");
        }catch(Exception ignored){r.detail("Ayrıntılı URL kontrolü","Bazı bileşenler ayrıştırılamadı");}
    }
    static String domain(String host){try{InternetDomainName n=InternetDomainName.from(host);return n.isUnderRegistrySuffix()?n.topDomainUnderRegistrySuffix().toString():null;}catch(Exception e){return null;}}
    static String tenant(String host){try{InternetDomainName n=InternetDomainName.from(host);return n.isUnderPublicSuffix()?n.topPrivateDomain().toString():null;}catch(Exception e){return null;}}
    private static boolean mixedLetters(String host){
        for(String label:host.split("\\.")){Set<Character.UnicodeScript> scripts=new HashSet<>();label.codePoints().filter(Character::isLetter).forEach(c->{Character.UnicodeScript script=Character.UnicodeScript.of(c);if(script!=Character.UnicodeScript.COMMON&&script!=Character.UnicodeScript.INHERITED)scripts.add(script);});
            if(scripts.contains(Character.UnicodeScript.LATIN)&&(scripts.contains(Character.UnicodeScript.CYRILLIC)||scripts.contains(Character.UnicodeScript.GREEK)))return true;}
        return false;
    }
    static String skeleton(String text){
        String n=Normalizer.normalize(text.toLowerCase(Locale.ROOT),Normalizer.Form.NFKD);
        StringBuilder b=new StringBuilder();
        for(int i=0;i<n.length();i++){char c=n.charAt(i);if(Character.getType(c)==Character.NON_SPACING_MARK)continue;
            switch(c){case 'а':case 'α':c='a';break;case 'е':case 'ε':c='e';break;case 'о':case 'ο':case '0':c='o';break;case 'р':case 'ρ':c='p';break;case 'с':c='c';break;case 'х':case 'χ':c='x';break;case 'у':case 'υ':c='y';break;case 'і':case 'ι':case '1':case 'l':c='i';break;case 'ѕ':c='s';break;case 'к':case 'κ':c='k';break;case 'м':case 'μ':c='m';break;case 'т':case 'τ':c='t';break;case 'в':case 'β':c='b';break;case 'н':case 'η':c='h';break;default:break;}
            if(Character.isLetterOrDigit(c))b.append(c);}
        return b.toString().replace("rn","m").replace("vv","w");
    }
    private static void brandCheck(String host,String reg,String tenant,RiskAnalyzer.Result r){
        String main=tenant!=null?tenant:reg;String label=main==null?host.split("\\.")[0]:main.split("\\.")[0];
        String decoded=IDN.toUnicode(label);String sk=skeleton(decoded);
        for(String[] brand:BRANDS){
            String name=brand[0],official=brand[1];
            if(host.equals(official)||host.endsWith("."+official))continue;
            if(host.contains(official+".")){r.warn(2,"Bilinen resmî alan adı, farklı bir alan adının alt alanı gibi gösteriliyor: "+official,"Sağdaki kayıtlı ana alan adını esas alın; adresi açmayın.");return;}
            String bs=skeleton(name);
            if(sk.length()>=4&&sk.equals(bs)&&!decoded.equals(name)){
                r.warn(2,"Alan adı bilinen marka adına görsel olarak benziyor: "+name,"Harf/rakam veya Unicode taklidi olabilir; resmî adresi kullanın.");return;
            }
            if(bs.length()>=5&&sk.length()>=5&&!sk.equals(bs)&&distanceOne(sk,bs)){
                r.warn(1,"Alan adı bir marka adından yalnızca küçük yazım farkıyla ayrılıyor: "+name,"Bu bir yazım taklidi belirtisidir; kurumun resmî alan adını doğrulayın.");return;
            }
        }
    }
    static boolean distanceOne(String a,String b){
        if(a.equals(b)||Math.abs(a.length()-b.length())>1)return false;
        if(a.length()==b.length()){
            int first=-1,second=-1,count=0;for(int i=0;i<a.length();i++)if(a.charAt(i)!=b.charAt(i)){if(count==0)first=i;else if(count==1)second=i;count++;}
            return count==1||count==2&&second==first+1&&a.charAt(first)==b.charAt(second)&&a.charAt(second)==b.charAt(first);
        }
        String x=a.length()>b.length()?a:b,y=a.length()>b.length()?b:a;int i=0,j=0,skips=0;while(i<x.length()&&j<y.length()){if(x.charAt(i)==y.charAt(j)){i++;j++;}else{if(++skips>1)return false;i++;}}return true;
    }
    static String decode(String s){
        String value=s;
        for(int i=0;i<3;i++){try{String next=URLDecoder.decode(value.replace("+","%2B"),"UTF-8");if(next.equals(value))break;value=next;}catch(Exception e){break;}}
        return value;
    }
    private static String base64Url(String s){
        if(s.length()<12||s.length()>4096||!s.matches("[A-Za-z0-9_+/=-]+"))return null;
        try{byte[] b;try{b=com.google.common.io.BaseEncoding.base64Url().decode(s);}catch(IllegalArgumentException e){b=com.google.common.io.BaseEncoding.base64().decode(s);}
            String d=new String(b,StandardCharsets.UTF_8);return d.matches("(?is)^https?://.*")?d:null;
        }catch(Exception e){return null;}
    }
    static Map<String,String> wifiFields(String s){
        Map<String,String> out=new LinkedHashMap<>();StringBuilder key=new StringBuilder(),value=new StringBuilder();boolean inValue=false,escape=false;
        for(int i=5;i<s.length();i++){char c=s.charAt(i);
            if(escape){(inValue?value:key).append(c);escape=false;continue;}
            if(c=='\\'){escape=true;continue;}
            if(c==':'&&!inValue){inValue=true;continue;}
            if(c==';'){if(inValue)out.put(key.toString().toUpperCase(Locale.ROOT),value.toString());key.setLength(0);value.setLength(0);inValue=false;continue;}
            (inValue?value:key).append(c);
        }
        if(inValue)out.put(key.toString().toUpperCase(Locale.ROOT),value.toString());return out;
    }
    private static void wifi(String s,RiskAnalyzer.Result r){
        Map<String,String> f=wifiFields(s);String enc=f.getOrDefault("T","").toUpperCase(Locale.ROOT);
        r.detail("Wi-Fi güvenlik türü",enc.matches("WPA|WPA2|WPA3|WEP|NOPASS|WPA2-EAP|SAE")?enc:"Bilinmiyor / belirtilmemiş");
        r.detail("Ağ adı",f.getOrDefault("S","").isEmpty()?"Eksik":"Var (raporda saklanmaz)");
        r.detail("Parola",f.getOrDefault("P","").isEmpty()?"Yok":"Var (raporda saklanmaz)");
        if(f.getOrDefault("S","").isEmpty())r.warn(1,"Wi-Fi QR içeriğinde ağ adı eksik.","Ağ bilgilerini doğrulayın.");
        if((enc.isEmpty()||enc.equals("NOPASS")||enc.equals("WEP"))&&!r.findings.stream().anyMatch(x->x.contains("zayıf şifrelemeli")))r.warn(2,"Wi-Fi ağında güvenli şifreleme belirtilmedi.","Tanımadığınız veya açık ağa bağlanmayın.");
        if((enc.equals("WPA")||enc.equals("WPA2")||enc.equals("WPA3")||enc.equals("SAE"))&&f.getOrDefault("P","").length()<8)r.warn(1,"Wi-Fi parola alanı boş veya kısa.","Ağ bilgilerinin doğruluğunu ve güvenliğini teyit edin.");
        if("true".equalsIgnoreCase(f.get("H")))r.detail("Gizli ağ","Evet");
    }
    static boolean ibanValid(String raw){
        String v=raw.replaceFirst("(?i)^iban:","").replaceAll("\\s","").toUpperCase(Locale.ROOT);
        if(!v.matches("[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}")||v.length()>34||v.startsWith("TR")&&v.length()!=26)return false;
        String x=v.substring(4)+v.substring(0,4);int mod=0;for(char c:x.toCharArray())mod=c>='A'&&c<='Z'?(mod*100+c-'A'+10)%97:(mod*10+c-'0')%97;return mod==1;
    }
    private static void iban(String s,RiskAnalyzer.Result r){
        r.type="Ödeme / IBAN";
        if(r.risk<2)r.warn(2,"IBAN biçimli finansal bilgi bulundu.","Alıcı ve hesap bilgisini bankanızın resmî kanalıyla doğrulayın.");
        r.detail("IBAN kontrolü",ibanValid(s)?"Biçim ve MOD-97 kontrolü uygun; sahiplik doğrulanmadı":"Biçim veya MOD-97 kontrolü başarısız");
        if(!ibanValid(s))r.warn(2,"IBAN kontrol toplamı geçersiz.","Bu veriye dayanarak ödeme yapmayın.");
    }
    static int crc16(byte[] bytes){int crc=0xffff;for(byte b:bytes){crc^=(b&255)<<8;for(int i=0;i<8;i++)crc=(crc&0x8000)!=0?(crc<<1)^0x1021:crc<<1;crc&=0xffff;}return crc;}
    private static void payment(String s,RiskAnalyzer.Result r){
        r.detail("Ödeme biçimi","EMV benzeri QR");
        int i=0;boolean valid=false,malformed=false;
        // EMV lengths describe characters; CRC operates on the UTF-8 encoded prefix.
        Set<String> seen=new HashSet<>();
        while(i<s.length()){
            if(i+4>s.length()){malformed=true;break;}
            String tag=s.substring(i,i+2),len=s.substring(i+2,i+4);
            if(!tag.matches("[0-9]{2}")||!len.matches("[0-9]{2}")||!seen.add(tag)){malformed=true;break;}
            int n=Integer.parseInt(len);i+=4;
            if(n<1||s.codePointCount(i,s.length())<n){malformed=true;break;}
            int next=s.offsetByCodePoints(i,n);
            if(tag.equals("63")){
                String expected=s.substring(i,next);
                valid=n==4&&next==s.length()&&expected.matches("(?i)[0-9a-f]{4}")&&expected.equalsIgnoreCase(String.format(Locale.ROOT,"%04X",crc16(s.substring(0,i).getBytes(StandardCharsets.UTF_8))));
                break;
            }
            i=next;
        }
        r.detail("Ödeme bütünlük kontrolü",valid?"CRC-16 uygun (alıcı kimliği doğrulanmadı)":"CRC-16 veya alan yapısı doğrulanamadı");
        if(!valid||malformed)r.warn(2,"Ödeme QR bütünlük kontrolü başarısız veya eksik.","Ödeme verisini kullanmayın; alıcıdan doğrulanmış yeni kod isteyin.");
    }
    private static boolean containsAny(String s,String... vals){for(String v:vals)if(s.contains(v))return true;return false;}
}
