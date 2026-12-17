package com.olgun.qrguvenlik;

import com.google.common.net.InternetDomainName;
import org.json.*;
import javax.net.ssl.*;
import java.net.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.util.*;

final class OnlineCheck {
    private static final String DNS="https://security.cloudflare-dns.com/dns-query";
    private static final String BOOTSTRAP="https://data.iana.org/rdap/dns.json";
    private static final int TIMEOUT=5000, LIMIT=1_500_000;
    static final class Finding {
        final int level; final String text,advice;
        Finding(int level,String text,String advice){this.level=level;this.text=text;this.advice=advice;}
    }
    static final class Result {
        final List<Finding> items=new ArrayList<>();
        final Map<String,String> details=new LinkedHashMap<>();
        void detail(String key,String value){details.put(key,value);}
        void add(int l,String t,String a){items.add(new Finding(l,t,a));}
        void apply(RiskAnalyzer.Result r){
            for(Finding f:items){
                if(f.level>0)r.warn(f.level,"Çevrimiçi: "+f.text,f.advice);
                else {r.findings.add("Çevrimiçi: "+f.text);if(!f.advice.isEmpty())r.advise(f.advice);}
            }
            for(Map.Entry<String,String> entry:details.entrySet())r.detail(entry.getKey(),entry.getValue());
            if(r.risk==2)r.safeUrl=null;
        }
    }
    static String registrable(String host){
        try {
            String h=host.endsWith(".")?host.substring(0,host.length()-1):host;
            if(h.length()>253||!h.matches("(?i)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")||h.matches("[0-9.]+"))return null;
            InternetDomainName name=InternetDomainName.from(h);
            return name.isUnderRegistrySuffix()?name.topDomainUnderRegistrySuffix().toString():null;
        }catch(IllegalArgumentException e){return null;}
    }
    static boolean eligible(String host){return registrable(host)!=null;}
    static Result check(String offeredHost,boolean tlsConsent){
        Result result=new Result();
        String host=offeredHost.toLowerCase(Locale.ROOT);
        if(host.endsWith("."))host=host.substring(0,host.length()-1);
        String domain=registrable(host);
        if(domain==null){result.add(0,"Kayıtlı genel alan adı ayrıştırılamadı; çevrimiçi sorgu yapılmadı.","");return result;}
        List<InetAddress> addresses=new ArrayList<>();
        boolean blocked=false, unsafeAddress=false, dnsOk=false, dnssec=false; int successfulQueries=0; Set<String> aliases=new LinkedHashSet<>();
        try{
            for(String type:new String[]{"A","AAAA"}){
                try{
                    JSONObject json=getJson(DNS+"?name="+URLEncoder.encode(host,"UTF-8")+"&type="+type,"application/dns-json");
                    if(json.optInt("Status",-1)!=0||json.optBoolean("TC",false))continue;
                    dnsOk=true;successfulQueries++; if(json.optBoolean("AD",false))dnssec=true;
                    JSONArray list=json.optJSONArray("Answer");if(list==null)continue;
                    for(int i=0;i<list.length();i++){
                        JSONObject answer=list.optJSONObject(i);if(answer==null)continue;
                        int t=answer.optInt("type");if(t==5){aliases.add(answer.optString("data"));continue;}if(t!=1&&t!=28)continue;
                        String data=answer.optString("data").trim();
                        if(data.equals("0.0.0.0")||data.equals("::")||data.equals("0:0:0:0:0:0:0:0")){blocked=true;continue;}
                        InetAddress addr=numericAddress(data);
                        if(addr==null||!publicAddress(addr)){unsafeAddress=true;continue;}
                        if(!addresses.contains(addr))addresses.add(addr);
                    }
                }catch(Exception ignored){}
            }
            result.detail("DNS sorgu kapsamı",successfulQueries+"/2 A/AAAA yanıtı; "+addresses.size()+" genel IP; "+aliases.size()+" CNAME göstergesi");
            result.detail("DNSSEC",dnssec?"En az bir yanıt doğrulanmış veri (AD) işaretli":"AD doğrulaması görülmedi; bu tek başına risk kanıtı değildir");
            result.detail("DNS tehdit filtresi",blocked?"Engelleme sinyali":dnsOk&&!addresses.isEmpty()?"Engelleme görülmedi":"Belirsiz / sonuç alınamadı");
            if(blocked)result.add(2,"Cloudflare zararlı alan adı DNS filtresi engelleme/sinkhole sinyali döndürdü.","Adresi açmayın; yanlış pozitif olasılığında kurumun resmî kaynağından teyit edin.");
            else if(dnsOk&&!addresses.isEmpty())result.add(0,"Cloudflare zararlı alan adı filtresinde engelleme sinyali görülmedi. Bu güvenli olduğu anlamına gelmez.","");
            else result.add(0,"DNS tehdit kontrolü kesin sonuç vermedi (cevap yok veya hata).","Sonuç alınamayan bir kontrolü olumlu kabul etmeyin.");
            if(unsafeAddress)result.add(2,"DNS yanıtında genel internete ait olmayan adres tespit edildi.","Yerel ağ erişimi önlendi; hedefi açmayın.");
        }catch(Exception e){result.add(0,"DNS tehdit kontrolü yapılamadı.","Sonuç alınamayan bir kontrolü olumlu kabul etmeyin.");}
        if(!tlsConsent){result.detail("TLS kontrolü","Yapılmadı / kullanıcı tercihi veya port kapsamı");result.add(0,"TLS kontrolü yapılmadı (kullanıcı tercihi veya URL port kapsamı).","");}
        else if(blocked||unsafeAddress||addresses.isEmpty()){result.detail("TLS kontrolü","Atlandı / DNS veya güvenlik kısıtı");result.add(0,"TLS bağlantısı güvenlik nedeniyle veya geçerli DNS cevabı olmadığı için kurulmadı.","");}
        else checkTls(host,addresses,result);
        checkRdap(domain,result);
        result.add(0,"Çevrimiçi sorgu zamanı: "+date(new Date(),"yyyy-MM-dd HH:mm:ss 'UTC'")+". Tam URL, sayfa içeriği ve yönlendirmeler sorgulanmadı.","Olumlu DNS/TLS/kayıt sonucu sitenin içeriğini veya gerçek sahibini doğrulamaz.");
        return result;
    }
    private static JSONObject getJson(String address,String accept)throws Exception {
        URL u=new URL(address);
        if(!"https".equalsIgnoreCase(u.getProtocol())||u.getUserInfo()!=null)throw new IOException("HTTPS gerekli");
        HttpsURLConnection c=(HttpsURLConnection)u.openConnection();
        try{
            c.setConnectTimeout(TIMEOUT);c.setReadTimeout(TIMEOUT);c.setInstanceFollowRedirects(false);
            c.setRequestMethod("GET");c.setRequestProperty("Accept",accept);c.setRequestProperty("User-Agent","QR-Guvenlik/1.4");c.setUseCaches(false);
            if(c.getResponseCode()!=200)throw new IOException("HTTP yanıtı başarısız");
            try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[8192];int n;
                while((n=in.read(buffer))!=-1){if(out.size()+n>LIMIT)throw new IOException("Yanıt sınırı");out.write(buffer,0,n);}
                return new JSONObject(new String(out.toByteArray(),StandardCharsets.UTF_8));
            }
        }finally{c.disconnect();}
    }
    static String rdapService(JSONObject bootstrap,String domain)throws JSONException{
        JSONArray services=bootstrap.optJSONArray("services");if(services==null)return null;
        int longest=-1;String best=null;
        for(int i=0;i<services.length();i++){
            JSONArray pair=services.optJSONArray(i);if(pair==null||pair.length()<2)continue;
            JSONArray suffixes=pair.optJSONArray(0),urls=pair.optJSONArray(1);if(suffixes==null||urls==null)continue;
            for(int j=0;j<suffixes.length();j++){
                String suffix=suffixes.optString(j).toLowerCase(Locale.ROOT);
                if(suffix.isEmpty()||suffix.length()<=longest||!(domain.equals(suffix)||domain.endsWith("."+suffix)))continue;
                for(int k=0;k<urls.length();k++){
                    String base=urls.optString(k);
                    try{URI uri=new URI(base);if(!"https".equalsIgnoreCase(uri.getScheme())||uri.getHost()==null||uri.getRawUserInfo()!=null||uri.getRawQuery()!=null||uri.getRawFragment()!=null||(uri.getPort()!=-1&&uri.getPort()!=443))continue;
                        best=base.endsWith("/")?base:base+"/";longest=suffix.length();break;
                    }catch(Exception ignored){}
                }
            }
        }
        return best;
    }
    private static void checkRdap(String domain,Result r){
        try{
            String base=rdapService(getJson(BOOTSTRAP,"application/json"),domain);
            if(base==null)throw new IOException("RDAP hizmeti bulunamadı");
            JSONObject record=getJson(base+"domain/"+domain,"application/rdap+json, application/json");
            String ldh=record.optString("ldhName");
            if(!ldh.isEmpty()&&!ldh.equalsIgnoreCase(domain))throw new IOException("Alan adı eşleşmedi");
            JSONArray events=record.optJSONArray("events");Date registered=null, expires=null;
            if(events!=null)for(int i=0;i<events.length();i++){
                JSONObject event=events.optJSONObject(i);if(event==null)continue;
                String action=event.optString("eventAction");Date d=parseDay(event.optString("eventDate"));
                if(d!=null&&"registration".equalsIgnoreCase(action)&&(registered==null||d.before(registered)))registered=d;
                if(d!=null&&"expiration".equalsIgnoreCase(action)&&(expires==null||d.after(expires)))expires=d;
            }
            if(expires!=null)r.detail("RDAP kayıt bitiş tarihi",date(expires,"yyyy-MM-dd")+" (sicil verisi; değişebilir)");
            if(registered==null)throw new IOException("Kayıt tarihi yok");
            long age=(System.currentTimeMillis()-registered.getTime())/86400000L;
            if(age<0)throw new IOException("Geçersiz tarih");
            r.detail("RDAP kayıt yaşı",age+" gün (kayıt tarihi "+date(registered,"yyyy-MM-dd")+")");
            String info=domain+" RDAP ilk kayıt tarihi: "+date(registered,"yyyy-MM-dd")+" (yaklaşık "+age+" gün).";
            if(age<30)r.add(1,info+" Çok yeni alan adı.","Yeni alan adı tek başına saldırı kanıtı değildir; özellikle ödeme ve giriş taleplerini doğrulayın.");
            else if(age<90)r.add(1,info+" Yakın tarihli alan adı.","Alan adının kurumla ilişkisini bağımsız doğrulayın.");
            else r.add(0,info+" Kayıt yaşı güvenlik garantisi değildir.","");
        }catch(Exception e){r.detail("RDAP kayıt yaşı","Belirsiz / alınamadı");r.add(0,"RDAP kayıt tarihi alınamadı veya ilgili sicil erişime izin vermedi.","Kayıt yaşı bilinmiyor; olumlu kabul etmeyin.");}
    }
    static Date parseDay(String value){
        if(value==null||!value.matches("\\d{4}-\\d{2}-\\d{2}.*"))return null;
        try{SimpleDateFormat f=new SimpleDateFormat("yyyy-MM-dd",Locale.ROOT);f.setTimeZone(TimeZone.getTimeZone("UTC"));f.setLenient(false);return f.parse(value.substring(0,10));}catch(Exception e){return null;}
    }
    private static String date(Date value,String pattern){SimpleDateFormat f=new SimpleDateFormat(pattern,Locale.ROOT);f.setTimeZone(TimeZone.getTimeZone("UTC"));return f.format(value);}
    private static void checkTls(String host,List<InetAddress> addresses,Result result){
        boolean invalid=false;
        for(int i=0;i<Math.min(2,addresses.size());i++){
            InetAddress addr=addresses.get(i);
            if(!publicAddress(addr))continue;
            try(Socket transport=new Socket()){
                // Connect to the numeric address returned by DoH (no second resolution).
                transport.connect(new InetSocketAddress(addr,443),TIMEOUT);
                transport.setSoTimeout(TIMEOUT);
                SSLSocketFactory factory=(SSLSocketFactory)SSLSocketFactory.getDefault();
                try(SSLSocket ssl=(SSLSocket)factory.createSocket(transport,host,443,true)){
                    ssl.setSoTimeout(TIMEOUT);
                    SSLParameters params=ssl.getSSLParameters();params.setEndpointIdentificationAlgorithm("HTTPS");
                    params.setServerNames(Collections.singletonList(new SNIHostName(host)));
                    ssl.setSSLParameters(params);ssl.startHandshake();
                    SSLSession session=ssl.getSession();
                    java.security.cert.Certificate[] chain=session.getPeerCertificates();
                    if(chain.length==0||!(chain[0] instanceof X509Certificate))throw new SSLPeerUnverifiedException("Sertifika yok");
                    X509Certificate cert=(X509Certificate)chain[0];cert.checkValidity();
                    long remaining=(cert.getNotAfter().getTime()-System.currentTimeMillis())/86400000L;
                    result.detail("TLS kontrolü","Sertifika zinciri ve sunucu adı doğrulandı (443)");
                    result.detail("TLS protokolü",session.getProtocol());
                    result.detail("Sertifika geçerlilik aralığı",date(cert.getNotBefore(),"yyyy-MM-dd")+" — "+date(cert.getNotAfter(),"yyyy-MM-dd"));
                    result.detail("Sertifika SHA-256",fingerprint(cert.getEncoded()));
                    String summary="443/TLS: platform sertifika zinciri ve sunucu adı doğrulandı; "+session.getProtocol()+", bitiş "+date(cert.getNotAfter(),"yyyy-MM-dd")+".";
                    if(remaining<14)result.add(1,summary+" Sertifika yakında sona erecek.","Sertifika durumunu kurumun resmî kanalı üzerinden teyit edin.");
                    else result.add(0,summary,"TLS yalnızca bağlantı ve sertifika doğrulamasıdır; site içeriğinin güvenli olduğunu kanıtlamaz.");
                    return;
                }
            }catch(SSLHandshakeException|SSLPeerUnverifiedException|java.security.cert.CertificateException e){invalid=true;}
            catch(Exception ignored){}
        }
        result.detail("TLS kontrolü",invalid?"Sertifika/bağlantı doğrulama hatası":"Belirsiz / ulaşılamadı");
        if(invalid)result.add(2,"443/TLS sertifika veya güvenli bağlantı doğrulaması başarısız.","Sertifika uyarısını atlamayın; bağlantıyı açmayın.");
        else result.add(0,"443/TLS kontrolü sonuçlanmadı (erişim, zaman aşımı veya hizmet yok).","TLS durumunu olumlu kabul etmeyin.");
    }
    private static String fingerprint(byte[] bytes)throws Exception{
        byte[] hash=java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder b=new StringBuilder();for(byte x:hash)b.append(String.format(Locale.ROOT,"%02X",x&255));return b.toString();
    }
    static InetAddress numericAddress(String raw){
        try{
            if(raw.contains(":")&&raw.matches("[0-9a-fA-F:.]+"))return InetAddress.getByName(raw);
            String[] p=raw.split("\\.",-1);if(p.length!=4)return null;byte[] b=new byte[4];
            for(int i=0;i<4;i++){if(!p[i].matches("[0-9]{1,3}"))return null;int n=Integer.parseInt(p[i]);if(n>255)return null;b[i]=(byte)n;}
            return InetAddress.getByAddress(b);
        }catch(Exception e){return null;}
    }
    static boolean publicAddress(InetAddress a){
        if(a==null||a.isAnyLocalAddress()||a.isLoopbackAddress()||a.isLinkLocalAddress()||a.isSiteLocalAddress()||a.isMulticastAddress())return false;
        byte[] x=a.getAddress();int p=x[0]&255,q=x[1]&255;
        if(x.length==4){int t=x[2]&255;
            return !(p==0||p==10||p==127||p>=224||p==169&&q==254||p==172&&q>=16&&q<=31||p==192&&(q==168||q==0&&(t==0||t==2))||p==100&&q>=64&&q<=127||p==198&&(q==18||q==19||q==51&&t==100)||p==203&&q==0&&t==113);
        }
        if(x.length==16){int t=x[2]&255,u=x[3]&255;return (p&0xe0)==0x20 && !(p==0x20&&q==1&&(t<2||t==0x0d&&u==0xb8))&&!(p==0x20&&q==2)&&!(p==0x3f&&q==0xff);}
        return false;
    }
}
