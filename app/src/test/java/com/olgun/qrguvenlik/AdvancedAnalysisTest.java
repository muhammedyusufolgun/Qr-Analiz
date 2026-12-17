package com.olgun.qrguvenlik;
import org.junit.Test;
import static org.junit.Assert.*;
public class AdvancedAnalysisTest {
 @Test public void cleanDomain(){RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://example.com");assertEquals(0,r.risk);assertEquals("example.com",r.details.get("Kayıtlı ana alan adı"));assertNotNull(r.safeUrl);}
 @Test public void hostDeception(){RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://paypal.com.example.net");assertEquals(2,r.risk);assertNull(r.safeUrl);assertEquals("example.net",r.details.get("Kayıtlı ana alan adı"));}
 @Test public void similarBrand(){assertEquals(2,RiskAnalyzer.analyze("https://paypa1.com").risk);assertTrue(AdvancedAnalysis.distanceOne("gogle","google"));}
 @Test public void hiddenExecutable(){assertNull(RiskAnalyzer.analyze("https://example.com/report.pdf%252Eapk").safeUrl);}
 @Test public void nestedRedirect(){RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://example.com/?next=https%253A%252F%252Fother.net");assertTrue(r.details.containsKey("İç içe URL"));assertTrue(r.risk>=1);}
 @Test public void wifiEscapes(){assertEquals("A;B",AdvancedAnalysis.wifiFields("WIFI:S:A\\;B;T:WPA;P:test1234;;").get("S"));assertEquals(2,RiskAnalyzer.analyze("WIFI:S:Test;T:nopass;;").risk);}
 @Test public void otpAndUssd(){assertEquals("Kimlik doğrulama anahtarı",RiskAnalyzer.analyze("otpauth://totp/demo?secret=EXAMPLE").type);assertEquals(2,RiskAnalyzer.analyze("tel:*123#").risk);}
 @Test public void checksum(){assertTrue(AdvancedAnalysis.ibanValid("TR330006100519786457841326"));assertFalse(AdvancedAnalysis.ibanValid("TR330006100519786457841327"));assertEquals(0x29b1,AdvancedAnalysis.crc16("123456789".getBytes(java.nio.charset.StandardCharsets.US_ASCII)));}
 @Test public void oversizedContent(){char[] c=new char[33000];java.util.Arrays.fill(c,'x');assertEquals(2,RiskAnalyzer.analyze(new String(c)).risk);}
}
