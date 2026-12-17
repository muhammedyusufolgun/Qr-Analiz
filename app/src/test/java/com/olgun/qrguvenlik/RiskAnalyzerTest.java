package com.olgun.qrguvenlik;
import org.junit.Test;
import static org.junit.Assert.*;
public class RiskAnalyzerTest {
    @Test public void ordinaryHttps() { RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://example.com"); assertEquals(0,r.risk); assertEquals("example.com",r.host); assertNotNull(r.safeUrl); }
    @Test public void noAutomaticSpecialProtocol() { assertNull(RiskAnalyzer.analyze("intent://anything").safeUrl); assertNull(RiskAnalyzer.analyze("WIFI:S:test;P:secret;;").safeUrl); }
    @Test public void detectsDeception() { RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://bank.example@evil.example/login"); assertEquals(2,r.risk); assertEquals("evil.example",r.host); assertNull(r.safeUrl); }
    @Test public void detectsRisk() { assertEquals(2,RiskAnalyzer.analyze("http://example.com/a.apk").risk); assertEquals(1,RiskAnalyzer.analyze("https://bit.ly/123").risk); }
    @Test public void malformedAddressIsBlocked() { assertNull(RiskAnalyzer.analyze("https://example.com\\@other.example").safeUrl); assertNull(RiskAnalyzer.analyze("https://").safeUrl); }

    @Test public void strongerIndicators() {
        RiskAnalyzer.Result r=RiskAnalyzer.analyze("https://paypal-giris.example/login?redirect=https://other.example");
        assertEquals(2,r.risk); assertTrue(r.score>=70); assertNull(r.safeUrl); assertFalse(r.recommendations.isEmpty());
        assertNull(RiskAnalyzer.analyze("https://example.com/download.apk").safeUrl);
        assertNull(RiskAnalyzer.analyze("https://192.168.1.1").safeUrl);
        assertNull(RiskAnalyzer.analyze("https://example.com/%0a").safeUrl);
    }
    @Test public void privacyAndAdvice(){ assertFalse(RiskAnalyzer.analyze("WIFI:S:test;T:nopass;;").recommendations.isEmpty()); assertEquals(2,RiskAnalyzer.analyze("WIFI:S:test;T:nopass;;").risk); }
}
