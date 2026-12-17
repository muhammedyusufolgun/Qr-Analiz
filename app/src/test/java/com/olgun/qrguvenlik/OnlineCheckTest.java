package com.olgun.qrguvenlik;
import org.junit.Test;
import static org.junit.Assert.*;
public class OnlineCheckTest {
 @Test public void domainScope(){
  assertEquals("example.co.uk",OnlineCheck.registrable("www.example.co.uk"));
  assertEquals("example.com",OnlineCheck.registrable("sub.example.com."));
  assertNull(OnlineCheck.registrable("127.0.0.1"));assertNull(OnlineCheck.registrable("localhost"));assertNull(OnlineCheck.registrable("example.com/path"));
 }
 @Test public void rejectPrivateAndSpecialAddresses(){
  String[] privateAddresses={"127.0.0.1","0.0.0.0","10.0.0.1","192.168.1.1","172.31.1.1","100.64.0.1","169.254.1.2","192.0.2.1","198.18.0.1","203.0.113.1","::1","fc00::1","fe80::1","2001:db8::1","::ffff:127.0.0.1"};
  for(String ip:privateAddresses)assertFalse(ip,OnlineCheck.publicAddress(OnlineCheck.numericAddress(ip)));
  assertTrue(OnlineCheck.publicAddress(OnlineCheck.numericAddress("8.8.8.8")));
  assertTrue(OnlineCheck.publicAddress(OnlineCheck.numericAddress("2606:4700:4700::1111")));
  assertNull(OnlineCheck.numericAddress("not-a-number.example"));
 }
 @Test public void registrationDate(){assertNotNull(OnlineCheck.parseDay("2024-02-29T00:00:00Z"));assertNull(OnlineCheck.parseDay("2024-02-30"));assertNull(OnlineCheck.parseDay("bad"));}
 @Test public void maliciousResultBlocksBrowser(){
  RiskAnalyzer.Result base=RiskAnalyzer.analyze("https://example.com");
  assertNotNull(base.safeUrl);OnlineCheck.Result result=new OnlineCheck.Result();
  result.add(2,"Engelleme sinyali","Açmayın");result.apply(base);assertEquals(2,base.risk);assertNull(base.safeUrl);
 }
 @Test public void unknownDoesNotLowerRisk(){RiskAnalyzer.Result base=RiskAnalyzer.analyze("http://example.com");int before=base.score;OnlineCheck.Result result=new OnlineCheck.Result();result.add(0,"Sorgu başarısız","");result.apply(base);assertEquals(before,base.score);assertNull(base.safeUrl);}
}
