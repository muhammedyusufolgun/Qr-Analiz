package com.olgun.qrguvenlik;
import org.junit.Test;
import static org.junit.Assert.*;
import java.io.*;
import java.util.*;
import java.util.zip.*;
import java.nio.charset.StandardCharsets;
public class XlsxReportTest {
 @Test public void writesProtectedInlineStrings()throws Exception{
  ByteArrayOutputStream out=new ByteArrayOutputStream();
  XlsxReport.write(out,Arrays.asList(new String[]{"Tarih","Kaynak","Tür","Risk","Puan","Hedef","Bulgular","Öneriler"},new String[]{"17.12","Galeri","Metin","Dikkat","25","=1+1","A&B <C>","Doğrula"}));
  Set<String> entries=new HashSet<>();String sheet="";
  try(ZipInputStream z=new ZipInputStream(new ByteArrayInputStream(out.toByteArray()))){ZipEntry e;while((e=z.getNextEntry())!=null){entries.add(e.getName());if(e.getName().endsWith("sheet1.xml")){ByteArrayOutputStream b=new ByteArrayOutputStream();byte[] buf=new byte[4096];int n;while((n=z.read(buf))!=-1)b.write(buf,0,n);sheet=b.toString("UTF-8");}}}
  assertTrue(entries.contains("xl/workbook.xml"));assertTrue(entries.contains("xl/styles.xml"));assertTrue(sheet.contains("=1+1"));assertTrue(sheet.contains("A&amp;B &lt;C&gt;"));assertFalse(sheet.contains("<f>"));assertTrue(sheet.contains("<v>25</v>"));
 }
}
