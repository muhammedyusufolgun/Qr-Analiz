package com.olgun.qrguvenlik;

import android.graphics.*;
import android.graphics.pdf.PdfDocument;
import android.text.*;
import java.io.*;
import java.util.*;

final class PdfReport {
    private final PdfDocument doc=new PdfDocument();
    private final TextPaint paint=new TextPaint(Paint.ANTI_ALIAS_FLAG);
    private PdfDocument.Page page;
    private int number=0,y;
    private final int W=842,H=595,M=38, BOTTOM=553;
    private void newPage(){
        if(page!=null)doc.finishPage(page);
        page=doc.startPage(new PdfDocument.PageInfo.Builder(W,H,++number).create());
        Canvas c=page.getCanvas(); Paint p=new Paint(Paint.ANTI_ALIAS_FLAG);
        p.setColor(0xff1b397c);c.drawRect(0,0,W,56,p);p.setColor(Color.WHITE);p.setTextSize(20);p.setTypeface(Typeface.DEFAULT_BOLD);c.drawText("QR Güvenlik | Analiz Raporu",M,35,p);
        p.setColor(0xff475569);p.setTextSize(10);p.setTypeface(Typeface.DEFAULT);c.drawText("Çevrimdışı yapısal analiz • Puan güvenilirlik olasılığı değildir.",M,H-20,p);c.drawText("Sayfa "+number,W-M-60,H-20,p);
        y=70;
    }
    private void paragraph(String value,int size,boolean bold,int color) {
        paint.setColor(color);paint.setTextSize(size);paint.setTypeface(bold?Typeface.DEFAULT_BOLD:Typeface.DEFAULT);
        StaticLayout layout=StaticLayout.Builder.obtain(value,0,value.length(),paint,W-2*M).setIncludePad(false).setLineSpacing(3,1f).build();
        int first=0;
        while(first<layout.getLineCount()){
            if(y+layout.getLineBottom(first)-layout.getLineTop(first)>BOTTOM)newPage();
            int end=first;
            while(end<layout.getLineCount()&&layout.getLineBottom(end)-layout.getLineTop(first)<=BOTTOM-y)end++;
            if(end==first)end++;
            int top=layout.getLineTop(first),height=layout.getLineBottom(end-1)-top;
            Canvas canvas=page.getCanvas();canvas.save();canvas.clipRect(M,y,W-M,y+height);canvas.translate(M,y-top);layout.draw(canvas);canvas.restore();
            y+=height+4;first=end;
        }
    }
    static void write(OutputStream out,java.util.List<ReportStore.Row> rows)throws IOException{
        PdfReport r=new PdfReport();
        try{
            r.newPage();
            r.paragraph("Kayıt sayısı: "+rows.size()+" • Ham QR içeriği ve kişisel veriler rapora dahil edilmez.",12,false,0xff475569);
            int i=0;for(ReportStore.Row row:rows){
                if(r.y>400)r.newPage();
                r.paragraph((++i)+". "+row.date()+" | "+row.source+" | "+row.risk+" ("+row.score+"/100)",14,true,0xff1b397c);
                r.paragraph("Tür: "+row.type+"   |   Hedef sunucu: "+(row.host.isEmpty()?"—":row.host),12,false,0xff0f172a);
                r.paragraph("Bulgular:\n"+row.findings,11,false,0xff0f172a);
                r.paragraph("Güvenlik önerileri:\n"+row.recommendations,11,false,0xff0f172a);
                r.y+=9;
            }
            r.doc.finishPage(r.page);r.page=null;r.doc.writeTo(out);
        }finally{if(r.page!=null)r.doc.finishPage(r.page);r.doc.close();}
    }
}
