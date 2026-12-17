package com.olgun.qrguvenlik;

import android.app.*;
import android.content.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.*;
import android.widget.*;
import java.io.*;
import java.util.*;
import java.util.concurrent.*;

public class ReportActivity extends Activity {
    final int BG=0xfff8fafc, BLUE=0xff1b397c, NAVY=0xff0f172a, MUTED=0xff475569;
    final int XLSX=901,PDF=902;
    LinearLayout root, list;
    TextView count;
    Spinner filter;
    ReportStore reports;
    List<ReportStore.Row> visible=new ArrayList<>();
    ExecutorService worker=Executors.newSingleThreadExecutor();
    @Override public void onCreate(Bundle b){
        super.onCreate(b);reports=new ReportStore(this);
        root=new LinearLayout(this);root.setOrientation(1);root.setBackgroundColor(BG);
        root.setOnApplyWindowInsetsListener((v,i)->{if(android.os.Build.VERSION.SDK_INT>=30){android.graphics.Insets p=i.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());v.setPadding(p.left,p.top,p.right,p.bottom);return WindowInsets.CONSUMED;}v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());return i.consumeSystemWindowInsets();});
        setContentView(root);root.requestApplyInsets();
        LinearLayout bar=new LinearLayout(this);bar.setGravity(Gravity.CENTER_VERTICAL);bar.setPadding(dp(12),dp(10),dp(12),dp(10));bar.setBackgroundColor(BLUE);
        Button back=button("‹ Geri",0xffe2e8f0,NAVY);back.setOnClickListener(v->finish());bar.addView(back);
        TextView title=text("Analiz Raporları",21,Color.WHITE,true);title.setGravity(Gravity.CENTER);bar.addView(title,new LinearLayout.LayoutParams(0,-2,1));root.addView(bar);
        LinearLayout tools=new LinearLayout(this);tools.setOrientation(1);tools.setPadding(dp(12),dp(8),dp(12),dp(4));root.addView(tools);
        filter=new Spinner(this);String[] opts={"Tüm kayıtlar","Yüksek risk","Dikkat gerekli","Belirgin risk yok"};
        ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,opts);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);filter.setAdapter(a);tools.addView(filter,new LinearLayout.LayoutParams(-1,dp(43)));
        LinearLayout export=new LinearLayout(this);tools.addView(export);
        Button excel=button("Excel dışa aktar",0xff166534,Color.WHITE);Button pdf=button("PDF dışa aktar",0xffb91c1c,Color.WHITE);
        LinearLayout.LayoutParams ep=new LinearLayout.LayoutParams(0,-2,1);ep.setMarginEnd(dp(4));export.addView(excel,ep);export.addView(pdf,new LinearLayout.LayoutParams(0,-2,1));
        excel.setOnClickListener(v->choose(XLSX));pdf.setOnClickListener(v->choose(PDF));
        count=text("",13,MUTED,false);tools.addView(count);
        TextView privacy=text("Son 500 analiz saklanır. Ham QR verisi ve görseller kaydedilmez.",12,MUTED,false);tools.addView(privacy);
        Button clear=button("Rapor geçmişini sil",0xffe2e8f0,NAVY);tools.addView(clear);clear.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Tüm raporlar silinsin mi?").setMessage("Bu işlem geri alınamaz. Dışa aktarılan dosyalar etkilenmez.").setNegativeButton("Vazgeç",null).setPositiveButton("Sil",(d,w)->{reports.clear();refresh();}).show());
        ScrollView scroll=new ScrollView(this);root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));list=new LinearLayout(this);list.setOrientation(1);list.setPadding(dp(12),dp(6),dp(12),dp(16));scroll.addView(list);
        filter.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){public void onItemSelected(AdapterView<?> p,View v,int pos,long id){refresh();}public void onNothingSelected(AdapterView<?> p){}});
        if(b!=null)filter.setSelection(b.getInt("filter",0));refresh();
    }
    @Override protected void onSaveInstanceState(Bundle b){super.onSaveInstanceState(b);b.putInt("filter",filter.getSelectedItemPosition());}
    private void refresh(){
        visible=new ArrayList<>();int f=filter.getSelectedItemPosition();for(ReportStore.Row r:reports.list())if(f==0||f==1&&r.score>=70||f==2&&r.score>0&&r.score<70||f==3&&r.score==0)visible.add(r);
        list.removeAllViews();count.setText(visible.size()+" kayıt • Dışa aktarım seçili listeyi kapsar");
        if(visible.isEmpty()){list.addView(text("Kayıt bulunamadı.",16,MUTED,false));return;}
        for(ReportStore.Row r:visible){
            LinearLayout card=new LinearLayout(this);card.setOrientation(1);card.setPadding(dp(12),dp(10),dp(12),dp(10));card.setBackground(shape(Color.WHITE,0xffdbe4ec));
            LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2);p.bottomMargin=dp(8);list.addView(card,p);
            int color=r.score>=70?0xff991b1b:r.score>0?0xff92400e:0xff166534;
            card.addView(text(r.risk+" • "+r.score+"/100",16,color,true));card.addView(text(r.date()+" • "+r.source+" • "+r.type,13,MUTED,false));
            if(!r.host.isEmpty())card.addView(text(r.host,14,NAVY,true));
            card.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Analiz ayrıntısı").setMessage(r.date()+"\n"+r.source+" / "+r.type+"\n"+r.risk+" — "+r.score+"/100\n\nHedef: "+(r.host.isEmpty()?"—":r.host)+"\n\nBulgular:\n"+r.findings+"\n\nÖneriler:\n"+r.recommendations).setPositiveButton("Kapat",null).show());
            card.setContentDescription("Rapor ayrıntısı: "+r.date()+" "+r.risk);
        }
    }
    private void choose(int type){
        if(visible.isEmpty()){Toast.makeText(this,"Dışa aktarılacak kayıt yok.",Toast.LENGTH_SHORT).show();return;}
        Intent i=new Intent(Intent.ACTION_CREATE_DOCUMENT);i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType(type==XLSX?"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet":"application/pdf");
        i.putExtra(Intent.EXTRA_TITLE,"QR-Guvenlik-Raporu-"+new java.text.SimpleDateFormat("yyyyMMdd-HHmmss",Locale.ROOT).format(new Date())+(type==XLSX?".xlsx":".pdf"));
        try{startActivityForResult(i,type);}catch(RuntimeException e){Toast.makeText(this,"Dosya kaydetme ekranı açılamadı.",Toast.LENGTH_LONG).show();}
    }
    @Override protected void onActivityResult(int req,int res,Intent data){
        super.onActivityResult(req,res,data);if((req!=PDF&&req!=XLSX)||res!=RESULT_OK||data==null||data.getData()==null)return;
        final android.net.Uri uri=data.getData();final List<ReportStore.Row> snapshot=new ArrayList<>(visible);
        Toast.makeText(this,"Rapor hazırlanıyor…",Toast.LENGTH_SHORT).show();
        worker.execute(()->{
            boolean ok=false;
            try(OutputStream out=getContentResolver().openOutputStream(uri,"w")){
                if(out==null)throw new IOException("Dosya açılamadı");
                if(req==XLSX){List<String[]> rows=new ArrayList<>();rows.add(ReportStore.HEAD);for(ReportStore.Row r:snapshot)rows.add(r.cells());XlsxReport.write(out,rows);}else PdfReport.write(out,snapshot);
                ok=true;
            }catch(Exception e){android.util.Log.e("QrReport","Export failed",e);}
            final boolean saved=ok;runOnUiThread(()->{if(!isFinishing()&&!isDestroyed())Toast.makeText(this,saved?"Rapor kaydedildi.":"Rapor kaydedilemedi.",Toast.LENGTH_LONG).show();});
        });
    }
    @Override protected void onDestroy(){worker.shutdown();super.onDestroy();}
    int dp(float n){return Math.round(n*getResources().getDisplayMetrics().density);}
    GradientDrawable shape(int c,int border){GradientDrawable d=new GradientDrawable();d.setColor(c);d.setCornerRadius(dp(8));d.setStroke(dp(1),border);return d;}
    TextView text(String s,int size,int color,boolean bold){TextView t=new TextView(this);t.setText(s);t.setTextSize(size);t.setTextColor(color);if(bold)t.setTypeface(Typeface.DEFAULT_BOLD);return t;}
    Button button(String s,int bg,int fg){Button b=new Button(this);b.setText(s);b.setAllCaps(false);b.setTextColor(fg);b.setTextSize(13);b.setBackground(shape(bg,bg));b.setMinHeight(dp(46));return b;}
}
