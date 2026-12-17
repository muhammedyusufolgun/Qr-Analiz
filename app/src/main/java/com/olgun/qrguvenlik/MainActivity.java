package com.olgun.qrguvenlik;

import android.app.Activity;
import android.Manifest;
import android.content.pm.PackageManager;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.view.WindowInsets;
import android.widget.*;
import com.google.zxing.*;
import com.google.zxing.common.HybridBinarizer;
import java.io.InputStream;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {
    private final int BG=0xfff8fafc, WHITE=Color.WHITE, BLUE=0xff0284c7, NAVY=0xff0f172a, MUTED=0xff475569, BORDER=0xffdbe4ec;
    private final int PICK=811, CAMERA_PERMISSION=812, SCAN=813;
    private final int PARLIAMENT=0xff1b397c;
    private LinearLayout root, resultBox;
    private ScrollView scroll;
    private ImageView selectedImage;
    private int generation=0;
    private ReportStore reports;
    private String source="Manuel";
    private EditText input;
    private String current="";
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final ExecutorService onlineWorker=Executors.newSingleThreadExecutor();

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        reports=new ReportStore(this);
        getWindow().setStatusBarColor(BG);
        getWindow().setNavigationBarColor(BG);
        root=new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setBackgroundColor(BG);
        root.setOnApplyWindowInsetsListener((v,insets)-> {
            if(android.os.Build.VERSION.SDK_INT>=30) {
                android.graphics.Insets i=insets.getInsets(WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout() | WindowInsets.Type.ime());
                v.setPadding(i.left,i.top,i.right,i.bottom);
            } else v.setPadding(insets.getSystemWindowInsetLeft(),insets.getSystemWindowInsetTop(),insets.getSystemWindowInsetRight(),insets.getSystemWindowInsetBottom());
            return android.os.Build.VERSION.SDK_INT>=30 ? WindowInsets.CONSUMED : insets.consumeSystemWindowInsets();
        });
        setContentView(root); root.requestApplyInsets();
        LinearLayout header=new LinearLayout(this); header.setOrientation(LinearLayout.VERTICAL);
        header.setBackground(shape(PARLIAMENT,PARLIAMENT,18)); header.setPadding(dp(20),dp(15),dp(20),dp(15));
        header.setGravity(android.view.Gravity.CENTER);
        TextView title=text("QR Güvenlik",25,WHITE,true); title.setGravity(android.view.Gravity.CENTER); header.addView(title,new LinearLayout.LayoutParams(-1,-2));
        TextView slogan=text("Önce incele, sonra aç.",14,WHITE,false); slogan.setGravity(android.view.Gravity.CENTER); header.addView(slogan,new LinearLayout.LayoutParams(-1,-2));
        LinearLayout.LayoutParams headerParams=new LinearLayout.LayoutParams(-1,-2); headerParams.setMargins(dp(16),dp(12),dp(16),0); root.addView(header,headerParams); header.setOnClickListener(v->resetHome()); header.setContentDescription("QR Güvenlik — başlangıç ekranına dön");
        scroll=new ScrollView(this); scroll.setFillViewport(true);
        root.addView(scroll,new LinearLayout.LayoutParams(-1,0,1));
        LinearLayout content=new LinearLayout(this); content.setOrientation(LinearLayout.VERTICAL); content.setPadding(dp(16),dp(16),dp(16),dp(20)); scroll.addView(content);
        LinearLayout scan=panel(content);
        scan.addView(text("QR kodunu incele",20,NAVY,true));
        scan.addView(text("Bağlantı açmadan içeriğini görüntüleyin.",14,MUTED,false));
        Button camera=button("Kameradan tara",BLUE,WHITE); add(scan,camera,12);
        camera.setOnClickListener(v->startCameraScan());
        Button gallery=button("Galeriden QR seç",0xffe0f2fe,0xff075985); add(scan,gallery,8);
        gallery.setOnClickListener(v->{ Intent i=new Intent(Intent.ACTION_OPEN_DOCUMENT); i.setType("image/*"); i.addCategory(Intent.CATEGORY_OPENABLE); startActivityForResult(i,PICK); });
        selectedImage=new ImageView(this); selectedImage.setAdjustViewBounds(true); selectedImage.setScaleType(ImageView.ScaleType.FIT_CENTER); selectedImage.setContentDescription("Seçilen QR görseli"); selectedImage.setMaxHeight(dp(200)); selectedImage.setVisibility(View.GONE); add(scan,selectedImage,8);
        Button report=button("Rapor",PARLIAMENT,WHITE); add(scan,report,8); report.setOnClickListener(v->startActivity(new Intent(this,ReportActivity.class)));
        LinearLayout manual=panel(content); manual.addView(text("Manuel inceleme",17,NAVY,true));
        input=new EditText(this); input.setTextColor(NAVY); input.setHintTextColor(MUTED); input.setHint("Bağlantı veya QR içeriği"); input.setTextSize(15); input.setMinLines(2); input.setMaxLines(4); input.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_FLAG_MULTI_LINE | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setFilters(new android.text.InputFilter[]{new android.text.InputFilter.LengthFilter(32768)}); input.setPadding(dp(12),dp(10),dp(12),dp(10)); input.setBackground(shape(BG,BORDER,8)); add(manual,input,10);
        Button analyze=button("İçeriği analiz et",BLUE,WHITE); add(manual,analyze,8);
        analyze.setOnClickListener(v->{generation++; hideImage(); showResult(input.getText().toString(),"Manuel",true);});
        resultBox=panel(content); resultBox.setVisibility(View.GONE);
        TextView sign=text("Muhammed Yusuf OLGUN",12,MUTED,false); sign.setGravity(android.view.Gravity.CENTER); add(content,sign,12);
        if(state!=null && state.containsKey("raw")) showResult(state.getString("raw",""),state.getString("source","Manuel"),false);
    }

    private void hideImage(){if(selectedImage!=null){selectedImage.setImageDrawable(null);selectedImage.setVisibility(View.GONE);}}
    private void resetHome(){
        generation++; current=""; source="Manuel"; hideImage(); input.setText(""); resultBox.removeAllViews(); resultBox.setVisibility(View.GONE); input.clearFocus();
        android.view.inputmethod.InputMethodManager imm=(android.view.inputmethod.InputMethodManager)getSystemService(INPUT_METHOD_SERVICE);
        if(imm!=null)imm.hideSoftInputFromWindow(input.getWindowToken(),0);
        scroll.post(()->scroll.scrollTo(0,0));
    }
    private void showResult(String raw,String origin,boolean save) {
        if(raw==null || raw.trim().isEmpty()) { Toast.makeText(this,"İçerik bulunamadı.",Toast.LENGTH_SHORT).show(); return; }
        current=raw; source=origin;
        RiskAnalyzer.Result r=RiskAnalyzer.analyze(raw);
        if(save)reports.add(origin,r);
        renderResult(raw,origin,r,false);
    }
    private void renderResult(String raw,String origin,RiskAnalyzer.Result r,boolean onlineDone) {
        resultBox.removeAllViews(); resultBox.setVisibility(View.VISIBLE);
        resultBox.addView(text("Analiz sonucu",19,NAVY,true));
        int fg=r.risk==2?0xff991b1b:r.risk==1?0xff92400e:0xff166534;
        int bg=r.risk==2?0xfffee2e2:r.risk==1?0xfffef3c7:0xffdcfce7;
        TextView status=text(r.label(),17,fg,true); status.setPadding(dp(12),dp(10),dp(12),dp(10)); status.setBackground(shape(bg,bg,8)); add(resultBox,status,9);
        add(resultBox,text("Tür: "+r.type+" • "+origin+(onlineDone?" • Çevrimiçi":" • Çevrimdışı"),14,NAVY,true),12);
        add(resultBox,text("Gösterge puanı: "+r.score+"/100 (olasılık veya güvenilirlik yüzdesi değildir)",13,MUTED,true),8);
        ProgressBar meter=new ProgressBar(this,null,android.R.attr.progressBarStyleHorizontal);meter.setMax(100);meter.setProgress(r.score);meter.setProgressTintList(android.content.res.ColorStateList.valueOf(fg));add(resultBox,meter,4);
        add(resultBox,text("Karar: "+r.decision(),15,fg,true),8);
        add(resultBox,text(r.serious+" ciddi • "+r.caution+" dikkat göstergesi",13,MUTED,false),4);
        if(!r.details.isEmpty()){
            add(resultBox,text("Teknik inceleme",15,NAVY,true),12);
            for(Map.Entry<String,String> item:r.details.entrySet())add(resultBox,text(item.getKey()+": "+item.getValue(),13,MUTED,false),4);
        }
        if(!onlineDone&&r.type.equals("İnternet bağlantısı"))add(resultBox,text("Çevrimiçi tehdit filtresi / DNSSEC / TLS / kayıt bilgisi: henüz sorgulanmadı.",12,MUTED,false),6);
        if(!r.host.isEmpty()) { TextView host=text("Gerçek hedef (sunucu): "+r.host,15,NAVY,true); host.setTextIsSelectable(true); add(resultBox,host,6); }
        add(resultBox,text("QR içeriği (ham veri)",13,MUTED,true),12);
        TextView payload=text(displayRaw(raw),15,NAVY,false); payload.setTextIsSelectable(true); payload.setPadding(dp(12),dp(10),dp(12),dp(10)); payload.setBackground(shape(BG,BORDER,8)); add(resultBox,payload,5);
        add(resultBox,text("Tespit edilen göstergeler",15,NAVY,true),14);
        for(String f:r.findings) add(resultBox,text("• "+f,14,MUTED,false),5);
        add(resultBox,text("Güvenlik önerileri",15,NAVY,true),14);
        for(String rec:r.recommendations)add(resultBox,text("• "+rec,14,MUTED,false),5);
        if(r.risk==2 && r.type.equals("İnternet bağlantısı"))add(resultBox,text("Yüksek risk nedeniyle tarayıcıda açma engellendi.",14,0xff991b1b,true),8);
        add(resultBox,text(onlineDone?"Çevrimiçi kontroller hedef sayfayı açmaz; tam URL, sayfa içeriği ve yönlendirme doğrulanmaz. Engelleme bulunmaması güvenlik garantisi değildir.":"Düşük risk güvenli site anlamına gelmez. İsteğe bağlı çevrimiçi kontrol ile DNS tehdit filtresi, TLS ve kayıt yaşı incelenebilir.",12,MUTED,false),10);
        Button copy=button("Ham içeriği kopyala",0xffe0f2fe,0xff075985); add(resultBox,copy,12);
        copy.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("İçerik kopyalansın mı?").setMessage("QR içeriği özel bilgiler veya parola içerebilir.").setNegativeButton("Vazgeç",null).setPositiveButton("Kopyala",(d,w)->{
            ClipData clip=ClipData.newPlainText("QR içeriği",raw);
            if(android.os.Build.VERSION.SDK_INT>=24) { android.os.PersistableBundle extras=new android.os.PersistableBundle(); extras.putBoolean("android.content.extra.IS_SENSITIVE",true); clip.getDescription().setExtras(extras); }
            ((ClipboardManager)getSystemService(CLIPBOARD_SERVICE)).setPrimaryClip(clip);
            Toast.makeText(this,"İçerik kopyalandı.",Toast.LENGTH_SHORT).show();
        }).show());
        final Button open=button("Tarayıcıda aç",BLUE,WHITE);
        if(r.type.equals("İnternet bağlantısı") && OnlineCheck.eligible(r.host) && !onlineDone) {
            Button deep=button("Çevrimiçi derin analiz",PARLIAMENT,WHITE); add(resultBox,deep,8);
            deep.setOnClickListener(v->confirmOnline(raw,origin,r,deep,open));
        }
        if(r.safeUrl!=null) {
            add(resultBox,open,8);
            open.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Bağlantı açılacak")
                .setMessage(r.label()+"\n\nHedef: "+r.host+"\n\n"+r.safeUrl+"\n\nBu adresin güvenilirliği doğrulanmadı. Açmak istiyor musunuz?")
                .setNegativeButton("Vazgeç",null).setPositiveButton("Aç",(d,w)->{
                    try { Intent i=new Intent(Intent.ACTION_VIEW,Uri.parse(r.safeUrl)); i.addCategory(Intent.CATEGORY_BROWSABLE); startActivity(Intent.createChooser(i,"Tarayıcı seçin")); }
                    catch(Exception e) { Toast.makeText(this,"Bağlantıyı açacak uygulama bulunamadı.",Toast.LENGTH_LONG).show(); }
                }).show());
        }
        Button clear=button("Sonucu temizle",BG,MUTED); add(resultBox,clear,8);
        clear.setOnClickListener(v->resetHome());
        resultBox.post(()->resultBox.requestRectangleOnScreen(new android.graphics.Rect(0,0,resultBox.getWidth(),dp(360)),true));
    }
    private void confirmOnline(String raw,String origin,RiskAnalyzer.Result r,Button deep,Button open) {
        String domain=OnlineCheck.registrable(r.host);
        if(domain==null)return;
        boolean tlsPort=false;try{java.net.URI u=new java.net.URI(raw.trim());tlsPort="https".equalsIgnoreCase(u.getScheme())&&(u.getPort()==-1||u.getPort()==443);}catch(Exception ignored){}
        final boolean eligibleTls=tlsPort;
        final boolean[] tls={r.risk!=2&&eligibleTls};
        String[] choices={"Hedefe yalnızca TLS el sıkışması yap (443, sayfayı açma)"};
        // Use a checkbox inside the confirmation rather than make any network request automatically.
        LinearLayout dialogContent=new LinearLayout(this);dialogContent.setOrientation(LinearLayout.VERTICAL);dialogContent.setPadding(dp(20),dp(8),dp(20),dp(8));
        dialogContent.addView(text("Cloudflare zararlı alan adı DNS filtresine yalnızca hedef sunucu ("+r.host+"), IANA dizininden seçilen kayıt servisine yalnızca kayıtlı alan adı ("+domain+") gönderilecek. Tam QR, URL yolu, sorgu parametreleri ve parolalar gönderilmez. Servisler IP adresinizi görebilir.",14,NAVY,false));
        CheckBox box=new CheckBox(this);box.setText(choices[0]);box.setChecked(tls[0]);box.setEnabled(eligibleTls);if(!eligibleTls)box.setText("TLS kontrolü: QR HTTPS/443 adresi değil; atlanacak");box.setOnCheckedChangeListener((b,checked)->tls[0]=checked);dialogContent.addView(box);
        new AlertDialog.Builder(this).setTitle("Çevrimiçi analiz onayı").setView(dialogContent).setNegativeButton("Vazgeç",null).setPositiveButton("Onayla ve sorgula",(d,w)->{
            final int token=generation; final boolean direct=tls[0];
            deep.setEnabled(false);deep.setText("Çevrimiçi kontrol sürüyor…");open.setEnabled(false);
            onlineWorker.execute(()->{
                OnlineCheck.Result found;
                try{found=OnlineCheck.check(r.host,direct);}catch(Exception e){found=new OnlineCheck.Result();found.add(0,"Çevrimiçi kontrol tamamlanamadı.","Bağlantının güvenilir olduğunu varsaymayın.");}
                final OnlineCheck.Result response=found;
                runOnUiThread(()->{
                    if(isDestroyed()||isFinishing()||generation!=token||!current.equals(raw))return;
                    response.apply(r);reports.add(origin+" • Çevrimiçi",r);renderResult(raw,origin,r,true);
                });
            });
        }).show();
    }
    private static String displayRaw(String raw) {
        StringBuilder b=new StringBuilder();
        raw.codePoints().forEach(c->{ if(Character.getType(c)==Character.FORMAT || (Character.isISOControl(c) && c!='\n' && c!='\t')) b.append(String.format("\\u{%04X}",c)); else b.appendCodePoint(c); });
        return b.toString();
    }
    private void startCameraScan() {
        if (!getPackageManager().hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)) {
            Toast.makeText(this,"Bu cihazda kamera bulunamadı. Galeriden QR seçebilirsiniz.",Toast.LENGTH_LONG).show(); return;
        }
        if (checkSelfPermission(Manifest.permission.CAMERA)!=PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA},CAMERA_PERMISSION); return;
        }
        try { startActivityForResult(new Intent(this,CameraScanActivity.class),SCAN); }
        catch (RuntimeException e) { new AlertDialog.Builder(this).setTitle("Kamera açılamadı").setMessage("Kamera başlatılamadı. Galeriden QR seçebilir veya tekrar deneyebilirsiniz.").setPositiveButton("Tamam",null).show(); }
    }
    @Override public void onRequestPermissionsResult(int requestCode,String[] permissions,int[] grantResults) {
        super.onRequestPermissionsResult(requestCode,permissions,grantResults);
        if(requestCode==CAMERA_PERMISSION) {
            if(grantResults.length>0 && grantResults[0]==PackageManager.PERMISSION_GRANTED) startCameraScan();
            else new AlertDialog.Builder(this).setTitle("Kamera izni gerekli").setMessage("QR taramak için kamera izni verin veya galeriden QR seçin.").setNegativeButton("Kapat",null).setPositiveButton("Ayarlar",(d,w)->{
                try { startActivity(new Intent(android.provider.Settings.ACTION_APPLICATION_DETAILS_SETTINGS,Uri.parse("package:"+getPackageName()))); } catch(RuntimeException ignored) {}
            }).show();
        }
    }
    @Override protected void onActivityResult(int request,int result,Intent data) {
        super.onActivityResult(request,result,data);
        if(request==SCAN) {
            if(result==RESULT_OK && data!=null) {generation++; hideImage(); showResult(data.getStringExtra(CameraScanActivity.EXTRA_CONTENT),"Kamera",true);}
            return;
        }
        if(request==PICK && result==RESULT_OK && data!=null && data.getData()!=null) {
            Uri uri=data.getData();
            resetHome(); final int task=++generation;
            Toast.makeText(this,"Görsel inceleniyor…",Toast.LENGTH_SHORT).show();
            worker.execute(()->{
                String decoded=null;
                Bitmap bitmap=null, thumbnail=null;
                try {
                    BitmapFactory.Options opt=new BitmapFactory.Options(); opt.inJustDecodeBounds=true;
                    try(InputStream stream=getContentResolver().openInputStream(uri)) { BitmapFactory.decodeStream(stream,null,opt); }
                    opt.inJustDecodeBounds=false; opt.inSampleSize=1;
                    while(Math.max(opt.outWidth,opt.outHeight)/opt.inSampleSize>2400) opt.inSampleSize*=2;
                    try(InputStream stream=getContentResolver().openInputStream(uri)) { bitmap=BitmapFactory.decodeStream(stream,null,opt); }
                    if(bitmap!=null) {
                        int w=bitmap.getWidth(),h=bitmap.getHeight(); float scale=Math.min(1f,520f/Math.max(w,h)); thumbnail=Bitmap.createScaledBitmap(bitmap,Math.max(1,Math.round(w*scale)),Math.max(1,Math.round(h*scale)),true); if(thumbnail==bitmap)thumbnail=bitmap.copy(Bitmap.Config.ARGB_8888,false); int[] pixels=new int[w*h]; bitmap.getPixels(pixels,0,w,0,0,w,h);
                        RGBLuminanceSource source=new RGBLuminanceSource(w,h,pixels);
                        Map<DecodeHintType,Object> hints=new EnumMap<>(DecodeHintType.class);
                        hints.put(DecodeHintType.POSSIBLE_FORMATS,Collections.singletonList(BarcodeFormat.QR_CODE)); hints.put(DecodeHintType.TRY_HARDER,Boolean.TRUE);
                        MultiFormatReader reader=new MultiFormatReader();
                        try { decoded=reader.decode(new BinaryBitmap(new HybridBinarizer(source)),hints).getText(); } catch(ReaderException e) { decoded=reader.decode(new BinaryBitmap(new HybridBinarizer(source.invert())),hints).getText(); }
                    }
                } catch(Exception e) { /* No readable QR in image */ } finally { if(bitmap!=null) bitmap.recycle(); }
                final String value=decoded; final Bitmap photo=thumbnail; runOnUiThread(()->{if(isDestroyed() || isFinishing() || task!=generation) {if(photo!=null)photo.recycle();return;} if(photo!=null){selectedImage.setImageBitmap(photo);selectedImage.setVisibility(View.VISIBLE);} if(value!=null) showResult(value,"Galeri",true); else Toast.makeText(this,"Görselde okunabilir QR kod bulunamadı.",Toast.LENGTH_LONG).show();});
            });
        }
    }
    @Override protected void onSaveInstanceState(Bundle out) { super.onSaveInstanceState(out); if(!current.isEmpty()) {out.putString("raw",current);out.putString("source",source);} }
    @Override protected void onDestroy() { worker.shutdownNow(); onlineWorker.shutdownNow(); super.onDestroy(); }
    private int dp(float n) { return Math.round(n*getResources().getDisplayMetrics().density); }
    private GradientDrawable shape(int fill,int stroke,int radius) { GradientDrawable d=new GradientDrawable(); d.setColor(fill); d.setCornerRadius(dp(radius)); d.setStroke(dp(1),stroke); return d; }
    private TextView text(String value,int sp,int color,boolean bold) { TextView t=new TextView(this); t.setText(value); t.setTextColor(color); t.setTextSize(sp); if(bold)t.setTypeface(Typeface.DEFAULT,Typeface.BOLD); return t; }
    private void add(LinearLayout parent,View child,int margin) { LinearLayout.LayoutParams p=new LinearLayout.LayoutParams(-1,-2); p.topMargin=dp(margin); parent.addView(child,p); }
    private LinearLayout panel(LinearLayout parent) { LinearLayout p=new LinearLayout(this); p.setOrientation(LinearLayout.VERTICAL); p.setPadding(dp(16),dp(16),dp(16),dp(16)); p.setBackground(shape(WHITE,BORDER,12)); LinearLayout.LayoutParams lp=new LinearLayout.LayoutParams(-1,-2); lp.bottomMargin=dp(12); parent.addView(p,lp); return p; }
    private Button button(String s,int bg,int fg) { Button b=new Button(this); b.setText(s); b.setTextSize(15); b.setTextColor(fg); b.setAllCaps(false); b.setTypeface(Typeface.DEFAULT,Typeface.BOLD); b.setMinHeight(dp(48)); b.setBackground(shape(bg,bg,8)); return b; }
}
