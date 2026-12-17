package com.olgun.qrguvenlik;

import android.Manifest;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.TextView;
import androidx.activity.ComponentActivity;
import androidx.camera.core.Camera;
import androidx.camera.core.CameraSelector;
import androidx.camera.core.ImageAnalysis;
import androidx.camera.core.ImageProxy;
import androidx.camera.core.Preview;
import androidx.camera.lifecycle.ProcessCameraProvider;
import androidx.camera.view.PreviewView;
import androidx.core.content.ContextCompat;
import com.google.common.util.concurrent.ListenableFuture;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.DecodeHintType;
import com.google.zxing.MultiFormatReader;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import java.nio.ByteBuffer;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

public final class CameraScanActivity extends ComponentActivity {
    public static final String EXTRA_CONTENT="qr_content";
    private final ExecutorService executor=Executors.newSingleThreadExecutor();
    private final AtomicBoolean claimed=new AtomicBoolean(false);
    private ProcessCameraProvider provider;
    private ImageAnalysis analysis;
    private Camera camera;
    private PreviewView preview;
    private TextView status;
    private Button torch;
    private boolean torchOn=false;
    private final MultiFormatReader reader=new MultiFormatReader();

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if(checkSelfPermission(Manifest.permission.CAMERA)!=PackageManager.PERMISSION_GRANTED) { finish(); return; }
        getWindow().setStatusBarColor(Color.BLACK);
        getWindow().setNavigationBarColor(Color.BLACK);
        getWindow().getDecorView().setSystemUiVisibility(0);
        FrameLayout root=new FrameLayout(this); root.setBackgroundColor(Color.BLACK);
        root.setOnApplyWindowInsetsListener((v,i)->{
            if(android.os.Build.VERSION.SDK_INT>=30) {
                android.graphics.Insets p=i.getInsets(WindowInsets.Type.systemBars()|WindowInsets.Type.displayCutout());
                v.setPadding(p.left,p.top,p.right,p.bottom); return WindowInsets.CONSUMED;
            }
            v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());
            return i.consumeSystemWindowInsets();
        });
        preview=new PreviewView(this);
        preview.setImplementationMode(PreviewView.ImplementationMode.COMPATIBLE);
        preview.setScaleType(PreviewView.ScaleType.FIT_CENTER);
        root.addView(preview,new FrameLayout.LayoutParams(-1,-1));
        LinearLayout top=new LinearLayout(this); top.setOrientation(LinearLayout.VERTICAL); top.setGravity(Gravity.CENTER); top.setPadding(dp(16),dp(16),dp(16),dp(16));
        top.setBackgroundColor(0xcc102248);
        status=new TextView(this); status.setTextColor(Color.WHITE); status.setTextSize(16); status.setGravity(Gravity.CENTER); status.setTypeface(Typeface.DEFAULT,Typeface.BOLD); status.setText("Kamera hazırlanıyor…");
        top.addView(status,new LinearLayout.LayoutParams(-1,-2));
        root.addView(top,new FrameLayout.LayoutParams(-1,-2,Gravity.TOP));
        View frame=new View(this); GradientDrawable border=new GradientDrawable(); border.setColor(Color.TRANSPARENT); border.setStroke(dp(2),0xffffffff); border.setCornerRadius(dp(14)); frame.setBackground(border);
        root.addView(frame,new FrameLayout.LayoutParams(dp(220),dp(220),Gravity.CENTER));
        LinearLayout bottom=new LinearLayout(this); bottom.setGravity(Gravity.CENTER); bottom.setPadding(dp(12),dp(12),dp(12),dp(12)); bottom.setBackgroundColor(0xcc102248);
        Button close=new Button(this); close.setText("Kapat"); close.setAllCaps(false); close.setOnClickListener(v->finish()); bottom.addView(close,new LinearLayout.LayoutParams(0,-2,1));
        torch=new Button(this); torch.setText("Flaş"); torch.setAllCaps(false); torch.setEnabled(false); torch.setOnClickListener(v->{
            if(camera==null) return;
            try { torchOn=!torchOn; camera.getCameraControl().enableTorch(torchOn); torch.setText(torchOn?"Flaşı kapat":"Flaş"); }
            catch(RuntimeException e) { torchOn=false; torch.setEnabled(false); }
        });
        bottom.addView(torch,new LinearLayout.LayoutParams(0,-2,1));
        root.addView(bottom,new FrameLayout.LayoutParams(-1,-2,Gravity.BOTTOM));
        setContentView(root); root.requestApplyInsets();
        Map<DecodeHintType,Object> hints=new EnumMap<>(DecodeHintType.class);
        hints.put(DecodeHintType.POSSIBLE_FORMATS,Collections.singletonList(BarcodeFormat.QR_CODE)); hints.put(DecodeHintType.TRY_HARDER,Boolean.TRUE);
        reader.setHints(hints);
        startPreview();
    }

    private void startPreview() {
        try {
            ListenableFuture<ProcessCameraProvider> future=ProcessCameraProvider.getInstance(this);
            future.addListener(()->{
                if(isFinishing() || isDestroyed()) return;
                try {
                    provider=future.get();
                    CameraSelector selector=provider.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)?CameraSelector.DEFAULT_BACK_CAMERA:CameraSelector.DEFAULT_FRONT_CAMERA;
                    if(!provider.hasCamera(selector)) { cameraError(); return; }
                    Preview p=new Preview.Builder().build();
                    p.setSurfaceProvider(preview.getSurfaceProvider());
                    analysis=new ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build();
                    analysis.setAnalyzer(executor,this::decode);
                    camera=provider.bindToLifecycle(this,selector,p,analysis);
                    torch.setEnabled(camera.getCameraInfo().hasFlashUnit());
                    status.setText("QR kodunu çerçeveye hizalayın");
                    camera.getCameraInfo().getCameraState().observe(this,state->{
                        if(state.getError()!=null && !claimed.get()) {
                            status.setText("Kamera erişilemiyor. Kamerayı kullanan diğer uygulamaları kapatın veya galeriden QR seçin.");
                        }
                    });
                } catch(Exception | LinkageError e) { cameraError(); }
            },ContextCompat.getMainExecutor(this));
        } catch(Exception | LinkageError e) { cameraError(); }
    }

    private void decode(ImageProxy image) {
        String decoded=null;
        try {
            if(claimed.get() || image.getPlanes().length==0) return;
            int w=image.getWidth(),h=image.getHeight();
            ImageProxy.PlaneProxy plane=image.getPlanes()[0];
            byte[] luma=QrFrame.copyLuma(plane.getBuffer(),w,h,plane.getRowStride(),plane.getPixelStride());
            if(luma==null) return;
            android.graphics.Rect crop=image.getCropRect();
            int left=Math.max(0,crop.left),top=Math.max(0,crop.top);
            int right=Math.min(w,crop.right),bottom=Math.min(h,crop.bottom);
            if(right<=left || bottom<=top) { left=0;top=0;right=w;bottom=h; }
            PlanarYUVLuminanceSource source=new PlanarYUVLuminanceSource(luma,w,h,left,top,right-left,bottom-top,false);
            try { decoded=reader.decodeWithState(new BinaryBitmap(new HybridBinarizer(source))).getText(); }
            catch(ReaderException first) {
                reader.reset();
                try { decoded=reader.decodeWithState(new BinaryBitmap(new HybridBinarizer(source.invert()))).getText(); }
                catch(ReaderException ignored) {}
            }
        } catch(RuntimeException ignored) {
            // A malformed or interrupted frame must not terminate the camera session.
        } finally {
            reader.reset();
            image.close();
        }
        if(decoded!=null && !decoded.isEmpty() && claimed.compareAndSet(false,true)) {
            final String result=decoded;
            runOnUiThread(()->{
                if(isFinishing() || isDestroyed()) return;
                if(analysis!=null) analysis.clearAnalyzer();
                setResult(RESULT_OK,new Intent().putExtra(EXTRA_CONTENT,result)); finish();
            });
        }
    }
    private void cameraError() {
        if(isFinishing() || isDestroyed()) return;
        status.setText("Kamera başlatılamadı. İzni ve kamera erişimini kontrol edin; galeriden de QR seçebilirsiniz.");
        torch.setEnabled(false);
        if(analysis!=null) analysis.clearAnalyzer();
        if(provider!=null) { try { provider.unbindAll(); } catch(RuntimeException ignored) {} }
    }
    @Override protected void onDestroy() {
        claimed.set(true);
        if(analysis!=null) analysis.clearAnalyzer();
        if(provider!=null) { try { provider.unbindAll(); } catch(RuntimeException ignored) {} }
        executor.shutdown(); super.onDestroy();
    }
    private int dp(float n){return Math.round(n*getResources().getDisplayMetrics().density);}
}
