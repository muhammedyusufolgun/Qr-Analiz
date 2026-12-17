package com.olgun.qrguvenlik;

import java.nio.ByteBuffer;

final class QrFrame {
    private QrFrame(){}
    static byte[] copyLuma(ByteBuffer source,int width,int height,int rowStride,int pixelStride) {
        if(source==null || width<=0 || height<=0 || rowStride<=0 || pixelStride<=0 || (long)width*height>32_000_000L) return null;
        ByteBuffer buffer=source.duplicate();
        int base=buffer.position();
        if((long)base+(long)(height-1)*rowStride+(long)(width-1)*pixelStride>=buffer.limit()) return null;
        byte[] out=new byte[width*height];
        for(int y=0;y<height;y++) {
            int row=base+y*rowStride;
            if(pixelStride==1) { buffer.position(row); buffer.get(out,y*width,width); }
            else for(int x=0;x<width;x++) out[y*width+x]=buffer.get(row+x*pixelStride);
        }
        return out;
    }
}
