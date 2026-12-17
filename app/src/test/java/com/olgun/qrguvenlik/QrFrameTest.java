package com.olgun.qrguvenlik;
import org.junit.Test;
import java.nio.ByteBuffer;
import static org.junit.Assert.*;
public class QrFrameTest {
 @Test public void paddedRows(){ assertArrayEquals(new byte[]{1,2,3,4},QrFrame.copyLuma(ByteBuffer.wrap(new byte[]{1,2,99,3,4}),2,2,3,1)); }
 @Test public void spacedPixels(){ assertArrayEquals(new byte[]{1,2,3,4},QrFrame.copyLuma(ByteBuffer.wrap(new byte[]{1,99,2,99,3,99,4}),2,2,4,2)); }
 @Test public void truncated(){ assertNull(QrFrame.copyLuma(ByteBuffer.wrap(new byte[]{1,2,3}),2,2,3,1)); }
 @Test public void position(){ ByteBuffer b=ByteBuffer.wrap(new byte[]{0,1,2,3,4}); b.position(1); assertArrayEquals(new byte[]{1,2,3,4},QrFrame.copyLuma(b,2,2,2,1)); }
}
