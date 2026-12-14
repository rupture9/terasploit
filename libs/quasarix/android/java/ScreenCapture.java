package com.systemsync.service;

import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.DisplayMetrics;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;

/**
 * Screen capture through MediaProjection.
 *
 * Android 14 requirements implemented here:
 *  - the foreground service runs with FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION
 *    before getMediaProjection()/createVirtualDisplay() are called;
 *  - MediaProjection.registerCallback() is called before createVirtualDisplay();
 *  - a fresh user consent token is required for every new projection session.
 */
final class ScreenCapture {

    private static final Object LOCK = new Object();

    private static MediaProjection projection;
    private static VirtualDisplay display;
    private static ImageReader reader;
    private static HandlerThread thread;

    private static volatile byte[] latest;
    private static volatile long latestAt;

    private static int width;
    private static int height;

    private ScreenCapture() { }

    static boolean ready() {
        return projection != null && reader != null;
    }

    static void start(Context ctx, int resultCode, Intent data) throws Exception {
        MediaProjectionManager mpm =
                (MediaProjectionManager) ctx.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (mpm == null) throw new IOException("no projection service");

        MediaProjection mp = mpm.getMediaProjection(resultCode, data);
        if (mp == null) throw new IOException("consent denied");

        synchronized (LOCK) {
            stopLocked();
            latest = null;
            latestAt = 0L;

            DisplayMetrics dm = ctx.getResources().getDisplayMetrics();
            width = dm.widthPixels;
            height = dm.heightPixels;
            int dpi = dm.densityDpi;

            thread = new HandlerThread("screen");
            thread.start();
            Handler handler = new Handler(thread.getLooper());

            reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 3);
            reader.setOnImageAvailableListener(r -> {
                Image image = null;
                try {
                    image = r.acquireLatestImage();
                    if (image == null) return;
                    long now = System.currentTimeMillis();
                    if (now - latestAt < 250L) return;   // throttle to ~4 fps
                    latest = toJpeg(image);
                    latestAt = now;
                } catch (Exception ignored) {
                } finally {
                    if (image != null) image.close();
                }
            }, handler);

            // Mandatory before createVirtualDisplay() on Android 14.
            mp.registerCallback(new MediaProjection.Callback() {
                @Override
                public void onStop() {
                    stop();
                }
            }, handler);

            display = mp.createVirtualDisplay("sync", width, height, dpi,
                    DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                    reader.getSurface(), null, handler);
            projection = mp;
        }
    }

    static File grab(Context ctx, long timeoutMs) throws Exception {
        if (!ready()) return null;

        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            byte[] frame = latest;
            if (frame != null) {
                File out = new File(ctx.getCacheDir(),
                        "screen_" + System.currentTimeMillis() + ".jpg");
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(frame);
                }
                return out;
            }
            Thread.sleep(100L);
        }
        return null;
    }

    static void stop() {
        synchronized (LOCK) {
            stopLocked();
        }
    }

    private static void stopLocked() {
        try { if (display != null) display.release(); } catch (Exception ignored) { }
        display = null;
        try { if (reader != null) reader.close(); } catch (Exception ignored) { }
        reader = null;
        try { if (projection != null) projection.stop(); } catch (Exception ignored) { }
        projection = null;
        if (thread != null) {
            thread.quitSafely();
            thread = null;
        }
        latest = null;
    }

    private static byte[] toJpeg(Image image) throws Exception {
        Image.Plane plane = image.getPlanes()[0];
        ByteBuffer buffer = plane.getBuffer();

        int pixelStride = plane.getPixelStride();
        int rowStride = plane.getRowStride();
        int rowPadding = rowStride - pixelStride * image.getWidth();
        int paddedWidth = image.getWidth() + rowPadding / pixelStride;

        Bitmap padded = Bitmap.createBitmap(paddedWidth, image.getHeight(), Bitmap.Config.ARGB_8888);
        padded.copyPixelsFromBuffer(buffer);

        Bitmap cropped = Bitmap.createBitmap(padded, 0, 0, image.getWidth(), image.getHeight());
        ByteArrayOutputStream bos = new ByteArrayOutputStream(1 << 20);
        cropped.compress(Bitmap.CompressFormat.JPEG, 80, bos);

        padded.recycle();
        cropped.recycle();

        return bos.toByteArray();
    }
}
