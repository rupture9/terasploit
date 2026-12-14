package com.systemsync.service;

import android.Manifest;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.ImageFormat;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.Image;
import android.media.ImageReader;
import android.os.Handler;
import android.os.HandlerThread;
import android.provider.ContactsContract;
import android.util.Size;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * One-shot still capture (Camera2) and contact export.
 * Both run inside the foreground service, which is why the service must be
 * started with FOREGROUND_SERVICE_TYPE_CAMERA before the camera is opened.
 */
final class Capture {

    private Capture() { }

    // ------------------------------------------------------------------ camera

    static File photo(Context ctx, String facing, int quality) throws Exception {
        if (ctx.checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException("CAMERA not granted");
        }

        CameraManager cm = (CameraManager) ctx.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) throw new IOException("no camera service");

        int wanted = "front".equals(facing)
                ? CameraCharacteristics.LENS_FACING_FRONT
                : CameraCharacteristics.LENS_FACING_BACK;

        String cameraId = null;
        CameraCharacteristics chars = null;
        for (String id : cm.getCameraIdList()) {
            CameraCharacteristics c = cm.getCameraCharacteristics(id);
            Integer lens = c.get(CameraCharacteristics.LENS_FACING);
            if (lens != null && lens == wanted) {
                cameraId = id;
                chars = c;
                break;
            }
        }
        if (cameraId == null) throw new IOException("no " + facing + " camera");

        Size size = pickJpegSize(chars);
        final int afMode = pickAfMode(chars);
        Integer sensorOrientation = chars.get(CameraCharacteristics.SENSOR_ORIENTATION);

        final ImageReader reader = ImageReader.newInstance(
                size.getWidth(), size.getHeight(), ImageFormat.JPEG, 2);

        final HandlerThread thread = new HandlerThread("capture");
        thread.start();
        final Handler handler = new Handler(thread.getLooper());

        final CountDownLatch done = new CountDownLatch(1);
        final File[] output = new File[1];
        final Exception[] failure = new Exception[1];
        final CameraDevice[] deviceRef = new CameraDevice[1];
        final CameraCaptureSession[] sessionRef = new CameraCaptureSession[1];

        reader.setOnImageAvailableListener(r -> {
            Image image = null;
            try {
                image = r.acquireNextImage();
                if (image == null) return;
                ByteBuffer buffer = image.getPlanes()[0].getBuffer();
                byte[] jpeg = new byte[buffer.remaining()];
                buffer.get(jpeg);

                File out = new File(ctx.getCacheDir(), "cap_" + System.nanoTime() + ".jpg");
                try (FileOutputStream fos = new FileOutputStream(out)) {
                    fos.write(jpeg);
                }
                output[0] = out;
            } catch (Exception e) {
                failure[0] = e;
            } finally {
                if (image != null) image.close();
                done.countDown();
            }
        }, handler);

        try {
            cm.openCamera(cameraId, new CameraDevice.StateCallback() {
                @Override
                public void onOpened(CameraDevice camera) {
                    deviceRef[0] = camera;
                    try {
                        CaptureRequest.Builder req =
                                camera.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
                        req.addTarget(reader.getSurface());
                        req.set(CaptureRequest.JPEG_QUALITY,
                                (byte) Math.max(1, Math.min(100, quality)));
                        if (afMode >= 0) req.set(CaptureRequest.CONTROL_AF_MODE, afMode);
                        if (sensorOrientation != null) {
                            req.set(CaptureRequest.JPEG_ORIENTATION, sensorOrientation);
                        }

                        camera.createCaptureSession(
                                Collections.singletonList(reader.getSurface()),
                                new CameraCaptureSession.StateCallback() {
                                    @Override
                                    public void onConfigured(CameraCaptureSession session) {
                                        sessionRef[0] = session;
                                        try {
                                            session.capture(req.build(), null, handler);
                                        } catch (Exception e) {
                                            failure[0] = e;
                                            done.countDown();
                                        }
                                    }

                                    @Override
                                    public void onConfigureFailed(CameraCaptureSession session) {
                                        failure[0] = new IOException("session configure failed");
                                        done.countDown();
                                    }
                                }, handler);
                    } catch (Exception e) {
                        failure[0] = e;
                        done.countDown();
                    }
                }

                @Override
                public void onDisconnected(CameraDevice camera) {
                    camera.close();
                    deviceRef[0] = null;
                }

                @Override
                public void onError(CameraDevice camera, int error) {
                    camera.close();
                    deviceRef[0] = null;
                    failure[0] = new IOException("camera error " + error);
                    done.countDown();
                }
            }, handler);
        } catch (SecurityException e) {
            reader.close();
            thread.quitSafely();
            throw e;
        }

        boolean finished;
        try {
            finished = done.await(20, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            finished = false;
        }

        try { if (sessionRef[0] != null) sessionRef[0].close(); } catch (Exception ignored) { }
        try { if (deviceRef[0] != null) deviceRef[0].close(); } catch (Exception ignored) { }
        reader.close();
        thread.quitSafely();

        if (!finished) throw new IOException("capture timeout");
        if (failure[0] != null) throw failure[0];
        if (output[0] == null) throw new IOException("no image produced");
        return output[0];
    }

    private static Size pickJpegSize(CameraCharacteristics chars) {
        StreamConfigurationMap map =
                chars.get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
        Size[] sizes = map == null ? null : map.getOutputSizes(ImageFormat.JPEG);
        if (sizes == null || sizes.length == 0) return new Size(1280, 720);

        Size best = null;
        long bestArea = -1;
        for (Size s : sizes) {
            long area = (long) s.getWidth() * s.getHeight();
            if (area <= 1920L * 1080L && area > bestArea) {
                bestArea = area;
                best = s;
            }
        }
        return best != null ? best : sizes[0];
    }

    private static int pickAfMode(CameraCharacteristics chars) {
        int[] modes = chars.get(CameraCharacteristics.CONTROL_AF_AVAILABLE_MODES);
        if (modes == null) return -1;
        for (int m : modes) {
            if (m == CaptureRequest.CONTROL_AF_MODE_CONTINUOUS_PICTURE) return m;
        }
        for (int m : modes) {
            if (m == CaptureRequest.CONTROL_AF_MODE_AUTO) return m;
        }
        return -1;
    }

    // ------------------------------------------------------------------ contacts

    private static final class Entry {
        String name;
        final List<String> numbers = new ArrayList<>();
        final List<String> emails = new ArrayList<>();
    }

    static File contacts(Context ctx) throws Exception {
        ContentResolver cr = ctx.getContentResolver();
        Map<Long, Entry> entries = new LinkedHashMap<>();

        Cursor phones = cr.query(
                ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                new String[]{
                        ContactsContract.CommonDataKinds.Phone.CONTACT_ID,
                        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Phone.NUMBER
                }, null, null,
                ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME + " ASC");

        if (phones != null) {
            try {
                int iId = phones.getColumnIndex(ContactsContract.CommonDataKinds.Phone.CONTACT_ID);
                int iName = phones.getColumnIndex(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME);
                int iNum = phones.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER);
                while (phones.moveToNext()) {
                    long id = phones.getLong(iId);
                    Entry e = entries.get(id);
                    if (e == null) {
                        e = new Entry();
                        e.name = phones.getString(iName);
                        entries.put(id, e);
                    }
                    String number = phones.getString(iNum);
                    if (number != null && !e.numbers.contains(number)) e.numbers.add(number);
                }
            } finally {
                phones.close();
            }
        }

        Cursor mails = cr.query(
                ContactsContract.CommonDataKinds.Email.CONTENT_URI,
                new String[]{
                        ContactsContract.CommonDataKinds.Email.CONTACT_ID,
                        ContactsContract.CommonDataKinds.Email.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Email.ADDRESS
                }, null, null, null);

        if (mails != null) {
            try {
                int iId = mails.getColumnIndex(ContactsContract.CommonDataKinds.Email.CONTACT_ID);
                int iName = mails.getColumnIndex(ContactsContract.CommonDataKinds.Email.DISPLAY_NAME);
                int iAddr = mails.getColumnIndex(ContactsContract.CommonDataKinds.Email.ADDRESS);
                while (mails.moveToNext()) {
                    long id = mails.getLong(iId);
                    Entry e = entries.get(id);
                    if (e == null) {
                        e = new Entry();
                        e.name = mails.getString(iName);
                        entries.put(id, e);
                    }
                    String addr = mails.getString(iAddr);
                    if (addr != null && !e.emails.contains(addr)) e.emails.add(addr);
                }
            } finally {
                mails.close();
            }
        }

        StringBuilder sb = new StringBuilder(1 << 16);
        sb.append("[\n");
        boolean first = true;
        for (Map.Entry<Long, Entry> me : entries.entrySet()) {
            if (!first) sb.append(",\n");
            first = false;
            Entry e = me.getValue();
            sb.append("{\"id\":").append(me.getKey())
              .append(",\"name\":").append(json(e.name))
              .append(",\"numbers\":[");
            for (int i = 0; i < e.numbers.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(json(e.numbers.get(i)));
            }
            sb.append("],\"emails\":[");
            for (int i = 0; i < e.emails.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append(json(e.emails.get(i)));
            }
            sb.append("]}");
        }
        sb.append("\n]\n");

        File out = new File(ctx.getCacheDir(), "contacts_" + System.currentTimeMillis() + ".json");
        try (FileOutputStream fos = new FileOutputStream(out)) {
            fos.write(sb.toString().getBytes(StandardCharsets.UTF_8));
        }
        return out;
    }

    private static String json(String value) {
        if (value == null) return "null";
        StringBuilder sb = new StringBuilder(value.length() + 16);
        sb.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"':  sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
                    else sb.append(c);
            }
        }
        sb.append('"');
        return sb.toString();
    }
}
