package com.systemsync.service;

import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.Settings;

import java.util.ArrayList;
import java.util.List;

public class MainActivity extends Activity {

    private static final int REQUEST_PERMISSIONS = 1;
    private static final int REQUEST_STORAGE = 2;

    /** Guards against re-opening Settings every time the activity is recreated. */
    private boolean storagePrompted = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Intent svc = new Intent(this, SyncService.class);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(svc);
        } else {
            startService(svc);
        }

        if (savedInstanceState != null) {
            storagePrompted = savedInstanceState.getBoolean("storagePrompted", false);
        }

        List<String> missing = new ArrayList<>();
        addIfMissing(missing, android.Manifest.permission.CAMERA);
        addIfMissing(missing, android.Manifest.permission.READ_CONTACTS);

        if (Build.VERSION.SDK_INT >= 33) {
            addIfMissing(missing, android.Manifest.permission.POST_NOTIFICATIONS);
            addIfMissing(missing, "android.permission.READ_MEDIA_IMAGES");
            addIfMissing(missing, "android.permission.READ_MEDIA_VIDEO");
            addIfMissing(missing, "android.permission.READ_MEDIA_AUDIO");
        } else if (Build.VERSION.SDK_INT < 30) {
            addIfMissing(missing, android.Manifest.permission.READ_EXTERNAL_STORAGE);
            addIfMissing(missing, android.Manifest.permission.WRITE_EXTERNAL_STORAGE);
        }

        if (missing.isEmpty()) {
            continueSetup();
        } else {
            requestPermissions(missing.toArray(new String[0]), REQUEST_PERMISSIONS);
        }
    }

    @Override
    protected void onSaveInstanceState(Bundle out) {
        super.onSaveInstanceState(out);
        out.putBoolean("storagePrompted", storagePrompted);
    }

    private void addIfMissing(List<String> list, String permission) {
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            list.add(permission);
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (requestCode == REQUEST_PERMISSIONS) {
            continueSetup();
        } else {
            super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        }
    }

    /**
     * Runtime permissions are done; now the all-files grant (if needed), then the
     * battery exemption. All-files access cannot be requested like a normal
     * permission — it is a switch on a Settings page, so we send the user there.
     */
    private void continueSetup() {
        if (!storageGranted() && !storagePrompted) {
            storagePrompted = true;
            if (openAllFilesSettings()) return;
        }
        askBatteryExemption();
        finish();
    }

    private boolean storageGranted() {
        if (Build.VERSION.SDK_INT >= 30) {
            try {
                return Environment.isExternalStorageManager();
            } catch (Exception e) {
                return false;
            }
        }
        return checkSelfPermission(android.Manifest.permission.WRITE_EXTERNAL_STORAGE)
                == PackageManager.PERMISSION_GRANTED;
    }

    private boolean openAllFilesSettings() {
        if (Build.VERSION.SDK_INT < 30) return false;
        try {
            startActivityForResult(new Intent(
                    Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                    Uri.parse("package:" + getPackageName())), REQUEST_STORAGE);
            return true;
        } catch (Exception ignored) {
            // some builds do not carry the per-app page
        }
        try {
            startActivityForResult(
                    new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),
                    REQUEST_STORAGE);
            return true;
        } catch (Exception ignored) {
            // no Settings handler at all; fall through to the battery prompt
        }
        return false;
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQUEST_STORAGE) {
            askBatteryExemption();
            finish();
        } else {
            super.onActivityResult(requestCode, resultCode, data);
        }
    }

    private void askBatteryExemption() {
        try {
            Intent intent = new Intent(
                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                    Uri.parse("package:" + getPackageName()));
            startActivity(intent);
        } catch (Exception ignored) {
            // no handler on this build; whitelist over adb instead
        }
    }
}
