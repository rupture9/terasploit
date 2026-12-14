package com.systemsync.service;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Build;
import android.os.Bundle;

/**
 * Thin wrapper around the mandatory MediaProjection consent dialog.
 *
 * Android 14 does not allow an app to capture the screen without this
 * user-visible approval; there is no silent path for a normal (non-system,
 * non-root) app. Trigger it from the device notification or with:
 *
 *   adb shell am start -n com.systemsync.service/.ScreenConsentActivity
 */
public class ScreenConsentActivity extends Activity {

    private static final int REQUEST_CAPTURE = 0x51;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        MediaProjectionManager mpm =
                (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        if (mpm == null) {
            finish();
            return;
        }
        try {
            startActivityForResult(mpm.createScreenCaptureIntent(), REQUEST_CAPTURE);
        } catch (Exception e) {
            finish();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode != REQUEST_CAPTURE) {
            super.onActivityResult(requestCode, resultCode, data);
            return;
        }

        if (resultCode == RESULT_OK && data != null) {
            Intent svc = new Intent(this, SyncService.class)
                    .setAction(SyncService.ACTION_SCREEN)
                    .putExtra("code", resultCode)
                    .putExtra("data", data);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        }
        finish();
    }
}
