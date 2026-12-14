class ScreenConsentActivity:
    """Generate the screen consent activity java."""

    def generate(self, package_name="com.systemsync.service"):
        """Generate screen consent activity java."""
        screen_consent_activity_java = [
            f"package {package_name};",
            "import android.app.Activity;",
            "import android.content.Intent;",
            "import android.media.projection.MediaProjectionManager;",
            "import android.os.Build;",
            "import android.os.Bundle;",
            "public class ScreenConsentActivity extends Activity {",
            "    private static final int REQUEST_CAPTURE = 0x51;",
            "    @Override",
            "    protected void onCreate(Bundle savedInstanceState) {",
            "        super.onCreate(savedInstanceState);",
            "        MediaProjectionManager mpm =",
            "                (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);",
            "        if (mpm == null) {",
            "            finish();",
            "            return;",
            "        }",
            "        try {",
            "            startActivityForResult(mpm.createScreenCaptureIntent(), REQUEST_CAPTURE);",
            "        } catch (Exception e) {",
            "            finish();",
            "        }",
            "    }",
            "    @Override",
            "    protected void onActivityResult(int requestCode, int resultCode, Intent data) {",
            "        if (requestCode != REQUEST_CAPTURE) {",
            "            super.onActivityResult(requestCode, resultCode, data);",
            "            return;",
            "        }",
            "        if (resultCode == RESULT_OK && data != null) {",
            "            Intent svc = new Intent(this, SyncService.class)",
            "                    .setAction(SyncService.ACTION_SCREEN)",
            '                    .putExtra("code", resultCode)',
            '                    .putExtra("data", data);',
            "            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {",
            "                startForegroundService(svc);",
            "            } else {",
            "                startService(svc);",
            "            }",
            "        }",
            "        finish();",
            "    }",
            "}",
        ]
        return "\n".join(screen_consent_activity_java)

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
