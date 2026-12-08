package tpl.wan.xposed;

import android.util.Log;

public class FlutterPatcher {
    private static final String TAG = "LocWanPatcher";
    private static boolean patched = false;

    static {
        boolean loaded = false;
        // Try loading by absolute path from the module APK's lib directory first.
        // System.loadLibrary resolves against the target app's native paths, not ours.
        try {
            String apkPath = FlutterPatcher.class.getProtectionDomain()
                    .getCodeSource().getLocation().getPath();
            Log.i(TAG, "Module APK path: " + apkPath);
            String soPath = apkPath.replace("base.apk", "lib/arm64/libflutter_patcher.so");
            Log.i(TAG, "Trying System.load: " + soPath);
            System.load(soPath);
            loaded = true;
            Log.i(TAG, "Loaded native lib via absolute path");
        } catch (Throwable e) {
            Log.w(TAG, "Absolute path load failed: " + e.getMessage());
        }
        if (!loaded) {
            try {
                System.loadLibrary("flutter_patcher");
                loaded = true;
                Log.i(TAG, "Loaded native lib via loadLibrary");
            } catch (UnsatisfiedLinkError e) {
                Log.e(TAG, "Failed to load native lib: " + e.getMessage());
            }
        }
    }

    public static void patch() {
        if (patched) return;
        try {
            long result = findAndPatch();
            if (result >= 0) {
                Log.i(TAG, "BoringSSL patched at offset 0x" + Long.toHexString(result));
                patched = true;
            } else {
                Log.e(TAG, "Patch failed, code=" + result);
            }
        } catch (Throwable t) {
            Log.e(TAG, "Patch error: " + t.getMessage());
        }
    }

    public static boolean isPatched() { return patched; }

    private static native long findAndPatch();
}
