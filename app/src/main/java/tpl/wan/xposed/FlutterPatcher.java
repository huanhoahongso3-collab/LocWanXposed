package tpl.wan.xposed;

import android.util.Log;

public class FlutterPatcher {
    private static final String TAG = "LocWanPatcher";
    private static boolean patched = false;

    static {
        boolean loaded = false;
        // getCodeSource() is null in Xposed context. Parse the module APK path
        // from the classloader's toString() — it contains "module=<path>/base.apk".
        try {
            String cl = FlutterPatcher.class.getClassLoader().toString();
            int mStart = cl.indexOf("module=");
            if (mStart >= 0) {
                int mEnd = cl.indexOf(",", mStart);
                if (mEnd < 0) mEnd = cl.indexOf("]", mStart);
                String apkPath = cl.substring(mStart + 7, mEnd).trim();
                Log.i(TAG, "Module APK: " + apkPath);
                String moduleDir = apkPath.substring(0, apkPath.lastIndexOf("/") + 1);
                String soPath = moduleDir + "lib/arm64/libflutter_patcher.so";
                Log.i(TAG, "Loading .so from: " + soPath);
                System.load(soPath);
                loaded = true;
                Log.i(TAG, "Loaded native lib via module dir");
            }
        } catch (Throwable e) {
            Log.w(TAG, "Module dir load failed: " + e.getMessage());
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

    private static int patchAttempts = 0;

    public static void patch() {
        if (patched) return;
        patchAttempts++;
        Log.d(TAG, "patch() attempt #" + patchAttempts);
        try {
            long result = findAndPatch();
            if (result >= 0) {
                Log.i(TAG, "BoringSSL patched at offset 0x" + Long.toHexString(result)
                    + " (attempt #" + patchAttempts + ")");
                patched = true;
            } else {
                // Only log every 5th failure to avoid flooding
                if (patchAttempts % 5 == 1) {
                    Log.w(TAG, "patch() attempt #" + patchAttempts + " returned code=" + result
                        + " (libflutter.so may not be mapped yet)");
                }
            }
        } catch (Throwable t) {
            Log.e(TAG, "patch() attempt #" + patchAttempts + " threw: " + t.getMessage(), t);
        }
    }

    public static boolean isPatched() { return patched; }

    private static native long findAndPatch();
}
