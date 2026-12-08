package com.quang2k6.locwanxposed;

import android.util.Log;

public class FlutterPatcher {
    private static final String TAG = "LocWanPatcher";
    private static boolean patched = false;

    static {
        try {
            System.loadLibrary("flutter_patcher");
        } catch (UnsatisfiedLinkError e) {
            Log.e(TAG, "Failed to load native lib: " + e.getMessage());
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
