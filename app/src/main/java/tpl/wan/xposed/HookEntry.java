package tpl.wan.xposed;

import android.app.Application;
import android.content.Context;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

import java.io.File;
import java.io.IOException;

public class HookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "LocWanHook";
    private static final String TARGET_PKG = "com.quang2k6.locketwan";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PKG)) return;
        Log.i(TAG, "Hooking " + TARGET_PKG);

        XposedHelpers.findAndHookMethod(
            Application.class, "onCreate",
            new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    Context ctx = (Context) param.thisObject;
                    onAppCreated(ctx);
                }
            }
        );
    }

    private void onAppCreated(Context ctx) {
        // 1. Patch libflutter.so BoringSSL cert check (runs on background thread
        //    since libflutter.so must be fully mapped first)
        new Thread(() -> {
            try {
                Thread.sleep(500); // let flutter engine initialize
            } catch (InterruptedException ignored) {}
            FlutterPatcher.patch();
            if (FlutterPatcher.isPatched()) {
                setupIptables();
                MemberMeProxy.startProxy();
            } else {
                Log.w(TAG, "BoringSSL patch failed — /member/me hook inactive");
            }
        }, "locwan-patcher").start();
    }

    private static String findSu() {
        String[] candidates = {
            "/system/bin/su", "/system/xbin/su", "/sbin/su",
            "/su/bin/su", "/data/adb/su"
        };
        // File.exists() may return false for su due to SELinux; test by exec instead
        for (String c : candidates) {
            try {
                Process p = Runtime.getRuntime().exec(new String[]{c, "-c", "exit 0"});
                int exit = p.waitFor();
                Log.i(TAG, "su candidate " + c + " exit=" + exit);
                if (exit == 0) return c;
            } catch (IOException ignored) {
                // exec failed — not this path
            } catch (Exception ignored) {}
        }
        return "su";
    }

    /**
     * Redirect api.locket-wan.top:443 to our local proxy on 127.0.0.1:19443.
     * Requires root (available since LSposed requires Magisk).
     */
    private void setupIptables() {
        String[] rules = {
            // Avoid duplicate rules
            "iptables -t nat -D OUTPUT -p tcp -d api.locket-wan.top --dport 443 -j REDIRECT --to-port 19443 2>/dev/null || true",
            "iptables -t nat -A OUTPUT -p tcp -d api.locket-wan.top --dport 443 -j REDIRECT --to-port 19443",
            // Also handle IPv6 just in case
            "ip6tables -t nat -D OUTPUT -p tcp -d api.locket-wan.top --dport 443 -j REDIRECT --to-port 19443 2>/dev/null || true",
        };
        String su = findSu();
        Log.i(TAG, "Using su: " + su);
        for (String rule : rules) {
            try {
                Process p = Runtime.getRuntime().exec(new String[]{su, "-c", rule});
                p.waitFor();
                Log.i(TAG, "iptables: exit=" + p.exitValue());
            } catch (Exception e) {
                Log.e(TAG, "iptables error: " + e.getMessage());
            }
        }
    }
}
