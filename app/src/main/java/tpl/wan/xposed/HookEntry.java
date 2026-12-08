package tpl.wan.xposed;

import android.app.Application;
import android.content.Context;
import android.util.Log;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "LocWanHook";
    private static final String TARGET_PKG = "com.quang2k6.locketwan";

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PKG)) return;
        Log.i(TAG, "=== LocWanXposed loaded into " + TARGET_PKG + " ===");
        Log.i(TAG, "  classLoader=" + lpparam.classLoader);
        Log.i(TAG, "  appInfo=" + lpparam.appInfo);

        XposedHelpers.findAndHookMethod(
            Application.class, "onCreate",
            new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    onAppCreated((Context) param.thisObject);
                }
            }
        );
    }

    private void onAppCreated(Context ctx) {
        Log.i(TAG, "onAppCreated — starting proxy thread");
        new Thread(MemberMeProxy::startProxy, "locwan-proxy").start();

        Log.i(TAG, "onAppCreated — starting FlutterPatcher poll thread");
        new Thread(() -> {
            for (int i = 0; i < 40; i++) {
                try { Thread.sleep(50); } catch (InterruptedException ignored) {}
                FlutterPatcher.patch();
                if (FlutterPatcher.isPatched()) {
                    Log.i(TAG, "BoringSSL patched on attempt " + (i + 1));
                    return;
                }
            }
            Log.e(TAG, "BoringSSL patch FAILED after 40 attempts (2s) — SSL interception inactive");
        }, "locwan-patcher").start();
    }
}
