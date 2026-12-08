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
        // Patch libflutter.so on a background thread (flutter engine must be mapped first).
        // findAndPatch() also installs the connect() GOT hook that redirects port 443
        // to our local TLS proxy on 127.0.0.1:19443, eliminating the need for iptables.
        new Thread(() -> {
            try {
                Thread.sleep(500);
            } catch (InterruptedException ignored) {}
            FlutterPatcher.patch();
            if (FlutterPatcher.isPatched()) {
                MemberMeProxy.startProxy();
            } else {
                Log.w(TAG, "BoringSSL patch failed — /member/me hook inactive");
            }
        }, "locwan-patcher").start();
    }
}
