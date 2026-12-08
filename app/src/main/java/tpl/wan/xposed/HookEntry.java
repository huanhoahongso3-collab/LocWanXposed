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
        // Start proxy immediately — fast with embedded PKCS12, no keygen delay.
        // connect() hook fires ~500ms later; proxy must be ready before first connection.
        new Thread(MemberMeProxy::startProxy, "locwan-proxy").start();

        // Poll until libflutter.so is mapped and patched (max 2s, every 50ms).
        // libflutter.so loads at ~200-500ms after app start; Flutter connects
        // at ~600ms, so we need the hook installed before that.
        new Thread(() -> {
            for (int i = 0; i < 40; i++) {
                try { Thread.sleep(50); } catch (InterruptedException ignored) {}
                FlutterPatcher.patch();
                if (FlutterPatcher.isPatched()) return;
            }
            Log.w(TAG, "BoringSSL patch failed after 2s — /member/me hook inactive");
        }, "locwan-patcher").start();
    }
}
