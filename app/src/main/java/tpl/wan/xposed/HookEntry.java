package tpl.wan.xposed;

import android.app.Application;
import android.content.Context;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage;

public class HookEntry implements IXposedHookLoadPackage {
    private static final String TAG = "LocWanHook";
    private static final String TARGET_PKG = "com.quang2k6.locketwan";

    // Loaded once from PROXY_P12; used to inject our cert into Dart's trust store.
    private static volatile X509Certificate sProxyCert;

    @Override
    public void handleLoadPackage(XC_LoadPackage.LoadPackageParam lpparam) throws Throwable {
        if (!lpparam.packageName.equals(TARGET_PKG)) return;
        Log.i(TAG, "=== LocWanXposed loaded into " + TARGET_PKG + " ===");
        Log.i(TAG, "  classLoader=" + lpparam.classLoader);
        Log.i(TAG, "  appInfo=" + lpparam.appInfo);

        hookTrustManagerFactory();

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

    // Hook TrustManagerFactory.getTrustManagers() so Dart's JNI cert-store
    // initialization picks up our proxy cert as a trusted root.
    // Dart calls this via JNI to build BoringSSL's X509_STORE; without it
    // our self-signed proxy cert would fail cert chain verification.
    private void hookTrustManagerFactory() {
        XposedHelpers.findAndHookMethod(
            TrustManagerFactory.class, "getTrustManagers",
            new XC_MethodHook() {
                @Override
                protected void afterHookedMethod(MethodHookParam param) throws Throwable {
                    TrustManager[] orig = (TrustManager[]) param.getResult();
                    Log.d(TAG, "getTrustManagers() called — orig count=" + (orig == null ? "null" : orig.length));
                    if (orig == null || orig.length == 0) {
                        Log.w(TAG, "  no TrustManagers to wrap, skipping");
                        return;
                    }
                    X509Certificate proxyCert = getProxyCert();
                    if (proxyCert == null) {
                        Log.e(TAG, "  proxyCert is null — PKCS12 load failed earlier");
                        return;
                    }
                    Log.d(TAG, "  proxyCert subject=" + proxyCert.getSubjectDN());
                    TrustManager[] wrapped = new TrustManager[orig.length];
                    for (int i = 0; i < orig.length; i++) {
                        if (orig[i] instanceof X509TrustManager) {
                            wrapped[i] = wrapTm((X509TrustManager) orig[i], proxyCert);
                            Log.d(TAG, "  wrapped TrustManager[" + i + "]: " + orig[i].getClass().getName());
                        } else {
                            wrapped[i] = orig[i];
                        }
                    }
                    param.setResult(wrapped);
                    Log.i(TAG, "TrustManager wrapped — proxy cert injected (" + wrapped.length + " managers)");
                }
            }
        );
    }

    private static X509Certificate getProxyCert() {
        if (sProxyCert != null) return sProxyCert;
        try {
            KeyStore ks = KeyStore.getInstance("PKCS12");
            ks.load(new ByteArrayInputStream(MemberMeProxy.PROXY_P12),
                    MemberMeProxy.P12_PASS);
            java.util.Enumeration<String> aliases = ks.aliases();
            if (aliases.hasMoreElements()) {
                sProxyCert = (X509Certificate) ks.getCertificate(aliases.nextElement());
            }
        } catch (Exception e) {
            Log.e(TAG, "Failed to load proxy cert: " + e.getMessage());
        }
        return sProxyCert;
    }

    private static X509TrustManager wrapTm(final X509TrustManager orig,
                                             final X509Certificate proxyCert) {
        return new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String auth)
                    throws CertificateException {
                orig.checkClientTrusted(chain, auth);
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String auth)
                    throws CertificateException {
                // Trust our proxy cert without further checks
                if (chain != null) {
                    for (X509Certificate cert : chain) {
                        if (cert.equals(proxyCert)) return;
                    }
                }
                orig.checkServerTrusted(chain, auth);
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                // Dart calls getAcceptedIssuers() to populate BoringSSL's X509_STORE.
                // Include our proxy cert so Dart treats it as a trusted root.
                X509Certificate[] sys = orig.getAcceptedIssuers();
                X509Certificate[] all = Arrays.copyOf(sys, sys.length + 1);
                all[sys.length] = proxyCert;
                return all;
            }
        };
    }

    private void onAppCreated(Context ctx) {
        Log.i(TAG, "onAppCreated — starting proxy thread");
        // Start proxy immediately — embedded PKCS12 is fast, no keygen delay.
        new Thread(MemberMeProxy::startProxy, "locwan-proxy").start();

        Log.i(TAG, "onAppCreated — starting FlutterPatcher poll thread");
        // Poll for libflutter.so load every 50ms (max 2s).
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
