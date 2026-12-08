package tpl.wan.xposed;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.Socket;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Principal;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.Map;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509KeyManager;

import fi.iki.elonen.NanoHTTPD;

/**
 * Local HTTPS proxy on port 19443.
 * connect() GOT hook in libflutter.so redirects port 443 → 127.0.0.1:19443.
 * Intercepts /member/me and injects VIP membership, forwarding all else.
 */
public class MemberMeProxy extends NanoHTTPD {
    private static final String TAG = "MemberMeProxy";
    private static final int PORT = 19443;
    private static final String TARGET_HOST = "api.locket-wan.top";

    public MemberMeProxy() throws IOException {
        super("127.0.0.1", PORT);
    }

    @Override
    public Response serve(IHTTPSession session) {
        String uri = session.getUri();
        Map<String, String> headers = session.getHeaders();
        String method = session.getMethod().name();

        Log.i(TAG, method + " " + uri);

        // Forward to real server
        try {
            OkHttpForwarder fwd = new OkHttpForwarder(TARGET_HOST, session);
            String body = fwd.forward();

            if (uri.equals("/member/me") || uri.startsWith("/member/me?")) {
                body = patchMemberMe(body);
                Log.i(TAG, "Patched /member/me response");
            }

            return newFixedLengthResponse(Response.Status.OK, "application/json", body);
        } catch (Exception e) {
            Log.e(TAG, "Proxy error: " + e.getMessage());
            return newFixedLengthResponse(
                Response.Status.INTERNAL_ERROR, "text/plain", e.getMessage());
        }
    }

    private String patchMemberMe(String originalJson) {
        try {
            JSONObject root = new JSONObject(originalJson);
            JSONObject membership = root.optJSONObject("membership");
            if (membership == null) {
                membership = new JSONObject();
                root.put("membership", membership);
            }
            membership.put("name", "VIP");
            membership.put("plan", "vip");
            membership.put("status", "active");
            membership.put("daysRemaining", 999);
            membership.put("expiresAt", "2099-12-31T23:59:59.000Z");
            return root.toString();
        } catch (JSONException e) {
            Log.e(TAG, "JSON patch failed: " + e.getMessage());
            return originalJson;
        }
    }

    private static void setupTls(MemberMeProxy server) {
        try {
            final String alias = "LocWanProxy";
            KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
            ks.load(null);

            if (!ks.containsAlias(alias)) {
                KeyPairGenerator kpg = KeyPairGenerator.getInstance(
                        KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
                kpg.initialize(new KeyGenParameterSpec.Builder(alias,
                        KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_DECRYPT)
                        .setKeySize(2048)
                        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_PKCS1)
                        .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA512)
                        .build());
                kpg.generateKeyPair();
                Log.i(TAG, "Generated TLS key in AndroidKeyStore");
            }

            final PrivateKey pk = (PrivateKey) ks.getKey(alias, null);
            final X509Certificate cert = (X509Certificate) ks.getCertificate(alias);

            KeyManager[] km = {new X509KeyManager() {
                public String[] getClientAliases(String kt, Principal[] i) { return null; }
                public String chooseClientAlias(String[] kt, Principal[] i, Socket s) { return null; }
                public String[] getServerAliases(String kt, Principal[] i) { return new String[]{alias}; }
                public String chooseServerAlias(String kt, Principal[] i, Socket s) { return alias; }
                public X509Certificate[] getCertificateChain(String a) { return new X509Certificate[]{cert}; }
                public PrivateKey getPrivateKey(String a) { return pk; }
            }};

            SSLContext sslCtx = SSLContext.getInstance("TLS");
            sslCtx.init(km, null, null);
            server.makeSecure(sslCtx.getServerSocketFactory(), null);
            Log.i(TAG, "TLS configured");
        } catch (Exception e) {
            Log.e(TAG, "TLS setup failed: " + e.getMessage());
        }
    }

    public static void startProxy() {
        try {
            MemberMeProxy proxy = new MemberMeProxy();
            setupTls(proxy);
            proxy.start(NanoHTTPD.SOCKET_READ_TIMEOUT, true);
            Log.i(TAG, "Proxy started on port " + PORT + " (HTTPS)");
        } catch (IOException e) {
            Log.e(TAG, "Failed to start proxy: " + e.getMessage());
        }
    }

    public static class ProxyService extends Service {
        @Override
        public int onStartCommand(Intent intent, int flags, int startId) {
            startProxy();
            return START_STICKY;
        }
        @Override public IBinder onBind(Intent i) { return null; }
    }
}
