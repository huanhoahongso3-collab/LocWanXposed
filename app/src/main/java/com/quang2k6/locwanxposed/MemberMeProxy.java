package com.quang2k6.locwanxposed;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.util.Log;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.IOException;
import java.net.InetAddress;
import java.net.Socket;
import java.util.Map;

import fi.iki.elonen.NanoHTTPD;

/**
 * Local HTTPS proxy on port 19443.
 * iptables redirects api.locket-wan.top:443 → 127.0.0.1:19443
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

    public static void startProxy() {
        try {
            MemberMeProxy proxy = new MemberMeProxy();
            proxy.start(NanoHTTPD.SOCKET_READ_TIMEOUT, true);
            Log.i(TAG, "Proxy started on port " + PORT);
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
