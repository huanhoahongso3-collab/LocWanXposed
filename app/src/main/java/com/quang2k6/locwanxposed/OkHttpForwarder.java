package com.quang2k6.locwanxposed;

import fi.iki.elonen.NanoHTTPD;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.MediaType;

import javax.net.ssl.*;
import java.security.cert.X509Certificate;
import java.util.Map;
import java.io.InputStream;

/** Forwards a NanoHTTPD session to the real HTTPS server, skipping cert validation. */
public class OkHttpForwarder {
    private final String host;
    private final NanoHTTPD.IHTTPSession session;
    private static final OkHttpClient client = buildTrustAllClient();

    public OkHttpForwarder(String host, NanoHTTPD.IHTTPSession session) {
        this.host = host;
        this.session = session;
    }

    public String forward() throws Exception {
        String url = "https://" + host + session.getUri();
        String query = session.getQueryParameterString();
        if (query != null && !query.isEmpty()) url += "?" + query;

        Request.Builder rb = new Request.Builder().url(url);

        // Forward original headers (minus host)
        for (Map.Entry<String, String> e : session.getHeaders().entrySet()) {
            String k = e.getKey().toLowerCase();
            if (k.equals("host") || k.equals("content-length")) continue;
            rb.header(e.getKey(), e.getValue());
        }

        String method = session.getMethod().name();
        if (method.equals("POST") || method.equals("PUT") || method.equals("PATCH")) {
            InputStream is = session.getInputStream();
            byte[] body = is.readAllBytes();
            String ct = session.getHeaders().getOrDefault("content-type", "application/json");
            rb.method(method, RequestBody.create(body, MediaType.parse(ct)));
        } else {
            rb.method(method, null);
        }

        try (Response response = client.newCall(rb.build()).execute()) {
            return response.body() != null ? response.body().string() : "{}";
        }
    }

    private static OkHttpClient buildTrustAllClient() {
        try {
            TrustManager[] trustAll = new TrustManager[]{new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, trustAll, null);
            return new OkHttpClient.Builder()
                .sslSocketFactory(ctx.getSocketFactory(), (X509TrustManager) trustAll[0])
                .hostnameVerifier((h, s) -> true)
                .build();
        } catch (Exception e) {
            return new OkHttpClient();
        }
    }
}
