package com.onecore.loader.net;

import android.content.Context;
import android.provider.Settings;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;

import javax.net.ssl.HttpsURLConnection;

public final class GatewayClient {
    // Unique per-slot Connect Link from FeaturesticShield Panel (/s/<connect_secret>)
    public static volatile String SLOT_CONNECT_URL = "https://featurestic-shield-panel.vercel.app/s/cKQIENcUVWOkuhlW";

    public static final class AuthResult {
        public final boolean ok;
        public final String error;
        public final String soUrl;
        public final String aarUrl;
        public final String delivery;
        public final String srvPubHex;
        public final String ivHex;
        public final String ctHex;
        public final String tagHex;
        public final String plainKeyHex;
        public final String sessionTicket;
        public final String vendorRaw;

        public AuthResult(boolean ok, String error, String soUrl, String aarUrl, String delivery,
                          String srvPubHex, String ivHex, String ctHex, String tagHex,
                          String plainKeyHex, String sessionTicket, String vendorRaw) {
            this.ok = ok;
            this.error = error;
            this.soUrl = soUrl;
            this.aarUrl = aarUrl;
            this.delivery = delivery;
            this.srvPubHex = srvPubHex;
            this.ivHex = ivHex;
            this.ctHex = ctHex;
            this.tagHex = tagHex;
            this.plainKeyHex = plainKeyHex;
            this.sessionTicket = sessionTicket;
            this.vendorRaw = vendorRaw;
        }
    }

    public static AuthResult authenticate(Context ctx, String licenseKey, String clientPubHex) {
        try {
            String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (androidId == null) androidId = "unknown";

            JSONObject body = new JSONObject();
            body.put("key", licenseKey);
            body.put("package_name", ctx.getPackageName());
            body.put("hwid", androidId);
            body.put("device_id", androidId);
            body.put("cdn_capable", true);
            if (clientPubHex != null && clientPubHex.length() == 64) {
                body.put("client_pubkey", clientPubHex);
            }

            HttpsURLConnection conn = (HttpsURLConnection) new URL(SLOT_CONNECT_URL).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(12000);
            conn.setReadTimeout(15000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("x-device-id", androidId);

            byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(out);
            }

            int code = conn.getResponseCode();
            InputStream is = (code >= 200 && code < 400) ? conn.getInputStream() : conn.getErrorStream();
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int n;
            while (is != null && (n = is.read(buf)) > 0) {
                baos.write(buf, 0, n);
            }
            String respText = baos.toString(StandardCharsets.UTF_8.name());
            JSONObject j = new JSONObject(respText);
            if (!j.optBoolean("ok", false)) {
                return new AuthResult(false, j.optString("error", "Auth failed (" + code + ")"),
                        null, null, null, null, null, null, null, null, null, j.optString("vendor_raw", ""));
            }

            JSONObject payloads = j.optJSONObject("payloads");
            JSONObject wk = payloads != null ? payloads.optJSONObject("wrapped_key") : null;
            return new AuthResult(
                    true,
                    null,
                    payloads != null ? payloads.optString("so_url", "") : "",
                    payloads != null ? payloads.optString("aar_url", "") : "",
                    payloads != null ? payloads.optString("delivery", "edge-cdn") : "edge-cdn",
                    wk != null ? wk.optString("srv_pubkey", "") : "",
                    wk != null ? wk.optString("iv_hex", "") : "",
                    wk != null ? wk.optString("ct_hex", "") : "",
                    wk != null ? wk.optString("tag_hex", "") : "",
                    payloads != null ? payloads.optString("decryption_key", "") : "",
                    j.optString("session_ticket", ""),
                    j.optString("vendor_raw", "")
            );
        } catch (Exception e) {
            return new AuthResult(false, e.getMessage() != null ? e.getMessage() : "Network error",
                    null, null, null, null, null, null, null, null, null, "");
        }
    }

    public static void sendLog(Context ctx, String level, String source, String message) {
        try {
            String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            JSONObject body = new JSONObject();
            body.put("pkg", ctx.getPackageName());
            body.put("deviceId", androidId != null ? androidId : "unknown");
            body.put("level", level);
            body.put("source", source);
            body.put("message", message);

            HttpsURLConnection conn = (HttpsURLConnection) new URL(SLOT_CONNECT_URL + "/logs").openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(6000);
            conn.setReadTimeout(6000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body.toString().getBytes(StandardCharsets.UTF_8));
            }
            conn.getResponseCode();
        } catch (Throwable ignored) {}
    }
}
