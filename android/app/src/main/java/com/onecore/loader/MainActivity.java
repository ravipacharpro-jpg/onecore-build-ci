package com.onecore.loader;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowManager;

import androidx.annotation.NonNull;

import com.onecore.loader.net.GatewayClient;
import com.onecore.loader.security.FgpkHelper;
import com.onecore.loader.security.InMemoryAarDexLoader;
import com.onecore.loader.security.NativeShield;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import javax.net.ssl.HttpsURLConnection;

import io.flutter.embedding.android.FlutterActivity;
import io.flutter.embedding.engine.FlutterEngine;
import io.flutter.plugin.common.EventChannel;
import io.flutter.plugin.common.MethodChannel;

public class MainActivity extends FlutterActivity {
    private static final String CHANNEL = "com.onecore.loader/shield";
    private static final String PROGRESS_CHANNEL = "com.onecore.loader/progress";
    private static final String TELEGRAM_URL = "https://t.me/FeaturesticLeaks";

    private final ExecutorService executor = Executors.newFixedThreadPool(2);
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile EventChannel.EventSink progressSink;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE);
    }

    @Override
    public void configureFlutterEngine(@NonNull FlutterEngine flutterEngine) {
        super.configureFlutterEngine(flutterEngine);

        new EventChannel(flutterEngine.getDartExecutor().getBinaryMessenger(), PROGRESS_CHANNEL)
                .setStreamHandler(new EventChannel.StreamHandler() {
                    @Override
                    public void onListen(Object arguments, EventChannel.EventSink events) {
                        progressSink = events;
                    }

                    @Override
                    public void onCancel(Object arguments) {
                        progressSink = null;
                    }
                });

        new MethodChannel(flutterEngine.getDartExecutor().getBinaryMessenger(), CHANNEL)
                .setMethodCallHandler((call, result) -> {
                    if ("verifyAndLaunch".equals(call.method)) {
                        String key = call.argument("key");
                        executor.execute(() -> handleVerifyAndLaunch(key, result));
                    } else if ("openTelegram".equals(call.method)) {
                        try {
                            startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(TELEGRAM_URL)));
                            result.success(true);
                        } catch (Throwable t) {
                            result.error("TG_ERR", t.getMessage(), null);
                        }
                    } else {
                        result.notImplemented();
                    }
                });
    }

    private void emitStage(String stage, double progress, String message) {
        mainHandler.post(() -> {
            EventChannel.EventSink sink = progressSink;
            if (sink != null) {
                Map<String, Object> m = new HashMap<>();
                m.put("stage", stage);
                m.put("progress", progress);
                if (message != null) m.put("message", message);
                sink.success(m);
            }
        });
    }

    private void handleVerifyAndLaunch(String key, MethodChannel.Result result) {
        try {
            if (NativeShield.isTamperedOrDebugged()) {
                GatewayClient.sendLog(this, "WARN", "loader", "Tamper or debugger detected");
                emitStage("error", 0, "Debugger or instrumentation detected.");
                mainHandler.post(() -> result.error("TAMPER", "Debugger detected", null));
                return;
            }

            emitStage("checking", 0, null);
            byte[] pubBytes = NativeShield.nativeBeginKeyExchange();
            String clientPubHex = pubBytes != null ? bytesToHex(pubBytes) : "";
            GatewayClient.AuthResult auth = GatewayClient.authenticate(this, key, clientPubHex);
            if (!auth.ok) {
                GatewayClient.sendLog(this, "INFO", "loader", "Auth rejected: " + auth.error);
                emitStage("error", 0, auth.error);
                mainHandler.post(() -> result.error("AUTH_REJECTED", auth.error, null));
                return;
            }

            emitStage("granted", 0, null);
            Thread.sleep(650);
            emitStage("downloading", 5, null);

            try {
                if (auth.srvPubHex != null && !auth.srvPubHex.isEmpty()) {
                    boolean unwrapped = NativeShield.nativeUnwrapSessionKey(
                            FgpkHelper.decodeHex(auth.srvPubHex),
                            FgpkHelper.decodeHex(auth.ivHex),
                            FgpkHelper.decodeHex(auth.ctHex),
                            FgpkHelper.decodeHex(auth.tagHex),
                            auth.sessionTicket.getBytes(StandardCharsets.UTF_8));
                    if (!unwrapped) {
                        throw new IllegalStateException("Session key unwrap failed");
                    }
                }

                if (auth.aarUrl != null && !auth.aarUrl.isEmpty()) {
                    byte[] encAar = downloadWithProgress(auth.aarUrl, 5, 65);
                    InMemoryAarDexLoader.loadFromMemory(this, encAar);
                    Arrays.fill(encAar, (byte) 0);
                }

                if (auth.soUrl != null && !auth.soUrl.isEmpty()) {
                    byte[] encSo = downloadWithProgress(auth.soUrl, 65, 98);
                    FgpkHelper.loadSoSmart(encSo);
                    Arrays.fill(encSo, (byte) 0);
                }
            } finally {
                NativeShield.nativeClearSessionKey();
            }

            emitStage("downloading", 100, null);
            GatewayClient.sendLog(this, "INFO", "mundo", "OneCore online runtime loaded in memfd");
            mainHandler.post(() -> result.success(true));
        } catch (Throwable t) {
            GatewayClient.sendLog(this, "ERROR", "loader", "Launch failed: " + t.getMessage());
            emitStage("error", 0, t.getMessage());
            mainHandler.post(() -> result.error("LAUNCH_ERR", t.getMessage(), null));
        }
    }

    private byte[] downloadWithProgress(String urlStr, double startPct, double endPct) throws Exception {
        HttpsURLConnection conn = (HttpsURLConnection) new URL(urlStr).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(30000);
        int total = conn.getContentLength();
        try (InputStream is = conn.getInputStream(); ByteArrayOutputStream baos = new ByteArrayOutputStream()) {
            byte[] buf = new byte[16384];
            long read = 0;
            int n;
            while ((n = is.read(buf)) > 0) {
                baos.write(buf, 0, n);
                read += n;
                if (total > 0) {
                    double pct = startPct + ((double) read / total) * (endPct - startPct);
                    emitStage("downloading", pct, null);
                }
            }
            return baos.toByteArray();
        }
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
