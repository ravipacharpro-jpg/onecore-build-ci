package com.onecore.loader;

import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.WindowManager;

import androidx.annotation.NonNull;

import com.onecore.loader.net.GatewayClient;
import com.onecore.loader.sdk.FileCopyTask;
import com.onecore.loader.security.BoxRuntimeBridge;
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
    private static final String TELEGRAM_URL = "https://t.me/DEVEL_TEAMDARK";
    private static final int REQ_SAF_OBB = 4109;

    private final ExecutorService executor = Executors.newFixedThreadPool(2);
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private volatile EventChannel.EventSink progressSink;
    private boolean askedStorageOnStart = false;
    private boolean askedOverlayOnStart = false;
    private volatile java.util.concurrent.CountDownLatch safLatch;
    private volatile Uri safPickedUri;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        mainHandler.postDelayed(this::checkStartupPermissions, 400);
    }

    @Override
    protected void onResume() {
        super.onResume();
        mainHandler.postDelayed(this::checkStartupPermissions, 300);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_SAF_OBB) {
            safPickedUri = (resultCode == RESULT_OK && data != null) ? data.getData() : null;
            java.util.concurrent.CountDownLatch l = safLatch;
            if (l != null) l.countDown();
        }
    }

    private void checkStartupPermissions() {
        if (isFinishing()) return;
        if (!FileCopyTask.hasAllFilesPermission(this)) {
            if (!askedStorageOnStart) {
                askedStorageOnStart = true;
                FileCopyTask.requestAllFilesPermission(this);
            }
            return;
        }
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.M
                && !android.provider.Settings.canDrawOverlays(this)) {
            if (!askedOverlayOnStart) {
                askedOverlayOnStart = true;
                try {
                    Intent i = new Intent(android.provider.Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
                            Uri.parse("package:" + getPackageName()));
                    startActivity(i);
                } catch (Throwable ignored) {}
            }
        }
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

            String memfdSoPath = null;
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
                    byte[] encAar = downloadWithProgress(auth.aarUrl, auth.sessionTicket, 5, 65);
                    InMemoryAarDexLoader.loadFromMemory(this, encAar);
                    Arrays.fill(encAar, (byte) 0);
                    BoxRuntimeBridge.callStatic("net_62v.external.MetaCore", "attachMetaBase",
                            new Class<?>[]{android.content.Context.class}, getApplicationContext());
                }

                if (auth.soUrl != null && !auth.soUrl.isEmpty()) {
                    byte[] encSo = downloadWithProgress(auth.soUrl, auth.sessionTicket, 65, 95);
                    int pluginFd = FgpkHelper.decryptSoToMemfd(encSo);
                    Arrays.fill(encSo, (byte) 0);
                    if (pluginFd >= 0) {
                        BoxRuntimeBridge.setPluginFd(pluginFd);
                        memfdSoPath = "/proc/self/fd/" + pluginFd;
                    }
                }
            } finally {
                NativeShield.nativeClearSessionKey();
            }

            emitStage("downloading", 100, null);
            GatewayClient.sendLog(this, "INFO", "mundo", "OneCore online runtime loaded in memfd");

            final String targetPkg = "com.pubg.imobile";
            boolean hostInstalled = false;
            try {
                getPackageManager().getPackageInfo(targetPkg, 0);
                hostInstalled = true;
            } catch (Throwable ignored) {}
            if (!hostInstalled) {
                emitStage("granted", 100, null);
                mainHandler.post(() -> result.success(true));
                return;
            }
            if (!FileCopyTask.hasAllFilesPermission(this)) {
                mainHandler.post(() -> FileCopyTask.requestAllFilesPermission(MainActivity.this));
                emitStage("error", 0, "Grant All Files Access for OBB copy, then tap ACCESS LOADER again.");
                mainHandler.post(() -> result.error("OBB_PERM", "All Files Access required for OBB copy", null));
                return;
            }

            try {
                Object cloneRes = BoxRuntimeBridge.callStatic("net_62v.external.MetaApplicationInstaller", "cloneApp",
                        new Class<?>[]{String.class, String.class}, targetPkg, "0");
                GatewayClient.sendLog(this, "INFO", "mundo", "cloneApp(" + targetPkg + ") -> " + cloneRes);
            } catch (Throwable t) {
                GatewayClient.sendLog(this, "WARN", "mundo", "cloneApp failed: " + t.getMessage());
            }

            boolean obbOk = com.onecore.loader.util.ObbSetup.tryAutoCopy(this, (pct, msg) ->
                    emitStage("downloading", Math.max(1, pct), "Copying game OBB (" + Math.max(1, pct) + "%)..."));
            if (!obbOk && !com.onecore.loader.util.ObbSetup.isReady(this)) {
                safPickedUri = null;
                safLatch = new java.util.concurrent.CountDownLatch(1);
                emitStage("downloading", 1, "Select Android/obb/" + targetPkg + " folder...");
                mainHandler.post(() -> {
                    try {
                        startActivityForResult(com.onecore.loader.util.ObbSetup.treePickerIntent(), REQ_SAF_OBB);
                    } catch (Throwable t) {
                        java.util.concurrent.CountDownLatch l = safLatch;
                        if (l != null) l.countDown();
                    }
                });
                try {
                    safLatch.await(120, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException ignored) {}
                Uri picked = safPickedUri;
                if (picked != null) {
                    obbOk = com.onecore.loader.util.ObbSetup.copyFromTreeUri(this, picked, (pct, msg) ->
                            emitStage("downloading", Math.max(1, pct), "Copying game OBB (" + Math.max(1, pct) + "%)..."));
                }
            }
            if (!obbOk && !com.onecore.loader.util.ObbSetup.isReady(this)) {
                String diag = com.onecore.loader.util.ObbSetup.diagnoseOriginal();
                String err = "OBB setup failed (" + diag + ")";
                GatewayClient.sendLog(this, "ERROR", "obb", err);
                com.onecore.loader.net.CrashReporter.reportError(this, "obb_failed", err);
                emitStage("error", 0, err);
                mainHandler.post(() -> result.error("OBB_ERR", err, null));
                return;
            }
            GatewayClient.sendLog(this, "INFO", "obb", "Host OBB ready for " + targetPkg);

            try {
                BoxRuntimeBridge.callStatic("net_62v.external.MetaActivityManager", "launchAppWithSplash",
                        new Class<?>[]{android.content.Context.class, String.class}, MainActivity.this, targetPkg);
                GatewayClient.sendLog(MainActivity.this, "INFO", "mundo", "launchAppWithSplash dispatched for " + targetPkg);
            } catch (Throwable t) {
                String stack = android.util.Log.getStackTraceString(t);
                GatewayClient.sendLog(MainActivity.this, "ERROR", "mundo", "launchAppWithSplash failed: " + t.getMessage() + "\n" + stack);
                emitStage("error", 0, "Launch failed: " + t.getMessage());
                mainHandler.post(() -> result.error("LAUNCH_ERR", t.getMessage(), null));
                return;
            }
            emitStage("granted", 100, null);
            mainHandler.post(() -> result.success(true));
        } catch (Throwable t) {
            String stack = android.util.Log.getStackTraceString(t);
            GatewayClient.sendLog(this, "ERROR", "loader", "Launch failed: " + t.getMessage() + "\n" + stack);
            emitStage("error", 0, t.getMessage());
            mainHandler.post(() -> result.error("LAUNCH_ERR", t.getMessage(), null));
        }
    }

    private byte[] downloadWithProgress(String urlStr, String ticket, double startPct, double endPct) throws Exception {
        String resolved = urlStr.startsWith("/") ? ("https://featurestic-shield-panel.vercel.app" + urlStr) : urlStr;
        HttpsURLConnection conn = (HttpsURLConnection) new URL(resolved).openConnection();
        conn.setConnectTimeout(15000);
        conn.setReadTimeout(30000);
        if (ticket != null && !ticket.isEmpty() && urlStr.startsWith("/")) {
            conn.setRequestProperty("x-gateway-ticket", ticket);
        }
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
