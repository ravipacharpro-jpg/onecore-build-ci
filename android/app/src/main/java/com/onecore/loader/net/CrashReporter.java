package com.onecore.loader.net;

import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

import com.onecore.loader.security.NativeShield;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;

import javax.net.ssl.HttpsURLConnection;

public final class CrashReporter {
    private static final String INGEST_URL = "https://onecore-crash-logs.featurestic-cdn.workers.dev/ingest";
    private static final String INGEST_KEY = "oc_ing_671ed50e6c860059ae68ad206a8b53ef";
    private static final String NATIVE_CRASH_FILE = "oc_native_crash.txt";
    private static final String JAVA_CRASH_FILE = "oc_java_crash.txt";
    private static final Set<String> SENT_ERRORS = new HashSet<>();

    private CrashReporter() {}

    public static void install(final Context ctx, final String procName) {
        if (ctx == null) return;
        final Context appCtx = ctx.getApplicationContext() != null ? ctx.getApplicationContext() : ctx;
        try {
            File nativeFile = new File(appCtx.getFilesDir(), NATIVE_CRASH_FILE);
            NativeShield.nativeInstallCrashHandler(nativeFile.getAbsolutePath());
        } catch (Throwable ignored) {}

        final Thread.UncaughtExceptionHandler prev = Thread.getDefaultUncaughtExceptionHandler();
        Thread.setDefaultUncaughtExceptionHandler((thread, throwable) -> {
            try {
                File javaFile = new File(appCtx.getFilesDir(), JAVA_CRASH_FILE);
                String body = "process=" + procName + " thread=" + thread.getName() + "\n"
                        + Log.getStackTraceString(throwable) + "\n"
                        + "--- logcat ---\n" + readLogcatTail(100);
                try (FileOutputStream fos = new FileOutputStream(javaFile)) {
                    fos.write(body.getBytes(StandardCharsets.UTF_8));
                }
            } catch (Throwable ignored) {}
            if (prev != null) {
                prev.uncaughtException(thread, throwable);
            }
        });

        if (procName == null || !procName.contains(":mundo_p")) {
            flushPendingAsync(appCtx, procName != null ? procName : appCtx.getPackageName());
        }
    }

    public static void reportError(final Context ctx, final String kind, final String summary) {
        if (ctx == null || kind == null) return;
        synchronized (SENT_ERRORS) {
            if (!SENT_ERRORS.add(kind)) return;
        }
        new Thread(() -> {
            String full = summary + "\n\n--- logcat ---\n" + readLogcatTail(120);
            postToWorker(ctx, ctx.getPackageName(), kind, summary, full);
        }, "OneCore-ErrReport").start();
    }

    private static void flushPendingAsync(final Context ctx, final String procName) {
        if (ctx == null) return;
        new Thread(() -> {
            try {
                uploadAndDelete(ctx, procName, new File(ctx.getFilesDir(), NATIVE_CRASH_FILE), "native_crash");
                uploadAndDelete(ctx, procName, new File(ctx.getFilesDir(), JAVA_CRASH_FILE), "java_crash");
            } catch (Throwable ignored) {}
        }, "OneCore-CrashFlush").start();
    }

    private static void uploadAndDelete(Context ctx, String procName, File file, String kind) {
        if (!file.exists() || file.length() == 0) return;
        try (FileInputStream fis = new FileInputStream(file)) {
            byte[] buf = new byte[(int) Math.min(file.length(), 65536)];
            int n = fis.read(buf);
            if (n > 0) {
                String text = new String(buf, 0, n, StandardCharsets.UTF_8);
                String firstLine = text.split("\n")[0];
                if (postToWorker(ctx, procName, kind, firstLine, text)) {
                    file.delete();
                }
            }
        } catch (Throwable ignored) {}
    }

    private static String readLogcatTail(int lines) {
        StringBuilder sb = new StringBuilder();
        try {
            Process p = Runtime.getRuntime().exec(new String[]{"logcat", "-d", "-t", String.valueOf(lines)});
            try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = br.readLine()) != null) {
                    sb.append(line).append('\n');
                }
            }
            p.destroy();
        } catch (Throwable t) {
            sb.append("logcat unavailable: ").append(t.getMessage());
        }
        return sb.toString();
    }

    private static boolean postToWorker(Context ctx, String procName, String kind, String summary, String reportText) {
        try {
            String androidId = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            JSONObject body = new JSONObject();
            body.put("packageName", ctx.getPackageName());
            body.put("processName", procName);
            body.put("deviceId", androidId != null ? androidId : "unknown");
            body.put("model", Build.MANUFACTURER + " " + Build.MODEL);
            body.put("androidVersion", Build.VERSION.RELEASE);
            body.put("kind", kind);
            body.put("summary", summary != null ? summary : kind);
            body.put("reportText", reportText != null ? reportText : "");

            HttpsURLConnection conn = (HttpsURLConnection) new URL(INGEST_URL).openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(12000);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/json");
            conn.setRequestProperty("x-ingest-key", INGEST_KEY);

            byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
            try (OutputStream os = conn.getOutputStream()) {
                os.write(out);
            }
            int code = conn.getResponseCode();
            conn.disconnect();
            return code >= 200 && code < 300;
        } catch (Throwable ignored) {
            return false;
        }
    }
}
