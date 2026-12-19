package com.onecore.loader;

import android.app.Application;
import android.content.Context;
import android.os.Build;

import com.onecore.loader.security.BoxRuntimeBridge;

public class OneCoreApp extends Application {
    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(base);
        String proc = "";
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            proc = Application.getProcessName();
        }
        if (proc != null && proc.contains(":mundo_p")) {
            if (BoxRuntimeBridge.loadInChildProcess(base)) {
                try {
                    BoxRuntimeBridge.callStatic("net_62v.external.MetaCore", "attachMetaBase",
                            new Class<?>[]{Context.class}, base);
                } catch (Throwable ignored) {}
            }
            new Thread(() -> {
                try { Thread.sleep(8000); } catch (InterruptedException ignored) {}
                StringBuilder sb = new StringBuilder();
                for (StackTraceElement el : android.os.Looper.getMainLooper().getThread().getStackTrace()) {
                    sb.append(el.toString()).append("\n");
                }
                android.util.Log.e("OneCoreWatchdog", "MainThread@8s:\n" + sb.toString());
                com.onecore.loader.net.GatewayClient.sendLog(base, "ERROR", "watchdog", "MainThread@8s:\n" + sb.toString());
            }, "OneCoreWatchdog").start();
        }
    }
}
