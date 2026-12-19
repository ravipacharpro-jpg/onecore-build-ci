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
            final int mainTid = android.os.Process.myTid();
            if (BoxRuntimeBridge.loadInChildProcess(base)) {
                try {
                    BoxRuntimeBridge.callStatic("net_62v.external.MetaCore", "attachMetaBase",
                            new Class<?>[]{Context.class}, base);
                } catch (Throwable ignored) {}
            }
            new Thread(() -> {
                try { Thread.sleep(8000); } catch (InterruptedException ignored) {}
                StringBuilder sb = new StringBuilder();
                try {
                    sb.append(com.onecore.loader.security.NativeShield.nativeSampleThread(mainTid)).append("\n");
                    String maps = readSmallFile("/proc/self/maps");
                    for (String line : sb.toString().split("\n")) {
                        if (line.startsWith("pc=0x")) {
                            String hex = line.substring(5, line.indexOf(' '));
                            long pc = Long.parseLong(hex, 16);
                            for (String m : maps.split("\n")) {
                                int dash = m.indexOf('-');
                                int sp = m.indexOf(' ');
                                if (dash > 0 && sp > dash) {
                                    long start = Long.parseLong(m.substring(0, dash), 16);
                                    long end = Long.parseLong(m.substring(dash + 1, sp), 16);
                                    if (pc >= start && pc < end) {
                                        sb.append("map=").append(m).append(" map_off=0x").append(Long.toHexString(pc - start)).append("\n");
                                        break;
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable t) {
                    sb.append("err=").append(t.getMessage());
                }
                android.util.Log.e("OneCoreWatchdog", sb.toString());
                com.onecore.loader.net.GatewayClient.sendLog(base, "ERROR", "watchdog", sb.toString());
            }, "OneCoreWatchdog").start();
        }
    }

    private static String readSmallFile(String path) throws Exception {
        try (java.io.FileInputStream fis = new java.io.FileInputStream(path)) {
            byte[] buf = new byte[65536];
            java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
            int n;
            while ((n = fis.read(buf)) > 0) baos.write(buf, 0, n);
            return baos.toString("UTF-8");
        }
    }
}
