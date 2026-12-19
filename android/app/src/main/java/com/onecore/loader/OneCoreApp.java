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
                    String sysLine = readSmallFile("/proc/self/task/" + mainTid + "/syscall").trim();
                    sb.append("syscall=").append(sysLine).append("\n");
                    String[] parts = sysLine.split("\\s+");
                    if (parts.length >= 2) {
                        String pcHex = parts[parts.length - 1].replace("0x", "");
                        long pc = Long.parseLong(pcHex, 16);
                        String maps = readSmallFile("/proc/self/maps");
                        for (String line : maps.split("\n")) {
                            int dash = line.indexOf('-');
                            int sp = line.indexOf(' ');
                            if (dash > 0 && sp > dash) {
                                long start = Long.parseLong(line.substring(0, dash), 16);
                                long end = Long.parseLong(line.substring(dash + 1, sp), 16);
                                if (pc >= start && pc < end) {
                                    sb.append("pc_map=").append(line)
                                      .append(" offset=0x").append(Long.toHexString(pc - start)).append("\n");
                                    break;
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
