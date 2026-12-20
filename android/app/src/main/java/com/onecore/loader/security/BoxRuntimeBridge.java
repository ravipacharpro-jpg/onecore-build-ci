package com.onecore.loader.security;

import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.lang.reflect.Array;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.List;

import dalvik.system.InMemoryDexClassLoader;

/**
 * Holds the RAM-only InMemoryDexClassLoader and memfd descriptors for FeaturesticBox
 * so zero .aar bytecode or native core .so ever sits on disk or inside the client APK.
 */
public final class BoxRuntimeBridge {
    private static volatile ClassLoader sLoader;
    private static volatile ParcelFileDescriptor sDexPfd;
    private static volatile ParcelFileDescriptor sCorePfd;
    private static volatile ParcelFileDescriptor sPluginPfd;
    private static final List<ParcelFileDescriptor> sExtraSoPfds = new ArrayList<>();
    private static final List<ParcelFileDescriptor> sAllDexPfds = new ArrayList<>();
    private static volatile String sCoreFdPath = "";

    private BoxRuntimeBridge() {}

    public static synchronized void setPluginFd(int fd) {
        if (fd >= 0) sPluginPfd = ParcelFileDescriptor.adoptFd(fd);
    }

    public static synchronized void setExtraSoPfd(ParcelFileDescriptor pfd) {
        if (pfd != null) sExtraSoPfds.add(pfd);
    }

    public static synchronized void addDexPfd(int fd) {
        if (fd >= 0) sAllDexPfds.add(ParcelFileDescriptor.adoptFd(fd));
    }

    public static synchronized void setRuntime(ByteBuffer[] dexBuffers, ClassLoader parent, int dexFd, int coreFd) {
        if (dexFd >= 0) {
            sDexPfd = ParcelFileDescriptor.adoptFd(dexFd);
        }
        if (coreFd >= 0) {
            sCorePfd = ParcelFileDescriptor.adoptFd(coreFd);
            sCoreFdPath = "/proc/self/fd/" + sCorePfd.getFd();
            System.load(sCoreFdPath);
        }
        sLoader = new InMemoryDexClassLoader(dexBuffers, parent);
        injectDexElements(parent, sLoader);
    }

    public static boolean isLoaded() {
        return sLoader != null;
    }

    public static ClassLoader getClassLoader() {
        if (sLoader == null) {
            throw new IllegalStateException("FeaturesticBox runtime not loaded in RAM yet");
        }
        return sLoader;
    }

    public static Bundle exportFdsForChild() {
        if (sDexPfd == null || sCorePfd == null) return null;
        try {
            Bundle b = new Bundle();
            b.putParcelable("dex_pfd", sDexPfd.dup());
            b.putParcelable("core_pfd", sCorePfd.dup());
            if (sPluginPfd != null) {
                b.putParcelable("plugin_pfd", sPluginPfd.dup());
            }
            ArrayList<ParcelFileDescriptor> extraSos = new ArrayList<>();
            for (ParcelFileDescriptor p : sExtraSoPfds) {
                extraSos.add(p.dup());
            }
            b.putParcelableArrayList("extra_so_pfds", extraSos);
            ArrayList<ParcelFileDescriptor> extraDexs = new ArrayList<>();
            for (ParcelFileDescriptor p : sAllDexPfds) {
                extraDexs.add(p.dup());
            }
            b.putParcelableArrayList("extra_dex_pfds", extraDexs);
            return b;
        } catch (Throwable t) {
            return null;
        }
    }

    public static synchronized boolean loadInChildProcess(Context base) {
        if (sLoader != null) return true;
        try {
            Uri uri = Uri.parse("content://" + base.getPackageName() + ".runtime_memfd");
            Bundle res = base.getContentResolver().call(uri, "get_fds", null, null);
            if (res == null) return false;
            res.setClassLoader(ParcelFileDescriptor.class.getClassLoader());
            ParcelFileDescriptor dexPfd = res.getParcelable("dex_pfd");
            ParcelFileDescriptor corePfd = res.getParcelable("core_pfd");
            if (dexPfd == null || corePfd == null) return false;

            ArrayList<ParcelFileDescriptor> extraSos = res.getParcelableArrayList("extra_so_pfds");
            if (extraSos != null) {
                for (ParcelFileDescriptor p : extraSos) {
                    sExtraSoPfds.add(p);
                    System.load("/proc/self/fd/" + p.getFd());
                }
            }

            List<ByteBuffer> buffers = new ArrayList<>();
            try (FileInputStream fis = new FileInputStream(dexPfd.getFileDescriptor());
                 FileChannel ch = fis.getChannel()) {
                buffers.add(ch.map(FileChannel.MapMode.READ_ONLY, 0, ch.size()));
            }
            ArrayList<ParcelFileDescriptor> extraDexs = res.getParcelableArrayList("extra_dex_pfds");
            if (extraDexs != null) {
                for (ParcelFileDescriptor p : extraDexs) {
                    sAllDexPfds.add(p);
                    try (FileInputStream fis = new FileInputStream(p.getFileDescriptor());
                         FileChannel ch = fis.getChannel()) {
                        buffers.add(ch.map(FileChannel.MapMode.READ_ONLY, 0, ch.size()));
                    }
                }
            }

            sDexPfd = dexPfd;
            sCorePfd = corePfd;
            sCoreFdPath = "/proc/self/fd/" + corePfd.getFd();
            System.load(sCoreFdPath);
            sLoader = new InMemoryDexClassLoader(buffers.toArray(new ByteBuffer[0]), base.getClassLoader());
            injectDexElements(base.getClassLoader(), sLoader);

            final ParcelFileDescriptor pluginPfd = res.getParcelable("plugin_pfd");
            if (pluginPfd != null) {
                sPluginPfd = pluginPfd;
                startPluginWatcher(base, pluginPfd);
            }
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private static void startPluginWatcher(Context base, ParcelFileDescriptor pluginPfd) {
        new Thread(() -> {
            try {
                boolean ready = false;
                for (int i = 0; i < 160; i++) {
                    if (isProcMapped("libUE4.so", "libanogs.so", "libEGL.so") || isProcMapped("libil2cpp.so", "libEGL.so")) {
                        ready = true;
                        break;
                    }
                    Thread.sleep(i < 20 ? 150L : 300L);
                }
                Thread.sleep(ready ? 10000L : 12000L);
                System.load("/proc/self/fd/" + pluginPfd.getFd());
                com.onecore.loader.net.GatewayClient.sendLog(base, "INFO", "so", "Plugin .so loaded in :mundo_p4 (ready=" + ready + ")");
            } catch (Throwable t) {
                com.onecore.loader.net.GatewayClient.sendLog(base, "ERROR", "so", "Plugin .so load failed in :mundo_p4: " + t.getMessage());
                com.onecore.loader.net.CrashReporter.reportError(base, "so_load_failed", String.valueOf(t.getMessage()));
            }
        }, "OneCore-PluginLoader").start();
    }

    private static boolean isProcMapped(String... libs) {
        boolean[] found = new boolean[libs.length];
        int left = libs.length;
        try (java.io.BufferedReader br = new java.io.BufferedReader(new java.io.FileReader("/proc/self/maps"))) {
            String line;
            while ((line = br.readLine()) != null) {
                for (int i = 0; i < libs.length; i++) {
                    if (!found[i] && line.contains(libs[i])) {
                        found[i] = true;
                        if (--left == 0) return true;
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    private static void injectDexElements(ClassLoader target, ClassLoader source) {
        try {
            Field pathListField = dalvik.system.BaseDexClassLoader.class.getDeclaredField("pathList");
            pathListField.setAccessible(true);
            Object targetPathList = pathListField.get(target);
            Object sourcePathList = pathListField.get(source);
            Field dexElementsField = targetPathList.getClass().getDeclaredField("dexElements");
            dexElementsField.setAccessible(true);
            Object[] targetElements = (Object[]) dexElementsField.get(targetPathList);
            Object[] sourceElements = (Object[]) dexElementsField.get(sourcePathList);
            if (targetElements == null || sourceElements == null) return;
            Object combined = Array.newInstance(targetElements.getClass().getComponentType(), targetElements.length + sourceElements.length);
            System.arraycopy(targetElements, 0, combined, 0, targetElements.length);
            System.arraycopy(sourceElements, 0, combined, targetElements.length, sourceElements.length);
            dexElementsField.set(targetPathList, combined);
        } catch (Throwable ignored) {}
    }

    public static Class<?> loadClass(String name) {
        try {
            return Class.forName(name, true, getClassLoader());
        } catch (Throwable t) {
            throw new RuntimeException("BoxRuntimeBridge class load failed: " + name, t);
        }
    }

    public static Object boxCore() {
        return callStatic("com.featurestic.box.FeaturesticBoxCore", "get", null);
    }

    public static Object callStatic(String className, String methodName, Class<?>[] paramTypes, Object... args) {
        try {
            Class<?> cls = loadClass(className);
            Method m = cls.getMethod(methodName, paramTypes == null ? new Class<?>[0] : paramTypes);
            return m.invoke(null, args);
        } catch (Throwable t) {
            Throwable cause = t.getCause() != null ? t.getCause() : t;
            throw new RuntimeException(cause);
        }
    }

    public static Object call(Object target, String methodName, Class<?>[] paramTypes, Object... args) {
        try {
            Class<?> cls = target.getClass();
            Method m = cls.getMethod(methodName, paramTypes == null ? new Class<?>[0] : paramTypes);
            return m.invoke(target, args);
        } catch (Throwable t) {
            Throwable cause = t.getCause() != null ? t.getCause() : t;
            throw new RuntimeException(cause);
        }
    }

    public static boolean getBoolField(Object target, String fieldName) {
        try {
            Field f = target.getClass().getField(fieldName);
            return f.getBoolean(target);
        } catch (Throwable t) {
            return false;
        }
    }

    public static String getStringField(Object target, String fieldName) {
        try {
            Field f = target.getClass().getField(fieldName);
            Object v = f.get(target);
            return v != null ? String.valueOf(v) : "";
        } catch (Throwable t) {
            return "";
        }
    }
}
