package com.onecore.loader.security;

import android.content.Context;
import android.net.Uri;
import android.os.Bundle;
import android.os.ParcelFileDescriptor;

import java.io.FileInputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

import dalvik.system.InMemoryDexClassLoader;

/**
 * Holds the RAM-only InMemoryDexClassLoader and memfd descriptors for FeaturesticBox
 * so zero .aar bytecode or native core .so ever sits on disk or inside the client APK.
 */
public final class BoxRuntimeBridge {
    private static volatile ClassLoader sLoader;
    private static volatile ParcelFileDescriptor sDexPfd;
    private static volatile ParcelFileDescriptor sCorePfd;
    private static volatile String sCoreFdPath = "";

    private BoxRuntimeBridge() {}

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
            return b;
        } catch (Throwable t) {
            return null;
        }
    }

    public static synchronized boolean loadInChildProcess(Context base) {
        if (sLoader != null) return true;
        try {
            Uri uri = Uri.parse("content://" + base.getPackageName() + ".rambridge");
            Bundle res = base.getContentResolver().call(uri, "get_fds", null, null);
            if (res == null) return false;
            res.setClassLoader(ParcelFileDescriptor.class.getClassLoader());
            ParcelFileDescriptor dexPfd = res.getParcelable("dex_pfd");
            ParcelFileDescriptor corePfd = res.getParcelable("core_pfd");
            if (dexPfd == null || corePfd == null) return false;

            ByteBuffer direct;
            try (FileInputStream fis = new FileInputStream(dexPfd.getFileDescriptor());
                 FileChannel ch = fis.getChannel()) {
                direct = ch.map(FileChannel.MapMode.READ_ONLY, 0, ch.size());
            }

            sDexPfd = dexPfd;
            sCorePfd = corePfd;
            sCoreFdPath = "/proc/self/fd/" + corePfd.getFd();
            System.load(sCoreFdPath);
            sLoader = new InMemoryDexClassLoader(new ByteBuffer[]{direct}, base.getClassLoader());
            return true;
        } catch (Throwable t) {
            return false;
        }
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
