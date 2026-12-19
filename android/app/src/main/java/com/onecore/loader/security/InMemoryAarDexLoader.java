package com.onecore.loader.security;

import android.content.Context;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import dalvik.system.InMemoryDexClassLoader;

/**
 * Loads decrypted DEX/AAR bytecode purely from RAM using InMemoryDexClassLoader.
 * Supports plain AAR/DEX, raw [IV|CT|TAG], and FuturisticPacker FGPK AAR envelopes.
 */
public final class InMemoryAarDexLoader {
    private static final byte[] FGPK_MAGIC = new byte[]{'F', 'G', 'P', 'K', 1, 0, 0, 0};

    private InMemoryAarDexLoader() {}

    public static ClassLoader loadFromMemory(Context ctx, byte[] rawOrEncBytes) throws Exception {
        byte[] plainBytes = rawOrEncBytes;
        byte[] salt = null;
        try {
            List<ByteBuffer> dexBuffers = new ArrayList<>();
            int dexFd = -1;
            int coreFd = -1;
            if (plainBytes.length >= 4 && plainBytes[0] == 'd' && plainBytes[1] == 'e' && plainBytes[2] == 'x') {
                byte[] copy = Arrays.copyOf(plainBytes, plainBytes.length);
                dexFd = NativeShield.nativeCreateMemfd("fg_dex", copy);
                ByteBuffer direct = ByteBuffer.allocateDirect(plainBytes.length);
                direct.put(plainBytes);
                direct.flip();
                dexBuffers.add(direct);
            } else if (plainBytes.length >= 4 && plainBytes[0] == 'P' && plainBytes[1] == 'K') {
                Map<String, byte[]> zipEntries = new HashMap<>();
                try (ZipInputStream zis = new ZipInputStream(new ByteArrayInputStream(plainBytes))) {
                    ZipEntry entry;
                    while ((entry = zis.getNextEntry()) != null) {
                        String name = entry.getName();
                        if (!entry.isDirectory() && (name.endsWith(".dex")
                                || "META-INF/fgpack-aar.json".equals(name)
                                || (name.startsWith("jni/") && name.endsWith("/libFeaturesticCore.so")))) {
                            ByteArrayOutputStream baos = new ByteArrayOutputStream();
                            byte[] tmp = new byte[8192];
                            int n;
                            while ((n = zis.read(tmp)) != -1) baos.write(tmp, 0, n);
                            zipEntries.put(name, baos.toByteArray());
                        }
                        zis.closeEntry();
                    }
                }

                byte[] metaJsonBytes = zipEntries.get("META-INF/fgpack-aar.json");
                if (metaJsonBytes != null) {
                    JSONObject meta = new JSONObject(new String(metaJsonBytes, StandardCharsets.UTF_8));
                    salt = FgpkHelper.decodeHex(meta.getString("salt_hex"));
                }

                for (String abi : Build.SUPPORTED_ABIS) {
                    String soKey = "jni/" + abi + "/libFeaturesticCore.so";
                    byte[] encSo = zipEntries.get(soKey);
                    if (encSo != null) {
                        coreFd = decryptFgpkEntryToMemfd("fg_core", soKey, encSo, salt);
                        NativeShield.nativeWipeArray(encSo);
                        break;
                    }
                }

                for (Map.Entry<String, byte[]> e : zipEntries.entrySet()) {
                    if (!e.getKey().endsWith(".dex")) continue;
                    byte[] entryBytes = e.getValue();
                    int fd = decryptFgpkEntryToMemfd("fg_dex", e.getKey(), entryBytes, salt);
                    NativeShield.nativeWipeArray(entryBytes);
                    if (dexFd < 0) {
                        dexFd = fd;
                    }
                    try (ParcelFileDescriptor dup = ParcelFileDescriptor.fromFd(fd);
                         FileInputStream fis = new FileInputStream(dup.getFileDescriptor());
                         FileChannel ch = fis.getChannel()) {
                        dexBuffers.add(ch.map(FileChannel.MapMode.READ_ONLY, 0, ch.size()));
                    }
                    if (fd != dexFd) {
                        ParcelFileDescriptor.adoptFd(fd).close();
                    }
                }
            }

            if (dexBuffers.isEmpty()) {
                return null;
            }
            BoxRuntimeBridge.setRuntime(dexBuffers.toArray(new ByteBuffer[0]), ctx.getClassLoader(), dexFd, coreFd);
            return BoxRuntimeBridge.getClassLoader();
        } finally {
            if (salt != null) NativeShield.nativeWipeArray(salt);
        }
    }

    private static int decryptFgpkEntryToMemfd(String memName, String entryName, byte[] env, byte[] salt) throws Exception {
        if (env.length < 10 || !startsWithMagic(env)) {
            int plainFd = NativeShield.nativeCreateMemfd(memName, env);
            if (plainFd < 0) {
                throw new IllegalStateException("nativeCreateMemfd failed for " + entryName + " len=" + env.length);
            }
            return plainFd;
        }
        if (salt == null) {
            throw new IllegalStateException("Encrypted FGPK AAR entry but missing metadata salt");
        }
        int hdrLen = (env[8] & 0xff) | ((env[9] & 0xff) << 8);
        int bodyStart = 10 + hdrLen;
        if (bodyStart + 16 > env.length) {
            throw new IllegalStateException("Truncated FGPK AAR entry: " + entryName);
        }
        JSONObject hdr = new JSONObject(new String(env, 10, hdrLen, StandardCharsets.UTF_8));
        byte[] nonce = FgpkHelper.decodeHex(hdr.getString("nonce_hex"));
        int totalBody = env.length - bodyStart;
        int ctLen = totalBody - 16;
        byte[] ct = Arrays.copyOfRange(env, bodyStart, bodyStart + ctLen);
        byte[] tag = Arrays.copyOfRange(env, bodyStart + ctLen, env.length);
        int fd = NativeShield.nativeDecryptAarEntryToMemfd(
                memName, ct, nonce, tag, entryName.getBytes(StandardCharsets.UTF_8), salt);
        NativeShield.nativeWipeArray(ct);
        NativeShield.nativeWipeArray(tag);
        NativeShield.nativeWipeArray(nonce);
        if (fd < 0) {
            throw new IllegalStateException("Native AAR memfd decryption failed: " + entryName);
        }
        return fd;
    }

    private static byte[] decryptFgpkEntryIfPresent(String entryName, byte[] env, byte[] salt) throws Exception {
        if (env.length < 10 || !startsWithMagic(env)) {
            return env;
        }
        if (salt == null) {
            throw new IllegalStateException("Encrypted FGPK AAR entry but missing metadata salt");
        }
        int hdrLen = (env[8] & 0xff) | ((env[9] & 0xff) << 8);
        int bodyStart = 10 + hdrLen;
        if (bodyStart + 16 > env.length) {
            throw new IllegalStateException("Truncated FGPK AAR entry: " + entryName);
        }
        JSONObject hdr = new JSONObject(new String(env, 10, hdrLen, StandardCharsets.UTF_8));
        byte[] nonce = FgpkHelper.decodeHex(hdr.getString("nonce_hex"));
        int totalBody = env.length - bodyStart;
        int ctLen = totalBody - 16;
        byte[] ct = Arrays.copyOfRange(env, bodyStart, bodyStart + ctLen);
        byte[] tag = Arrays.copyOfRange(env, bodyStart + ctLen, env.length);
        byte[] plain = NativeShield.nativeDecryptAarEntryWithSession(
                ct, nonce, tag, entryName.getBytes(StandardCharsets.UTF_8), salt);
        NativeShield.nativeWipeArray(ct);
        NativeShield.nativeWipeArray(tag);
        NativeShield.nativeWipeArray(nonce);
        if (plain == null) {
            throw new IllegalStateException("Native AAR entry decryption failed: " + entryName);
        }
        return plain;
    }

    private static boolean startsWithMagic(byte[] b) {
        for (int i = 0; i < FGPK_MAGIC.length; i++) {
            if (b[i] != FGPK_MAGIC[i]) return false;
        }
        return true;
    }
}
