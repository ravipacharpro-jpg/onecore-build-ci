package com.onecore.loader.security;

import android.content.Context;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.zip.Inflater;

/**
 * Loads decrypted DEX/AAR bytecode purely from RAM using InMemoryDexClassLoader.
 * Parses the ZIP Central Directory directly in memory so STORED + data-descriptor (flag 0x8)
 * entries produced by Go's archive/zip (android-packer) are read accurately without disk writes.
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
                if (dexFd < 0) throw new IllegalStateException("nativeCreateMemfd failed for raw dex");
                ByteBuffer direct = ByteBuffer.allocateDirect(plainBytes.length);
                direct.put(plainBytes);
                direct.flip();
                dexBuffers.add(direct);
            } else if (plainBytes.length >= 4 && plainBytes[0] == 'P' && plainBytes[1] == 'K') {
                Map<String, byte[]> zipEntries = readZipEntriesFromMemory(plainBytes);

                byte[] metaJsonBytes = zipEntries.get("META-INF/fgpack-aar.json");
                if (metaJsonBytes != null) {
                    JSONObject meta = new JSONObject(new String(metaJsonBytes, StandardCharsets.UTF_8));
                    salt = FgpkHelper.decodeHex(meta.getString("salt_hex"));
                }

                // Load any native .so libs inside jni/<abi>/ (libc++_shared.so first if present)
                for (String abi : Build.SUPPORTED_ABIS) {
                    String prefix = "jni/" + abi + "/";
                    List<String> soNames = new ArrayList<>();
                    for (String k : zipEntries.keySet()) {
                        if (k.startsWith(prefix) && k.endsWith(".so")) {
                            soNames.add(k);
                        }
                    }
                    if (!soNames.isEmpty()) {
                        soNames.sort((a, b) -> {
                            boolean ac = a.endsWith("libc++_shared.so");
                            boolean bc = b.endsWith("libc++_shared.so");
                            if (ac != bc) return ac ? -1 : 1;
                            return a.compareTo(b);
                        });
                        for (String soKey : soNames) {
                            byte[] encSo = zipEntries.get(soKey);
                            int sFd = decryptFgpkEntryToMemfd("fg_core", soKey, encSo, salt);
                            NativeShield.nativeWipeArray(encSo);
                            if (soKey.endsWith("/libFeaturesticCore.so") || soKey.endsWith("/libMundoEngine.so")) {
                                coreFd = sFd;
                            } else {
                                ParcelFileDescriptor pfd = ParcelFileDescriptor.adoptFd(sFd);
                                BoxRuntimeBridge.setExtraSoPfd(pfd);
                                System.load("/proc/self/fd/" + pfd.getFd());
                            }
                        }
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
                        BoxRuntimeBridge.addDexPfd(fd);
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

    private static Map<String, byte[]> readZipEntriesFromMemory(byte[] zip) throws Exception {
        Map<String, byte[]> out = new LinkedHashMap<>();
        ByteBuffer bb = ByteBuffer.wrap(zip).order(ByteOrder.LITTLE_ENDIAN);

        // Locate End of Central Directory (PK\x05\x06)
        int eocdOff = -1;
        int minOff = Math.max(0, zip.length - 65557);
        for (int i = zip.length - 22; i >= minOff; i--) {
            if (zip[i] == 0x50 && zip[i + 1] == 0x4b && zip[i + 2] == 0x05 && zip[i + 3] == 0x06) {
                eocdOff = i;
                break;
            }
        }
        if (eocdOff < 0) throw new IllegalStateException("Invalid AAR ZIP (missing EOCD)");

        int cdCount = bb.getShort(eocdOff + 10) & 0xffff;
        int cdOffset = bb.getInt(eocdOff + 16);

        int pos = cdOffset;
        for (int idx = 0; idx < cdCount && pos + 46 <= zip.length; idx++) {
            if (bb.getInt(pos) != 0x02014b50) break;
            int method = bb.getShort(pos + 10) & 0xffff;
            int compSize = bb.getInt(pos + 20);
            int uncompSize = bb.getInt(pos + 24);
            int nameLen = bb.getShort(pos + 28) & 0xffff;
            int extraLen = bb.getShort(pos + 30) & 0xffff;
            int commentLen = bb.getShort(pos + 32) & 0xffff;
            int localOff = bb.getInt(pos + 42);

            String name = new String(zip, pos + 46, nameLen, StandardCharsets.UTF_8);
            pos += 46 + nameLen + extraLen + commentLen;

            if (name.endsWith("/") || (!name.endsWith(".dex")
                    && !"META-INF/fgpack-aar.json".equals(name)
                    && !(name.startsWith("jni/") && name.endsWith(".so")))) {
                continue;
            }
            if (localOff + 30 > zip.length || bb.getInt(localOff) != 0x04034b50) continue;
            int lNameLen = bb.getShort(localOff + 26) & 0xffff;
            int lExtraLen = bb.getShort(localOff + 28) & 0xffff;
            int dataOff = localOff + 30 + lNameLen + lExtraLen;
            if (dataOff < 0 || dataOff + compSize > zip.length) continue;

            if (method == 0) {
                out.put(name, Arrays.copyOfRange(zip, dataOff, dataOff + compSize));
            } else if (method == 8) {
                Inflater inf = new Inflater(true);
                try {
                    inf.setInput(zip, dataOff, compSize);
                    ByteArrayOutputStream baos = new ByteArrayOutputStream(Math.max(uncompSize, 1024));
                    byte[] tmp = new byte[8192];
                    while (!inf.finished()) {
                        int n = inf.inflate(tmp);
                        if (n == 0) {
                            if (inf.needsInput() || inf.needsDictionary()) break;
                        } else {
                            baos.write(tmp, 0, n);
                        }
                    }
                    out.put(name, baos.toByteArray());
                } finally {
                    inf.end();
                }
            }
        }
        return out;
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

    private static boolean startsWithMagic(byte[] b) {
        for (int i = 0; i < FGPK_MAGIC.length; i++) {
            if (b[i] != FGPK_MAGIC[i]) return false;
        }
        return true;
    }
}
