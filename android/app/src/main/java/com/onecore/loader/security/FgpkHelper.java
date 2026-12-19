package com.onecore.loader.security;

import org.json.JSONArray;
import org.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Aligns FuturisticBoxLoader with FuturisticPacker (Go CLI) FGPK envelope format.
 */
public final class FgpkHelper {
    private static final byte[] FGPK_MAGIC = new byte[]{'F', 'G', 'P', 'K', 1, 0, 0, 0};

    private FgpkHelper() {}

    /**
     * RFC 5869 HKDF with HMAC-SHA512 (matches FuturisticPacker DeriveKeyHKDFSHA512).
     */
    public static byte[] deriveKeyHkdfSha512(byte[] masterKey, byte[] salt, byte[] info) throws Exception {
        byte[] effectiveSalt = (salt != null && salt.length > 0) ? salt : new byte[64];
        Mac extract = Mac.getInstance("HmacSHA512");
        extract.init(new SecretKeySpec(effectiveSalt, "HmacSHA512"));
        byte[] prk = extract.doFinal(masterKey);

        try {
            Mac expand = Mac.getInstance("HmacSHA512");
            expand.init(new SecretKeySpec(prk, "HmacSHA512"));
            if (info != null && info.length > 0) expand.update(info);
            expand.update((byte) 0x01);
            byte[] okm = expand.doFinal();
            byte[] out = Arrays.copyOf(okm, 32);
            Arrays.fill(okm, (byte) 0);
            return out;
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    public static byte[] decodeHex(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        }
        return out;
    }

    /**
     * Auto-detects FuturisticPacker .fgpack ELF and loads it filelessly via native C++ session key + memfd_create + dlopen.
     */
    public static String loadSoSmart(byte[] soBytes) throws Exception {
        int magicIdx = lastIndexOf(soBytes, FGPK_MAGIC);
        if (magicIdx >= 0 && magicIdx + 12 <= soBytes.length) {
            int metaLen = (soBytes[magicIdx + 8] & 0xff)
                    | ((soBytes[magicIdx + 9] & 0xff) << 8)
                    | ((soBytes[magicIdx + 10] & 0xff) << 16)
                    | ((soBytes[magicIdx + 11] & 0xff) << 24);
            if (metaLen > 0 && magicIdx + 12 + metaLen <= soBytes.length) {
                String jsonStr = new String(soBytes, magicIdx + 12, metaLen, StandardCharsets.UTF_8);
                JSONObject meta = new JSONObject(jsonStr);
                byte[] salt = decodeHex(meta.getString("salt_hex"));
                JSONArray secs = meta.getJSONArray("sections");
                if (secs.length() == 0) return null;
                JSONObject sec = secs.getJSONObject(0);
                long offset = sec.getLong("offset");
                long size = sec.getLong("size");
                byte[] nonce = decodeHex(sec.getString("nonce_hex"));
                byte[] tag = decodeHex(sec.getString("auth_tag_hex"));
                byte[] aad = sec.getString("name").getBytes(StandardCharsets.UTF_8);
                return NativeShield.nativeLoadFgpkSoWithSession(soBytes, offset, size, nonce, tag, aad, salt);
            }
        }
        return null;
    }

    public static int decryptSoToMemfd(byte[] soBytes) throws Exception {
        int magicIdx = lastIndexOf(soBytes, FGPK_MAGIC);
        if (magicIdx >= 0 && magicIdx + 12 <= soBytes.length) {
            int metaLen = (soBytes[magicIdx + 8] & 0xff)
                    | ((soBytes[magicIdx + 9] & 0xff) << 8)
                    | ((soBytes[magicIdx + 10] & 0xff) << 16)
                    | ((soBytes[magicIdx + 11] & 0xff) << 24);
            if (metaLen > 0 && magicIdx + 12 + metaLen <= soBytes.length) {
                String jsonStr = new String(soBytes, magicIdx + 12, metaLen, StandardCharsets.UTF_8);
                JSONObject meta = new JSONObject(jsonStr);
                byte[] salt = decodeHex(meta.getString("salt_hex"));
                JSONArray secs = meta.getJSONArray("sections");
                if (secs.length() == 0) return -1;
                JSONObject sec = secs.getJSONObject(0);
                long offset = sec.getLong("offset");
                long size = sec.getLong("size");
                byte[] nonce = decodeHex(sec.getString("nonce_hex"));
                byte[] tag = decodeHex(sec.getString("auth_tag_hex"));
                byte[] aad = sec.getString("name").getBytes(StandardCharsets.UTF_8);
                return NativeShield.nativeDecryptFgpkSoToMemfd(soBytes, offset, size, nonce, tag, aad, salt);
            }
        }
        if (soBytes.length >= 4 && soBytes[0] == 0x7f && soBytes[1] == 'E' && soBytes[2] == 'L' && soBytes[3] == 'F') {
            return NativeShield.nativeCreateMemfd("fg_plugin", soBytes);
        }
        return -1;
    }

    private static int lastIndexOf(byte[] haystack, byte[] needle) {
        for (int i = haystack.length - needle.length; i >= 0; i--) {
            boolean ok = true;
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    ok = false;
                    break;
                }
            }
            if (ok) return i;
        }
        return -1;
    }
}
