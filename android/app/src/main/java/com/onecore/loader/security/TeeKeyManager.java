package com.onecore.loader.security;

import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware-backed AndroidKeyStore (TEE / StrongBox) key protection.
 * Wraps server-delivered session decryption keys inside hardware TEE so no
 * plaintext key is ever hardcoded or stored unencrypted.
 */
public final class TeeKeyManager {
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String TEE_ALIAS = "fg_tee_session_wrap_v1";

    private byte[] wrappedIv;
    private byte[] wrappedCiphertext;

    public boolean isHardwareTeeAvailable() {
        try {
            ensureTeeKey();
            return true;
        } catch (Throwable t) {
            return false;
        }
    }

    private SecretKey ensureTeeKey() throws Exception {
        KeyStore ks = KeyStore.getInstance(KEYSTORE_PROVIDER);
        ks.load(null);
        if (ks.containsAlias(TEE_ALIAS)) {
            return (SecretKey) ks.getKey(TEE_ALIAS, null);
        }
        KeyGenerator kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec.Builder builder = new KeyGenParameterSpec.Builder(
                TEE_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true);
                kg.init(builder.build());
                return kg.generateKey();
            } catch (Throwable ignored) {
                // Fallback to standard hardware TEE when StrongBox chip is absent
                builder.setIsStrongBoxBacked(false);
            }
        }
        kg.init(builder.build());
        return kg.generateKey();
    }

    /**
     * Wraps a server-provided decryption key (hex/base64/utf8) inside AndroidKeyStore TEE.
     */
    public synchronized void wrapSessionKey(String rawServerKey) throws Exception {
        clearWrapped();
        if (rawServerKey == null || rawServerKey.trim().isEmpty()) return;
        byte[] keyBytes = decodeKeyBytes(rawServerKey.trim());
        try {
            SecretKey teeKey = ensureTeeKey();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, teeKey);
            this.wrappedIv = cipher.getIV();
            this.wrappedCiphertext = cipher.doFinal(keyBytes);
        } finally {
            Arrays.fill(keyBytes, (byte) 0);
        }
    }

    /**
     * Unwraps the 32-byte key from TEE only at the moment of native decryption.
     * Caller MUST wipe the returned array immediately after use.
     */
    public synchronized byte[] unwrapSessionKey() throws Exception {
        if (wrappedCiphertext == null || wrappedIv == null) return null;
        SecretKey teeKey = ensureTeeKey();
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, teeKey, new GCMParameterSpec(128, wrappedIv));
        return cipher.doFinal(wrappedCiphertext);
    }

    public synchronized void clearWrapped() {
        if (wrappedIv != null) Arrays.fill(wrappedIv, (byte) 0);
        if (wrappedCiphertext != null) Arrays.fill(wrappedCiphertext, (byte) 0);
        wrappedIv = null;
        wrappedCiphertext = null;
    }

    private static byte[] decodeKeyBytes(String s) {
        if (s.length() == 64 && s.matches("[0-9a-fA-F]+")) {
            byte[] out = new byte[32];
            for (int i = 0; i < 32; i++) {
                out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
            }
            return out;
        }
        try {
            byte[] b = Base64.decode(s, Base64.DEFAULT);
            if (b.length == 32) return b;
        } catch (IllegalArgumentException ignored) {}
        byte[] raw = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return Arrays.copyOf(raw, 32);
    }
}
