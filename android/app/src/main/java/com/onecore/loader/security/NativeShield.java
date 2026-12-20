package com.onecore.loader.security;

import android.os.Debug;

public final class NativeShield {
    static {
        System.loadLibrary("core_rt");
    }

    private NativeShield() {}

    public static native boolean nativeIsDebuggerAttached();
    public static native void nativeWipeArray(byte[] data);
    public static native String nativeGetEndpoint();
    public static native byte[] nativeBeginKeyExchange();
    public static native boolean nativeUnwrapSessionKey(
            byte[] srvPubkey, byte[] iv12, byte[] ct32, byte[] tag16, byte[] ticketBytes);
    public static native void nativeClearSessionKey();
    public static native String nativeLoadFgpkSoWithSession(
            byte[] elfBytes, long secOffset, long secSize,
            byte[] nonce12, byte[] tag16, byte[] aadBytes, byte[] saltBytes);
    public static native int nativeDecryptFgpkSoToMemfd(
            byte[] elfBytes, long secOffset, long secSize,
            byte[] nonce12, byte[] tag16, byte[] aadBytes, byte[] saltBytes);
    public static native byte[] nativeDecryptAarEntryWithSession(
            byte[] ctBytes, byte[] nonce12, byte[] tag16, byte[] aadBytes, byte[] saltBytes);
    public static native int nativeDecryptAarEntryToMemfd(
            String name, byte[] ctBytes, byte[] nonce12, byte[] tag16, byte[] aadBytes, byte[] saltBytes);
    public static native int nativeCreateMemfd(String name, byte[] data);
    public static native String nativeSampleThread(int tid);
    public static native void nativeInstallCrashHandler(String outPath);

    public static boolean isTamperedOrDebugged() {
        return Debug.isDebuggerConnected() || Debug.waitingForDebugger() || nativeIsDebuggerAttached();
    }
}
