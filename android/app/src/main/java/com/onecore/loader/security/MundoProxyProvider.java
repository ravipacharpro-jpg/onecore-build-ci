package com.onecore.loader.security;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;

/**
 * Proxy ContentProvider in base APK so Android startup never crashes before online mundo.aar loads.
 * Once mundo.aar is loaded in RAM, delegates calls to MundoSupervisorProvider.
 */
public class MundoProxyProvider extends ContentProvider {
    private volatile ContentProvider delegate;

    @Override
    public boolean onCreate() {
        return true;
    }

    private ContentProvider ensureDelegate() {
        if (delegate != null) return delegate;
        if (!BoxRuntimeBridge.isLoaded()) return null;
        try {
            Class<?> cls = BoxRuntimeBridge.loadClass("com.featurestic.mundo.supervisor.MundoSupervisorProvider");
            ContentProvider cp = (ContentProvider) cls.getDeclaredConstructor().newInstance();
            cp.attachInfo(getContext(), null);
            delegate = cp;
            return cp;
        } catch (Throwable ignored) {
            return null;
        }
    }

    @Override
    public Bundle call(String method, String arg, Bundle extras) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.call(method, arg, extras) : null;
    }

    @Override
    public Cursor query(Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.query(uri, projection, selection, selectionArgs, sortOrder) : null;
    }

    @Override
    public String getType(Uri uri) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.getType(uri) : null;
    }

    @Override
    public Uri insert(Uri uri, ContentValues values) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.insert(uri, values) : null;
    }

    @Override
    public int delete(Uri uri, String selection, String[] selectionArgs) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.delete(uri, selection, selectionArgs) : 0;
    }

    @Override
    public int update(Uri uri, ContentValues values, String selection, String[] selectionArgs) {
        ContentProvider cp = ensureDelegate();
        return cp != null ? cp.update(uri, values, selection, selectionArgs) : 0;
    }
}
