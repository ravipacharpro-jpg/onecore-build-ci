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
            BoxRuntimeBridge.loadInChildProcess(base);
        }
    }
}
