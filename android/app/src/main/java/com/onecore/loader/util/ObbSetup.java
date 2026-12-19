package com.onecore.loader.util;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Environment;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.channels.FileChannel;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * OBB setup for ONECORE / MundoLoader.
 *
 * MundoCore.cpp redirects /storage/emulated/0/Android/obb/com.pubg.imobile/...
 * to /storage/emulated/0/Android/obb/<hostPkg>/... when the original OBB is not
 * directly readable. Because Android 11-16 Scoped Storage restricts cross-app
 * /Android/obb access, this helper locates the .obb file (from shared RDX/Liger
 * folder, original OBB folder via filename probing, downloads, or SAF picker) and
 * copies it atomically with throttled progress into this loader's host OBB dir.
 */
public final class ObbSetup {
    private ObbSetup() {}

    public static final String GAME_PKG = "com.pubg.imobile";
    public static final String DEFAULT_HOST_PKG = "com.onecore.loader";
    public static final String SHARED_DIR = "/storage/emulated/0/SdCard/Android/obb/" + GAME_PKG;
    public static final String ORIGINAL_OBB_DIR = "/storage/emulated/0/Android/obb/" + GAME_PKG;

    private static final long MIN_VALID_OBB_BYTES = 1024L * 1024L; // 1 MB
    private static final long CHUNK_SIZE = 4L * 1024L * 1024L;     // 4 MB
    private static final long PROGRESS_THROTTLE_MS = 80L;
    private static final String PREF_SAF = "onecore_saf_obb";

    public interface Progress {
        void onProgress(int percent, String message);
    }

    public static File getHostObbDir(Context ctx) {
        String hostPkg = DEFAULT_HOST_PKG;
        if (ctx != null) {
            try {
                // Triggers MediaProvider to provision Android/obb/<hostPkg> with ext_obb_rw on Android 11-16
                ctx.getObbDir();
            } catch (Throwable ignored) {}
            if (ctx.getPackageName() != null && !ctx.getPackageName().trim().isEmpty()) {
                hostPkg = ctx.getPackageName().trim();
            }
        }
        return new File(Environment.getExternalStorageDirectory(), "Android/obb/" + hostPkg);
    }

    public static boolean hasAllFilesPermission(Context ctx) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                return Environment.isExternalStorageManager();
            } catch (Throwable ignored) {
                return false;
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M && ctx != null) {
            return ctx.checkSelfPermission("android.permission.WRITE_EXTERNAL_STORAGE")
                    == PackageManager.PERMISSION_GRANTED;
        }
        return true;
    }

    /** True ONLY when this loader's own host OBB dir has a valid (>= 1 MB) .obb file. */
    public static boolean isReady() {
        return isReady(null);
    }

    public static boolean isReady(Context ctx) {
        try {
            File hostDir = getHostObbDir(ctx);
            if (!hostDir.exists() || !hostDir.isDirectory()) return false;
            cleanupTempFiles(hostDir);
            File[] files = hostDir.listFiles((d, n) ->
                    n != null && n.toLowerCase(Locale.US).endsWith(".obb"));
            if (files != null) {
                for (File f : files) {
                    if (f != null && f.isFile()) {
                        if (f.length() >= MIN_VALID_OBB_BYTES) {
                            return true;
                        } else if (f.length() == 0L) {
                            //noinspection ResultOfMethodCallIgnored
                            f.delete();
                        }
                    }
                }
            }
        } catch (Throwable ignored) {}
        return false;
    }

    /** Verifies whether the game's original OBB file can actually be opened & read directly. */
    public static String diagnoseOriginal() {
        try {
            File dir = new File(ORIGINAL_OBB_DIR);
            if (!dir.exists()) return "NO: dir missing";

            File candidate = null;
            File exact = new File(dir, "main.21735." + GAME_PKG + ".obb");
            if (exact.isFile() && exact.length() >= MIN_VALID_OBB_BYTES) {
                candidate = exact;
            } else {
                File[] files = dir.listFiles((d, n) ->
                        n != null && n.toLowerCase(Locale.US).endsWith(".obb"));
                if (files != null) {
                    for (File f : files) {
                        if (f != null && f.isFile() && f.length() >= MIN_VALID_OBB_BYTES) {
                            candidate = f;
                            break;
                        }
                    }
                }
            }
            if (candidate == null) {
                return "NO: original OBB inaccessible";
            }
            // Test actual byte read because FUSE can report exists() even when open() is denied
            try (FileInputStream fis = new FileInputStream(candidate)) {
                if (fis.read() >= 0) {
                    return "YES: " + candidate.getName() + " (" + (candidate.length() / (1024L * 1024L)) + " MB)";
                }
            }
            return "NO: empty or unreadable";
        } catch (Throwable t) {
            return "NO: " + (t.getMessage() != null ? t.getMessage() : "unreadable");
        }
    }

    /** Backward-compatible entry point. */
    public static boolean ensure(Context ctx, Progress cb) {
        return tryAutoCopy(ctx, cb);
    }

    /**
     * Auto-copy OBB into /storage/emulated/0/Android/obb/<hostPkg>/ with throttled progress callbacks.
     * Also mirrors into /storage/emulated/0/SdCard/Android/obb/com.pubg.imobile/ for cross-loader reuse.
     */
    public static boolean tryAutoCopy(Context ctx, Progress cb) {
        if (isReady(ctx)) {
            if (cb != null) cb.onProgress(100, "OBB ready");
            return true;
        }

        try {
            File destDir = getHostObbDir(ctx);
            if (!destDir.exists() && !destDir.mkdirs()) {
                return false;
            }
            cleanupTempFiles(destDir);

            List<File> sources = findSourceObbFiles(ctx);
            if (!sources.isEmpty()) {
                long totalBytes = 0L;
                for (File f : sources) {
                    totalBytes += Math.max(1L, f.length());
                }

                long baseCopied = 0L;
                for (File src : sources) {
                    File dst = new File(destDir, src.getName());
                    if (!copyFileWithProgress(src, dst, baseCopied, totalBytes, cb)) {
                        return false;
                    }
                    baseCopied += src.length();
                    writeBackToShared(dst);
                }
                if (isReady(ctx)) {
                    if (cb != null) cb.onProgress(100, "OBB synced");
                    return true;
                }
            }

            // Fallback: try persisted SAF tree URI if user granted it earlier
            if (tryCopyFromSavedSaf(ctx, cb)) {
                if (cb != null) cb.onProgress(100, "OBB synced");
                return true;
            }

            // Last-resort rooted shell copy fallback (for rooted devices where Java FUSE blocks Android/obb)
            if (trySuCopyToHost(destDir, cb)) {
                if (cb != null) cb.onProgress(100, "OBB synced");
                return true;
            }
        } catch (Throwable t) {
            if (cb != null) cb.onProgress(0, "OBB sync failed: " + t.getMessage());
        }
        return isReady(ctx);
    }

    private static void discoverViaShell(File origDir, Map<String, File> byName) {
        for (String sh : new String[]{"sh", "su"}) {
            Process p = null;
            try {
                p = new ProcessBuilder(sh, "-c", "ls -1 " + origDir.getAbsolutePath()).start();
                try (java.io.BufferedReader br = new java.io.BufferedReader(
                        new java.io.InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) {
                        String n = line.trim();
                        if (n.toLowerCase(Locale.US).endsWith(".obb")) {
                            File f = new File(origDir, n);
                            if (f.isFile() && f.length() >= MIN_VALID_OBB_BYTES && isReadableFile(f)) {
                                byName.put(n, f);
                            }
                        }
                    }
                }
                p.waitFor();
                if (!byName.isEmpty()) return;
            } catch (Throwable ignored) {
            } finally {
                if (p != null) p.destroy();
            }
        }
    }

    private static boolean trySuCopyToHost(File destDir, Progress cb) {
        Process p = null;
        try {
            if (cb != null) cb.onProgress(10, "Syncing OBB (10%)");
            String cmd = "for f in " + ORIGINAL_OBB_DIR + "/*.obb; do "
                    + "[ -f \"$f\" ] && cp -f \"$f\" \"" + destDir.getAbsolutePath() + "/\" && chmod 660 \""
                    + destDir.getAbsolutePath() + "/$(basename \"$f\")\"; done";
            p = new ProcessBuilder("su", "-c", cmd).start();
            int rc = p.waitFor();
            return rc == 0;
        } catch (Throwable ignored) {
            return false;
        } finally {
            if (p != null) p.destroy();
        }
    }

    public static Intent treePickerIntent() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT_TREE);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION
                | Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION
                | Intent.FLAG_GRANT_PREFIX_URI_PERMISSION);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Uri initialUri = Uri.parse(
                    "content://com.android.externalstorage.documents/document/primary%3AAndroid%2Fobb%2F"
                            + Uri.encode(GAME_PKG));
            intent.putExtra(DocumentsContract.EXTRA_INITIAL_URI, initialUri);
        }
        return intent;
    }

    public static boolean tryCopyFromSavedSaf(Context ctx, Progress cb) {
        if (ctx == null) return false;
        try {
            SharedPreferences sp = ctx.getSharedPreferences(PREF_SAF, Context.MODE_PRIVATE);
            String saved = sp.getString("saf_tree_" + GAME_PKG, null);
            if (saved != null && !saved.isEmpty()) {
                return copyFromTreeUri(ctx, Uri.parse(saved), cb);
            }
        } catch (Throwable ignored) {}
        return false;
    }

    public static boolean copyFromTreeUri(Context ctx, Uri treeUri, Progress cb) {
        if (ctx == null || treeUri == null) return false;
        try {
            try {
                ctx.getContentResolver().takePersistableUriPermission(
                        treeUri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Throwable ignored) {}

            ctx.getSharedPreferences(PREF_SAF, Context.MODE_PRIVATE)
                    .edit()
                    .putString("saf_tree_" + GAME_PKG, treeUri.toString())
                    .apply();

            File destDir = getHostObbDir(ctx);
            if (!destDir.exists() && !destDir.mkdirs()) return false;
            cleanupTempFiles(destDir);

            String treeDocId = DocumentsContract.getTreeDocumentId(treeUri);
            Uri childrenUri = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, treeDocId);
            String[] proj = new String[]{
                    DocumentsContract.Document.COLUMN_DOCUMENT_ID,
                    DocumentsContract.Document.COLUMN_DISPLAY_NAME,
                    DocumentsContract.Document.COLUMN_SIZE
            };

            List<String[]> obbDocs = new ArrayList<>();
            try (Cursor c = ctx.getContentResolver().query(childrenUri, proj, null, null, null)) {
                if (c != null) {
                    while (c.moveToNext()) {
                        String docId = c.getString(0);
                        String name = c.getString(1);
                        long size = c.getLong(2);
                        if (name != null && name.toLowerCase(Locale.US).endsWith(".obb") && size >= MIN_VALID_OBB_BYTES) {
                            if (name.contains(GAME_PKG) || treeDocId.endsWith(GAME_PKG)) {
                                obbDocs.add(new String[]{docId, name, String.valueOf(size)});
                            }
                        } else if (GAME_PKG.equals(name) && docId != null) {
                            Uri subChildren = DocumentsContract.buildChildDocumentsUriUsingTree(treeUri, docId);
                            try (Cursor sc = ctx.getContentResolver().query(subChildren, proj, null, null, null)) {
                                if (sc != null) {
                                    while (sc.moveToNext()) {
                                        String sDocId = sc.getString(0);
                                        String sName = sc.getString(1);
                                        long sSize = sc.getLong(2);
                                        if (sName != null && sName.toLowerCase(Locale.US).endsWith(".obb") && sSize >= MIN_VALID_OBB_BYTES) {
                                            obbDocs.add(new String[]{sDocId, sName, String.valueOf(sSize)});
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (obbDocs.isEmpty()) return false;

            long totalBytes = 0L;
            for (String[] d : obbDocs) {
                totalBytes += Math.max(1L, Long.parseLong(d[2]));
            }

            long copiedBytes = 0L;
            byte[] buf = new byte[512 * 1024];
            long lastUiMs = 0L;

            if (cb != null) cb.onProgress(0, "Syncing OBB (0%)");

            for (String[] d : obbDocs) {
                Uri fileUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, d[0]);
                String name = d[1];
                long expectedSize = Long.parseLong(d[2]);
                File dst = new File(destDir, name);
                if (dst.isFile() && dst.length() == expectedSize) {
                    copiedBytes += expectedSize;
                    writeBackToShared(dst);
                    continue;
                }

                File tmp = new File(destDir, name + ".tmp");
                if (tmp.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }

                try (InputStream in = ctx.getContentResolver().openInputStream(fileUri);
                     FileOutputStream out = new FileOutputStream(tmp)) {
                    if (in == null) return false;
                    int read;
                    while ((read = in.read(buf)) != -1) {
                        out.write(buf, 0, read);
                        copiedBytes += read;
                        long now = System.currentTimeMillis();
                        if (cb != null && (now - lastUiMs >= PROGRESS_THROTTLE_MS || copiedBytes >= totalBytes)) {
                            lastUiMs = now;
                            int pct = (int) Math.min(100L, (copiedBytes * 100L) / Math.max(1L, totalBytes));
                            long copiedMb = copiedBytes / (1024L * 1024L);
                            long totalMb = Math.max(1L, totalBytes / (1024L * 1024L));
                            cb.onProgress(pct, "Syncing OBB (" + pct + "%) • " + copiedMb + "/" + totalMb + " MB");
                        }
                    }
                    out.flush();
                }

                if (tmp.length() >= MIN_VALID_OBB_BYTES) {
                    if (dst.exists()) {
                        //noinspection ResultOfMethodCallIgnored
                        dst.delete();
                    }
                    if (!tmp.renameTo(dst)) return false;
                    writeBackToShared(dst);
                } else {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                    return false;
                }
            }
            if (cb != null && isReady(ctx)) cb.onProgress(100, "OBB synced");
            return isReady(ctx);
        } catch (Throwable t) {
            return false;
        }
    }

    public static boolean copyFromUri(Context ctx, Uri uri, Progress cb) {
        if (ctx == null || uri == null) return false;
        try {
            String name = null;
            long total = 0L;
            try (Cursor c = ctx.getContentResolver().query(uri, null, null, null, null)) {
                if (c != null && c.moveToFirst()) {
                    int nameIdx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                    if (nameIdx >= 0) name = c.getString(nameIdx);
                    int sizeIdx = c.getColumnIndex(OpenableColumns.SIZE);
                    if (sizeIdx >= 0) total = c.getLong(sizeIdx);
                }
            }
            if (name == null || name.trim().isEmpty()) {
                name = "main.21735." + GAME_PKG + ".obb";
            }
            if (!name.toLowerCase(Locale.US).endsWith(".obb")) return false;

            File destDir = getHostObbDir(ctx);
            if (!destDir.exists() && !destDir.mkdirs()) return false;
            cleanupTempFiles(destDir);

            File dst = new File(destDir, name);
            File tmp = new File(destDir, name + ".tmp");
            if (tmp.exists()) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }

            if (cb != null) cb.onProgress(0, "Syncing OBB (0%)");
            byte[] buf = new byte[512 * 1024];
            long copied = 0L;
            long lastUiMs = 0L;

            try (InputStream in = ctx.getContentResolver().openInputStream(uri);
                 FileOutputStream out = new FileOutputStream(tmp)) {
                if (in == null) return false;
                int r;
                while ((r = in.read(buf)) != -1) {
                    out.write(buf, 0, r);
                    copied += r;
                    long now = System.currentTimeMillis();
                    if (cb != null && total > 0 && (now - lastUiMs >= PROGRESS_THROTTLE_MS || copied >= total)) {
                        lastUiMs = now;
                        int pct = (int) Math.min(100L, (copied * 100L) / total);
                        long copiedMb = copied / (1024L * 1024L);
                        long totalMb = Math.max(1L, total / (1024L * 1024L));
                        cb.onProgress(pct, "Syncing OBB (" + pct + "%) • " + copiedMb + "/" + totalMb + " MB");
                    }
                }
                out.flush();
            }

            if (tmp.length() >= MIN_VALID_OBB_BYTES) {
                if (dst.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    dst.delete();
                }
                if (!tmp.renameTo(dst)) return false;
                writeBackToShared(dst);
            } else {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                return false;
            }
            if (cb != null && isReady(ctx)) cb.onProgress(100, "OBB synced");
            return isReady(ctx);
        } catch (Throwable t) {
            return false;
        }
    }

    private static List<File> findSourceObbFiles(Context ctx) {
        Map<String, File> byName = new LinkedHashMap<>();
        File root = Environment.getExternalStorageDirectory();

        // 1. Check shared RDX / Liger / Featurestic folders first (always accessible with All Files Access)
        File[] sharedDirs = new File[]{
                new File(root, "SdCard/Android/obb/" + GAME_PKG),
                new File(root, "Sdcard/Android/obb/" + GAME_PKG),
                new File(root, "SdCard/0/Android/obb/" + GAME_PKG),
                new File(root, "SdCard/Android/obb")
        };
        scanDirsForObb(sharedDirs, byName, true);

        // 2. Check original /Android/obb/com.pubg.imobile (direct listFiles + versionCode filename probing)
        if (byName.isEmpty()) {
            File origDir = new File(root, "Android/obb/" + GAME_PKG);
            scanDirsForObb(new File[]{origDir}, byName, true);

            if (byName.isEmpty()) {
                probeReadableObb(origDir, 21735, byName);
                if (ctx != null) {
                    try {
                        PackageInfo pi = ctx.getPackageManager().getPackageInfo(GAME_PKG, 0);
                        if (pi != null && pi.versionCode > 0) {
                            probeVersionRange(origDir, pi.versionCode, 80, byName);
                            for (int div : new int[]{10, 100}) {
                                if (pi.versionCode / div > 1000) {
                                    probeVersionRange(origDir, pi.versionCode / div, 40, byName);
                                }
                            }
                        }
                    } catch (Throwable ignored) {}
                }
                // RDX-style fast sweep of standard 5-digit BGMI/PUBG OBB version codes
                if (byName.isEmpty()) {
                    for (int vc = 24000; vc >= 14000; vc -= 5) {
                        probeReadableObb(origDir, vc, byName);
                        if (!byName.isEmpty()) break;
                    }
                }
                // Shell `ls` discovery fallback (bypasses Java listFiles() == null on some ROMs)
                if (byName.isEmpty()) {
                    discoverViaShell(origDir, byName);
                }
            }
        }

        // 3. Fallback common user download / OBB directories
        if (byName.isEmpty()) {
            File[] fallbackDirs = new File[]{
                    new File(root, "Download"),
                    new File(root, "Download/" + GAME_PKG),
                    new File(root, "Download/Telegram"),
                    new File(root, "OBB"),
                    new File(root, "OBB/" + GAME_PKG),
                    new File(root, "obb"),
                    new File(root, "obb/" + GAME_PKG)
            };
            scanDirsForObb(fallbackDirs, byName, false);
        }

        return new ArrayList<>(byName.values());
    }

    private static void scanDirsForObb(File[] dirs, Map<String, File> byName, boolean anyObbName) {
        if (dirs == null) return;
        for (File dir : dirs) {
            if (dir == null || !dir.isDirectory()) continue;
            File[] files = dir.listFiles((d, name) -> {
                if (name == null) return false;
                String lower = name.toLowerCase(Locale.US);
                if (!lower.endsWith(".obb")) return false;
                if (anyObbName) return lower.contains(GAME_PKG) || lower.startsWith("main.") || lower.startsWith("patch.");
                return lower.contains(GAME_PKG);
            });
            if (files == null) continue;
            for (File f : files) {
                if (f != null && f.isFile() && f.length() >= MIN_VALID_OBB_BYTES && !byName.containsKey(f.getName())) {
                    if (isReadableFile(f)) {
                        byName.put(f.getName(), f);
                    }
                }
            }
        }
    }

    private static void probeVersionRange(File dir, int baseVc, int radius, Map<String, File> byName) {
        for (int delta = 10; delta >= -radius; delta--) {
            int vc = baseVc + delta;
            if (vc <= 0) continue;
            probeReadableObb(dir, vc, byName);
            if (!byName.isEmpty()) return;
        }
    }

    private static void probeReadableObb(File dir, int vc, Map<String, File> byName) {
        String[] prefixes = {"main.", "patch."};
        for (String p : prefixes) {
            String name = p + vc + "." + GAME_PKG + ".obb";
            if (byName.containsKey(name)) continue;
            File f = new File(dir, name);
            if (f.isFile() && f.length() >= MIN_VALID_OBB_BYTES && isReadableFile(f)) {
                byName.put(name, f);
            }
        }
    }

    private static boolean isReadableFile(File f) {
        try (FileInputStream fis = new FileInputStream(f)) {
            return fis.read() >= 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private static boolean copyFileWithProgress(File src, File dst, long baseCopied, long totalBytes, Progress cb) {
        long size = src.length();
        if (dst.isFile() && dst.length() == size && size >= MIN_VALID_OBB_BYTES) {
            if (cb != null) {
                int pct = (int) Math.min(100L, ((baseCopied + size) * 100L) / Math.max(1L, totalBytes));
                cb.onProgress(pct, "Syncing OBB (" + pct + "%)");
            }
            return true;
        }

        File parent = dst.getParentFile();
        if (parent != null && !parent.exists()) {
            //noinspection ResultOfMethodCallIgnored
            parent.mkdirs();
        }
        File tmp = new File(dst.getAbsolutePath() + ".tmp");
        if (tmp.exists()) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }

        if (cb != null) {
            int startPct = (int) Math.min(100L, (baseCopied * 100L) / Math.max(1L, totalBytes));
            cb.onProgress(startPct, "Syncing OBB (" + startPct + "%)");
        }

        try (FileInputStream in = new FileInputStream(src);
             FileOutputStream out = new FileOutputStream(tmp);
             FileChannel ich = in.getChannel();
             FileChannel och = out.getChannel()) {
            long pos = 0L;
            long lastUiMs = 0L;
            while (pos < size) {
                long n = ich.transferTo(pos, Math.min(CHUNK_SIZE, size - pos), och);
                if (n <= 0) break;
                pos += n;
                long now = System.currentTimeMillis();
                if (cb != null && (now - lastUiMs >= PROGRESS_THROTTLE_MS || pos >= size)) {
                    lastUiMs = now;
                    long totalDone = baseCopied + pos;
                    int pct = (int) Math.min(100L, (totalDone * 100L) / Math.max(1L, totalBytes));
                    long copiedMb = totalDone / (1024L * 1024L);
                    long totalMb = Math.max(1L, totalBytes / (1024L * 1024L));
                    cb.onProgress(pct, "Syncing OBB (" + pct + "%) • " + copiedMb + "/" + totalMb + " MB");
                }
            }
            out.flush();
        } catch (Throwable t) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
            return false;
        }

        if (tmp.length() >= MIN_VALID_OBB_BYTES) {
            if (dst.exists()) {
                //noinspection ResultOfMethodCallIgnored
                dst.delete();
            }
            return tmp.renameTo(dst) || dst.exists();
        }
        //noinspection ResultOfMethodCallIgnored
        tmp.delete();
        return false;
    }

    private static void writeBackToShared(File hostObbFile) {
        if (hostObbFile == null || !hostObbFile.isFile() || hostObbFile.length() < MIN_VALID_OBB_BYTES) return;
        try {
            File sharedDir = new File(SHARED_DIR);
            if (!sharedDir.exists() && !sharedDir.mkdirs()) return;
            File shared = new File(sharedDir, hostObbFile.getName());
            if (shared.isFile() && shared.length() == hostObbFile.length()) return;
            File tmp = new File(sharedDir, hostObbFile.getName() + ".tmp");
            try (FileInputStream in = new FileInputStream(hostObbFile);
                 FileOutputStream out = new FileOutputStream(tmp);
                 FileChannel ich = in.getChannel();
                 FileChannel och = out.getChannel()) {
                long pos = 0L;
                long size = hostObbFile.length();
                while (pos < size) {
                    long n = ich.transferTo(pos, Math.min(CHUNK_SIZE, size - pos), och);
                    if (n <= 0) break;
                    pos += n;
                }
                out.flush();
            }
            if (tmp.length() == hostObbFile.length()) {
                if (shared.exists()) {
                    //noinspection ResultOfMethodCallIgnored
                    shared.delete();
                }
                //noinspection ResultOfMethodCallIgnored
                tmp.renameTo(shared);
            } else {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
            }
        } catch (Throwable ignored) {}
    }

    private static void cleanupTempFiles(File dir) {
        try {
            if (dir == null || !dir.exists() || !dir.isDirectory()) return;
            File[] files = dir.listFiles();
            if (files == null) return;
            for (File f : files) {
                if (f != null && f.isFile()) {
                    String n = f.getName().toLowerCase(Locale.US);
                    if (n.endsWith(".obb.tmp") || n.endsWith(".obb.copying")) {
                        //noinspection ResultOfMethodCallIgnored
                        f.delete();
                    }
                }
            }
        } catch (Throwable ignored) {}
    }
}
