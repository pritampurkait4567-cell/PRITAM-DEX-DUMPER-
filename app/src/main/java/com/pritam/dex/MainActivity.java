package com.pritam.dex;

import android.app.Activity;
import android.os.Bundle;
import android.content.Intent;
import android.net.Uri;
import android.database.Cursor;
import android.provider.OpenableColumns;
import android.view.Gravity;
import android.view.View;
import android.widget.*;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.PackageInfo;
import java.io.*;
import java.security.MessageDigest;
import java.util.*;
import java.util.zip.*;

public class MainActivity extends Activity {
    private static final int PICK_FILE = 41;
    private static final int CREATE_REPORT = 42;
    private LinearLayout root, logBox;
    private TextView status;
    private Uri selectedUri;

    private int green = Color.rgb(0,255,110);
    private int pink = Color.rgb(255,65,170);
    private int cyan = Color.rgb(50,220,255);
    private int bg = Color.rgb(5,20,13);

    @Override public void onCreate(Bundle b) {
        super.onCreate(b);
        buildUi();
    }

    private GradientDrawable panel(int color) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(24);
        d.setStroke(2, pink);
        return d;
    }

    private TextView text(String s, int size, int color, boolean bold) {
        TextView t = new TextView(this);
        t.setText(s);
        t.setTextColor(color);
        t.setTextSize(size);
        t.setPadding(18, 12, 18, 12);
        if (bold) t.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        else t.setTypeface(Typeface.MONOSPACE);
        return t;
    }

    private Button button(String label) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextColor(green);
        b.setAllCaps(false);
        b.setBackground(panel(Color.rgb(12,42,27)));
        return b;
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(18, 22, 18, 24);
        root.setBackgroundColor(bg);
        scroll.addView(root);

        root.addView(text("PRITAM DEX DUMPER", 25, green, true));
        root.addView(text("APK • ZIP • DEX STATIC ANALYSIS  |  v1.0", 12, cyan, true));

        status = text("● SYSTEM READY — SELECT AN AUTHORIZED APK OR ZIP", 12, green, true);
        status.setBackground(panel(Color.rgb(10,35,22)));
        root.addView(status);

        Button pick = button("SELECT APK / ZIP");
        pick.setOnClickListener(v -> chooseFile());
        root.addView(pick);

        Button scan = button("SCAN & EXTRACT DEX");
        scan.setOnClickListener(v -> {
            if (selectedUri == null) {
                log("Select an APK or ZIP first.");
                return;
            }
            new Thread(() -> scanSelected()).start();
        });
        root.addView(scan);

        Button report = button("EXPORT LAST REPORT");
        report.setOnClickListener(v -> exportReport());
        root.addView(report);

        root.addView(text("ANALYSIS CONSOLE", 16, pink, true));
        logBox = new LinearLayout(this);
        logBox.setOrientation(LinearLayout.VERTICAL);
        logBox.setPadding(8,8,8,8);
        logBox.setBackground(panel(Color.rgb(8,28,18)));
        root.addView(logBox);
        log("Ready. This tool performs static scanning only.");
        log("Encrypted payloads are identified only as unknown data; no protection bypass.");
        setContentView(scroll);
    }

    private void chooseFile() {
        Intent i = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        i.setType("*/*");
        i.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
            "application/vnd.android.package-archive",
            "application/zip",
            "application/octet-stream"
        });
        i.addCategory(Intent.CATEGORY_OPENABLE);
        startActivityForResult(i, PICK_FILE);
    }

    @Override protected void onActivityResult(int req, int result, Intent data) {
        super.onActivityResult(req, result, data);
        if (req == PICK_FILE && result == RESULT_OK && data != null) {
            selectedUri = data.getData();
            try {
                getContentResolver().takePersistableUriPermission(
                    selectedUri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
            } catch (Exception ignored) {}
            status.setText("● SELECTED: " + getDisplayName(selectedUri));
            log("Selected: " + getDisplayName(selectedUri));
        } else if (req == CREATE_REPORT && result == RESULT_OK && data != null
                && data.getData() != null) {
            try (InputStream in = new FileInputStream(lastReport);
                 OutputStream out = getContentResolver().openOutputStream(data.getData())) {
                byte[] buffer = new byte[8192];
                int count;
                while ((count = in.read(buffer)) != -1) out.write(buffer, 0, count);
                log("Report exported successfully.");
            } catch (Exception e) {
                log("Export failed: " + e.getMessage());
            }
        }
    }

    private String getDisplayName(Uri uri) {
        String name = "selected_file";
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) name = c.getString(idx);
            }
        } catch (Exception ignored) {}
        return name;
    }

    private void log(String message) {
        runOnUiThread(() -> {
            if (logBox != null) logBox.addView(text("> " + message, 11, cyan, false));
        });
    }

    private void scanSelected() {
        ArrayList<String> found = new ArrayList<>();
        StringBuilder report = new StringBuilder();
        report.append("PRITAM DEX DUMPER REPORT\n");
        report.append("Generated: ").append(new Date()).append("\n");
        report.append("Input: ").append(getDisplayName(selectedUri)).append("\n\n");

        File outDir = new File(getExternalFilesDir(null), "PritamDexOutput");
        File dexDir = new File(outDir, "dex_files");
        dexDir.mkdirs();

        try (InputStream in = getContentResolver().openInputStream(selectedUri);
             ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) bytes.write(buf, 0, n);
            byte[] archive = bytes.toByteArray();

            report.append("Input SHA-256: ").append(sha256(archive)).append("\n");
            scanZip(new ByteArrayInputStream(archive), getDisplayName(selectedUri),
                    0, dexDir, found, report);

            if (getDisplayName(selectedUri).toLowerCase(Locale.ROOT).endsWith(".apk")) {
                report.append("\nAPK PACKAGE METADATA\n");
                try {
                    PackageManager pm = getPackageManager();
                    PackageInfo pi = pm.getPackageArchiveInfo(
                        copyForMetadata(archive).getAbsolutePath(),
                        PackageManager.GET_PERMISSIONS);
                    if (pi != null) {
                        report.append("Package: ").append(pi.packageName).append("\n");
                        if (pi.requestedPermissions != null)
                            for (String p : pi.requestedPermissions)
                                report.append("Permission: ").append(p).append("\n");
                    } else report.append("Package metadata unavailable.\n");
                } catch (Exception e) {
                    report.append("Metadata error: ").append(e.getMessage()).append("\n");
                }
            }

            report.append("\nDEX FILE COUNT: ").append(found.size()).append("\n");
            File reportFile = new File(outDir, "report.txt");
            writeText(reportFile, report.toString());
            lastReport = reportFile;
            log("Scan complete. DEX candidates: " + found.size());
            log("Output: " + outDir.getAbsolutePath());
            log("Report saved: " + reportFile.getAbsolutePath());
            runOnUiThread(() -> status.setText("● SCAN COMPLETE — " + found.size() + " DEX FILE(S)"));
        } catch (Exception e) {
            log("ERROR: " + e.getMessage());
            runOnUiThread(() -> status.setText("● SCAN FAILED"));
        }
    }

    private File copyForMetadata(byte[] data) throws IOException {
        File f = new File(getCacheDir(), "metadata.apk");
        try (FileOutputStream o = new FileOutputStream(f)) { o.write(data); }
        return f;
    }

    private void scanZip(InputStream input, String label, int depth, File dexDir,
                         ArrayList<String> found, StringBuilder report) throws Exception {
        if (depth > 4) return;
        try (ZipInputStream zis = new ZipInputStream(new BufferedInputStream(input))) {
            ZipEntry entry;
            byte[] buf = new byte[32 * 1024];
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.isDirectory()) continue;
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                int n;
                while ((n = zis.read(buf)) != -1) {
                    if (out.size() + n > 80 * 1024 * 1024) {
                        log("Skipped oversized entry: " + entry.getName());
                        break;
                    }
                    out.write(buf, 0, n);
                }
                byte[] data = out.toByteArray();
                String source = label + "!/" + entry.getName();

                int pos = 0;
                while ((pos = indexOf(data, new byte[]{'d','e','x','\n'}, pos)) >= 0) {
                    DexInfo info = validateDex(data, pos);
                    if (info != null) {
                        byte[] dex = Arrays.copyOfRange(data, pos, pos + info.fileSize);
                        String hash = sha256(dex);
                        if (!found.contains(hash)) {
                            found.add(hash);
                            File f = new File(dexDir, "classes_" + found.size() + ".dex");
                            try (FileOutputStream fos = new FileOutputStream(f)) { fos.write(dex); }
                            String line = source + " | DEX " + info.version +
                                " | " + info.fileSize + " bytes | " + hash;
                            report.append(line).append("\n");
                            log("DEX FOUND: " + source + " (" + info.fileSize + " bytes)");
                        }
                    }
                    pos++;
                }

                if (depth < 4 && data.length >= 4 &&
                    data[0] == 'P' && data[1] == 'K') {
                    scanZip(new ByteArrayInputStream(data), source, depth + 1,
                            dexDir, found, report);
                }
            }
        }
    }

    private static class DexInfo {
        int fileSize;
        String version;
    }

    private DexInfo validateDex(byte[] d, int off) {
        if (d.length - off < 112) return null;
        if (d[off+7] != 0) return null;
        int size = leInt(d, off + 32);
        int header = leInt(d, off + 36);
        int endian = leInt(d, off + 40);
        if (header != 112 || endian != 0x12345678) return null;
        if (size < 112 || size > d.length - off) return null;
        DexInfo x = new DexInfo();
        x.fileSize = size;
        x.version = new String(d, off + 4, 3);
        return x;
    }

    private int leInt(byte[] b, int p) {
        return (b[p] & 255) | ((b[p+1] & 255) << 8) |
               ((b[p+2] & 255) << 16) | ((b[p+3] & 255) << 24);
    }

    private int indexOf(byte[] data, byte[] pattern, int start) {
        outer: for (int i = Math.max(0,start); i <= data.length-pattern.length; i++) {
            for (int j=0;j<pattern.length;j++)
                if (data[i+j] != pattern[j]) continue outer;
            return i;
        }
        return -1;
    }

    private String sha256(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] hash = md.digest(data);
        StringBuilder s = new StringBuilder();
        for (byte b : hash) s.append(String.format(Locale.ROOT,"%02x",b));
        return s.toString();
    }

    private void writeText(File f, String s) throws IOException {
        try (FileOutputStream out = new FileOutputStream(f)) {
            out.write(s.getBytes("UTF-8"));
        }
    }

    private File lastReport;

    private void exportReport() {
        if (lastReport == null || !lastReport.exists()) {
            log("Run a scan before exporting a report.");
            return;
        }
        Intent i = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        i.addCategory(Intent.CATEGORY_OPENABLE);
        i.setType("text/plain");
        i.putExtra(Intent.EXTRA_TITLE, "pritam_dex_report.txt");
        startActivityForResult(i, CREATE_REPORT);
    }
}
