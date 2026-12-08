package dev.agentaccess.broker;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.webkit.CookieManager;
import android.webkit.URLUtil;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient.FileChooserParams;
import android.widget.Toast;

import androidx.activity.result.ActivityResultLauncher;
import androidx.activity.result.contract.ActivityResultContracts;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.URI;
import java.net.URL;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class WebFileTransfers {
    private record Download(ConnectionSettings connection, String url, String userAgent) {}

    private static final String SAVE_REQUEST = "saveRequest";
    private static final ExecutorService DOWNLOADS = Executors.newSingleThreadExecutor();
    private final MainActivity activity;
    private final ActivityResultLauncher<Intent> uploadPicker;
    private final ActivityResultLauncher<Intent> savePicker;
    private ValueCallback<Uri[]> selectedFiles;
    private Download pendingDownload;

    WebFileTransfers(MainActivity activity, Bundle savedInstanceState) {
        this.activity = activity;
        pendingDownload = restoreDownload(savedInstanceState);
        uploadPicker = activity.registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
            if (selectedFiles == null) return;
            // parseResult handles a single selection. ACTION_GET_CONTENT also returns ClipData for multiple files.
            Intent data = result.getData();
            Uri[] files = FileChooserParams.parseResult(result.getResultCode(), data);
            if (result.getResultCode() == Activity.RESULT_OK && data != null && data.getClipData() != null) {
                var clip = data.getClipData();
                files = new Uri[clip.getItemCount()];
                for (int index = 0; index < files.length; index++) files[index] = clip.getItemAt(index).getUri();
            }
            if (files != null && Arrays.stream(files).anyMatch(uri -> uri == null
                    || !ContentResolver.SCHEME_CONTENT.equals(uri.getScheme()))) {
                files = null;
            }
            returnFiles(files);
        });
        savePicker = activity.registerForActivityResult(new ActivityResultContracts.StartActivityForResult(), result -> {
            Download requested = pendingDownload;
            pendingDownload = null;
            Intent data = result.getData();
            if (result.getResultCode() != Activity.RESULT_OK || data == null) return;
            Uri destination = data.getData();
            if (destination == null || !ContentResolver.SCHEME_CONTENT.equals(destination.getScheme())) return;
            if (requested == null) {
                activity.notifyUser(R.string.download_failed);
                return;
            }
            String cookie = CookieManager.getInstance().getCookie(requested.url());
            Context app = activity.getApplicationContext();
            DOWNLOADS.execute(() -> transfer(app, requested, destination, cookie));
        });
    }

    void saveState(Bundle outState) {
        if (pendingDownload == null) return;
        Bundle state = new Bundle();
        state.putString("origin", pendingDownload.connection().origin().toString());
        state.putString("proxy", pendingDownload.connection().proxyAddress());
        state.putString("url", pendingDownload.url());
        state.putString("userAgent", pendingDownload.userAgent());
        outState.putBundle(SAVE_REQUEST, state);
    }

    private static Download restoreDownload(Bundle savedInstanceState) {
        Bundle state = savedInstanceState == null ? null : savedInstanceState.getBundle(SAVE_REQUEST);
        if (state == null) return null;
        try {
            ConnectionSettings connection = new ConnectionSettings(
                    ConnectionSettings.parseOrigin(state.getString("origin", "")),
                    ConnectionSettings.parseProxy(state.getString("proxy", "")));
            String url = state.getString("url");
            return connection.sameOrigin(ConnectionSettings.webOrigin(url))
                    ? new Download(connection, url, state.getString("userAgent")) : null;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    boolean choose(ValueCallback<Uri[]> callback, FileChooserParams params) {
        if (selectedFiles != null) {
            callback.onReceiveValue(null);
            return true;
        }
        selectedFiles = callback;
        try {
            Intent intent = params.createIntent();
            if (params.getMode() == FileChooserParams.MODE_OPEN_MULTIPLE) {
                intent.putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true);
            }
            uploadPicker.launch(intent);
        } catch (ActivityNotFoundException missingPicker) {
            returnFiles(null);
            activity.notifyUser(R.string.file_picker_unavailable);
        }
        return true;
    }

    void save(ConnectionSettings connection, String url, String userAgent, String disposition, String type) {
        if (!connection.sameOrigin(ConnectionSettings.webOrigin(url))) {
            activity.notifyUser(R.string.download_unavailable);
            return;
        }
        if (pendingDownload != null) return;
        String fileName = URLUtil.guessFileName(url, disposition, type);
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT)
                .addCategory(Intent.CATEGORY_OPENABLE)
                .setType(type == null || type.isEmpty() ? "application/octet-stream" : type)
                .putExtra(Intent.EXTRA_TITLE, fileName);
        pendingDownload = new Download(connection, url, userAgent);
        try {
            savePicker.launch(intent);
        } catch (ActivityNotFoundException missingPicker) {
            pendingDownload = null;
            activity.notifyUser(R.string.file_picker_unavailable);
        }
    }

    private static void transfer(Context app, Download requested, Uri destination, String cookie) {
        ContentResolver resolver = app.getContentResolver();
        int result = R.string.download_failed;
        HttpURLConnection request = null;
        try {
            request = openDownload(requested);
            if (cookie != null) request.setRequestProperty("Cookie", cookie);
            if (requested.userAgent() != null) request.setRequestProperty("User-Agent", requested.userAgent());
            if (request.getResponseCode() != HttpURLConnection.HTTP_OK) throw new IOException("Download refused");
            try (InputStream input = request.getInputStream(); OutputStream output = resolver.openOutputStream(destination)) {
                if (output == null) throw new IOException("Cannot open destination");
                byte[] buffer = new byte[32 * 1024];
                int count;
                while ((count = input.read(buffer)) != -1) {
                    output.write(buffer, 0, count);
                }
            }
            result = R.string.download_complete;
        } catch (IOException | SecurityException failed) {
            try {
                // ACTION_CREATE_DOCUMENT allocates a new file for this request.
                DocumentsContract.deleteDocument(resolver, destination);
            } catch (IOException | RuntimeException ignored) {
                // Some document providers do not allow deleting an incomplete file.
            }
        } finally {
            if (request != null) request.disconnect();
        }
        int message = result;
        new Handler(Looper.getMainLooper()).post(() -> Toast.makeText(app, message, Toast.LENGTH_LONG).show());
    }

    private static HttpURLConnection openDownload(Download requested) throws IOException {
        URL url = new URL(requested.url());
        URI socks = requested.connection().proxy();
        HttpURLConnection request;
        if (socks == null) {
            request = (HttpURLConnection) url.openConnection();
        } else {
            // Android's HTTP client leaves the destination unresolved for SOCKS routes.
            InetSocketAddress address = InetSocketAddress.createUnresolved(socks.getHost(), socks.getPort());
            request = (HttpURLConnection) url.openConnection(new Proxy(Proxy.Type.SOCKS, address));
        }
        // Only give the Broker's cookie to the original download endpoint.
        request.setInstanceFollowRedirects(false);
        request.setConnectTimeout(20_000);
        request.setReadTimeout(45_000);
        return request;
    }

    private void returnFiles(Uri[] files) {
        ValueCallback<Uri[]> callback = selectedFiles;
        selectedFiles = null;
        if (callback != null) callback.onReceiveValue(files);
    }

    void cancelUpload() {
        returnFiles(null);
    }
}
