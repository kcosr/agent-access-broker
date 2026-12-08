package dev.agentaccess.broker;

import android.content.Intent;
import android.content.SharedPreferences;
import android.graphics.Bitmap;
import android.net.Uri;
import android.net.http.SslError;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Message;
import android.os.SystemClock;
import android.view.View;
import android.view.inputmethod.InputMethodManager;
import android.webkit.CookieManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.SslErrorHandler;
import android.webkit.ValueCallback;
import android.webkit.WebBackForwardList;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;
import android.widget.Toast;

import androidx.activity.ComponentActivity;
import androidx.activity.EdgeToEdge;
import androidx.activity.OnBackPressedCallback;
import androidx.core.graphics.Insets;
import androidx.core.view.ViewCompat;
import androidx.core.view.WindowInsetsCompat;
import androidx.webkit.ProxyConfig;
import androidx.webkit.ProxyController;
import androidx.webkit.WebViewFeature;

import java.net.URI;

public final class MainActivity extends ComponentActivity {
    static final String ACTION_EDIT_CONNECTION = "dev.agentaccess.broker.ACTION_EDIT_CONNECTION";
    static final String PREFERENCES = "broker_connection";
    static final String SERVER = "origin";
    static final String PROXY = "socks_proxy";
    private static final String EDITING = "editingConnection";
    private static final String BROKER_PAGE = "brokerPage";
    private static final long BACK_RESPONSE_TIMEOUT_MS = 1_000;
    // Let focused controls handle Escape before the portal's document-level overlay stack.
    private static final String DISMISS_OVERLAY = "!(document.activeElement || document).dispatchEvent("
            + "new KeyboardEvent('keydown', {key: 'Escape', bubbles: true, cancelable: true, composed: true}))";

    private final OnBackPressedCallback back = new OnBackPressedCallback(false) {
        @Override
        public void handleOnBackPressed() {
            if (editing) closeEditor();
            else handlePageBack();
        }
    };

    private FrameLayout browser;
    private EditText serverField;
    private EditText proxyField;
    private WebView webView;
    private WebFileTransfers files;
    private ConnectionSettings connection;
    private boolean editing;
    private boolean loading;
    private int connectionAttempt;
    private int error;
    private String restoredPage;
    private URI externalOrigin;
    private BackRequest pendingBack;

    private static final class BackRequest {
        final long startedAt = SystemClock.uptimeMillis();
        boolean repeat;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        EdgeToEdge.enable(this);
        setContentView(R.layout.activity_main);
        browser = findViewById(R.id.browser);
        serverField = findViewById(R.id.server_url);
        proxyField = findViewById(R.id.proxy_address);
        files = new WebFileTransfers(this, savedInstanceState);
        applyInsets();

        findViewById(R.id.edit_connection).setOnClickListener(view -> editConnection());
        findViewById(R.id.cancel_connection).setOnClickListener(view -> closeEditor());
        findViewById(R.id.connect).setOnClickListener(view -> saveConnection());
        findViewById(R.id.retry).setOnClickListener(view -> connect());
        getOnBackPressedDispatcher().addCallback(this, back);

        connection = readConnection();
        restoredPage = savedInstanceState == null ? null : savedInstanceState.getString(BROKER_PAGE);
        if (savedInstanceState != null && savedInstanceState.getBoolean(EDITING)) {
            editing = true;
            render();
        } else if (connection == null || (savedInstanceState == null && isEditConnectionIntent(getIntent()))) {
            editConnection();
        } else {
            connect();
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (isEditConnectionIntent(intent)) editConnection();
    }

    private static boolean isEditConnectionIntent(Intent intent) {
        return intent != null && ACTION_EDIT_CONNECTION.equals(intent.getAction());
    }

    private void applyInsets() {
        View screen = findViewById(R.id.screen);
        ViewCompat.setOnApplyWindowInsetsListener(screen, (view, insets) -> {
            Insets padding = insets.getInsets(WindowInsetsCompat.Type.systemBars()
                    | WindowInsetsCompat.Type.displayCutout() | WindowInsetsCompat.Type.ime());
            view.setPadding(padding.left, padding.top, padding.right, padding.bottom);
            return insets.inset(padding.left, padding.top, padding.right, padding.bottom);
        });
        ViewCompat.requestApplyInsets(screen);
    }

    private ConnectionSettings readConnection() {
        SharedPreferences preferences = getSharedPreferences(PREFERENCES, MODE_PRIVATE);
        String origin = preferences.getString(SERVER, "");
        if (origin.isEmpty()) return null;
        try {
            return new ConnectionSettings(ConnectionSettings.parseOrigin(origin),
                    ConnectionSettings.parseProxy(preferences.getString(PROXY, "")));
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    private void editConnection() {
        editing = true;
        serverField.setText(connection == null ? "" : connection.origin().toString());
        proxyField.setText(connection == null ? "" : connection.proxyAddress());
        serverField.setError(null);
        proxyField.setError(null);
        render();
    }

    private void closeEditor() {
        editing = false;
        hideKeyboard();
        if (webView == null && !loading && error == 0) connect();
        else render();
    }

    private void hideKeyboard() {
        InputMethodManager imm = getSystemService(InputMethodManager.class);
        if (imm != null) imm.hideSoftInputFromWindow(serverField.getWindowToken(), 0);
    }

    private void saveConnection() {
        final URI origin;
        try {
            origin = ConnectionSettings.parseOrigin(serverField.getText().toString());
        } catch (IllegalArgumentException invalid) {
            serverField.setError(getString(R.string.invalid_server));
            serverField.requestFocus();
            return;
        }
        final URI proxy;
        try {
            proxy = ConnectionSettings.parseProxy(proxyField.getText().toString());
        } catch (IllegalArgumentException invalid) {
            proxyField.setError(getString(R.string.invalid_proxy));
            proxyField.requestFocus();
            return;
        }
        connection = new ConnectionSettings(origin, proxy);
        restoredPage = null;
        getSharedPreferences(PREFERENCES, MODE_PRIVATE).edit()
                .putString(SERVER, origin.toString()).putString(PROXY, connection.proxyAddress()).apply();
        hideKeyboard();
        connect();
    }

    private void connect() {
        destroyBrowser();
        editing = false;
        error = 0;
        loading = true;
        render();

        int attempt = ++connectionAttempt;
        ConnectionSettings requested = connection;
        String firstPage = requested.isRestorablePage(restoredPage) ? restoredPage : requested.portalUrl();
        restoredPage = null;
        Runnable ready = () -> {
            if (attempt == connectionAttempt && !isFinishing() && !isDestroyed()) openBrowser(requested, firstPage);
        };
        if (WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE)) {
            ProxyController controller = ProxyController.getInstance();
            try {
                // The callback runs after WebView updates its network context.
                if (requested.proxy() == null) {
                    controller.clearProxyOverride(getMainExecutor(), ready);
                } else {
                    ProxyConfig proxy = new ProxyConfig.Builder()
                            .addProxyRule(requested.proxy().toString())
                            .removeImplicitRules()
                            .build();
                    controller.setProxyOverride(proxy, getMainExecutor(), ready);
                }
            } catch (IllegalArgumentException | UnsupportedOperationException invalid) {
                fail(R.string.proxy_apply_failed);
            }
        } else if (requested.proxy() == null) {
            ready.run();
        } else {
            fail(R.string.proxy_unavailable);
        }
    }

    private void openBrowser(ConnectionSettings settings, String firstPage) {
        WebView view = new WebView(this);
        webView = view;
        WebSettings web = view.getSettings();
        enablePortalJavaScript(web);
        web.setDomStorageEnabled(true);
        web.setAllowFileAccess(false);
        web.setAllowContentAccess(false);
        web.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        web.setSupportMultipleWindows(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(view, false);

        view.setWebViewClient(new WebViewClient() {
            private String mainFrameUrl = firstPage;
            private boolean loadedBrokerPage;

            @Override
            public boolean shouldOverrideUrlLoading(WebView source, WebResourceRequest request) {
                if (source != webView) return true;
                if (!request.isForMainFrame()) return false;
                String url = request.getUrl().toString();
                if (settings.canNavigate(ConnectionSettings.webOrigin(url))) {
                    mainFrameUrl = url;
                    return false;
                }
                if (request.isRedirect()) fail(R.string.navigation_blocked);
                else if (request.hasGesture()) notifyUser(R.string.navigation_blocked);
                return true;
            }

            @Override
            public void onPageStarted(WebView source, String url, Bitmap favicon) {
                if (source != webView) return;
                if (!settings.canNavigate(ConnectionSettings.webOrigin(url))) {
                    fail(R.string.navigation_blocked);
                    return;
                }
                mainFrameUrl = url;
                pendingBack = null;
                loading = true;
                render();
            }

            @Override
            public void onPageCommitVisible(WebView source, String url) {
                if (source != webView) return;
                URI origin = ConnectionSettings.webOrigin(url);
                externalOrigin = settings.sameOrigin(origin) ? null : origin;
                render();
            }

            @Override
            public void onPageFinished(WebView source, String url) {
                if (source != webView) return;
                if (settings.sameOrigin(ConnectionSettings.webOrigin(url))) loadedBrokerPage = true;
                loading = false;
                render();
            }

            @Override
            public void doUpdateVisitedHistory(WebView source, String url, boolean reload) {
                if (source == webView) updateBack();
            }

            @Override
            public void onReceivedSslError(WebView source, SslErrorHandler handler, SslError problem) {
                handler.cancel();
                String failingUrl = problem.getUrl();
                if (source != webView || failingUrl == null) return;
                Uri page = Uri.parse(mainFrameUrl).buildUpon().fragment(null).build();
                Uri failure = Uri.parse(failingUrl).buildUpon().fragment(null).build();
                if (page.equals(failure)) fail(R.string.certificate_error);
            }

            @Override
            public void onReceivedError(WebView source, WebResourceRequest request, WebResourceError problem) {
                if (source == webView && request.isForMainFrame()) {
                    fail(settings.proxy() == null ? R.string.connection_failed : R.string.proxy_connection_failed);
                }
            }

            @Override
            public void onReceivedHttpError(WebView source, WebResourceRequest request, WebResourceResponse response) {
                // Only fall back to the native recovery screen before a Broker page loads; once in the
                // portal, let Broker error pages (such as authorization refusals with Request IDs) render.
                if (source == webView && !loadedBrokerPage && request.isForMainFrame()
                        && settings.sameOrigin(ConnectionSettings.webOrigin(request.getUrl().toString()))) {
                    fail(R.string.server_response_failed);
                }
            }

            @Override
            public boolean onRenderProcessGone(WebView source, RenderProcessGoneDetail detail) {
                if (source == webView) fail(R.string.webview_failed);
                return true;
            }
        });
        view.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onCreateWindow(WebView source, boolean isDialog, boolean isUserGesture, Message resultMsg) {
                if (source != webView || !isUserGesture) return false;
                // Keep target="_blank" anchor links usable in the same view (preserving SOCKS5 routing
                // and navigation policy), while discarding script popups such as OAuth window.open calls.
                WebView.HitTestResult hit = source.getHitTestResult();
                int type = hit.getType();
                if (type == WebView.HitTestResult.SRC_ANCHOR_TYPE) {
                    openBlankTargetUrl(source, settings, hit.getExtra());
                    return false;
                }
                if (type == WebView.HitTestResult.SRC_IMAGE_ANCHOR_TYPE) {
                    // For image links, HitTestResult.getExtra() is the image src; requestFocusNodeHref
                    // retrieves the enclosing anchor's href in "url".
                    Handler handler = new Handler(Looper.getMainLooper(), message -> {
                        if (source == webView && !editing) {
                            openBlankTargetUrl(source, settings, message.getData().getString("url"));
                        }
                        return true;
                    });
                    source.requestFocusNodeHref(handler.obtainMessage());
                    return false;
                }
                notifyUser(R.string.popup_unsupported);
                return false;
            }

            @Override
            public boolean onShowFileChooser(WebView source, ValueCallback<Uri[]> callback,
                    FileChooserParams params) {
                if (source != webView || !settings.sameOrigin(ConnectionSettings.webOrigin(source.getUrl()))) return false;
                return files.choose(callback, params);
            }
        });
        view.setDownloadListener((url, userAgent, disposition, mimeType, length) -> {
            if (view == webView && settings.sameOrigin(ConnectionSettings.webOrigin(view.getUrl()))) {
                files.save(settings, url, userAgent, disposition, mimeType);
            }
        });

        browser.addView(view, new FrameLayout.LayoutParams(-1, -1));
        render();
        view.loadUrl(firstPage);
    }

    private void openBlankTargetUrl(WebView source, ConnectionSettings settings, String href) {
        if (settings.canNavigate(ConnectionSettings.webOrigin(href))) {
            source.loadUrl(href);
        } else if (href != null && !href.isEmpty()) {
            notifyUser(R.string.navigation_blocked);
        } else {
            notifyUser(R.string.popup_unsupported);
        }
    }

    @android.annotation.SuppressLint("SetJavaScriptEnabled")
    private static void enablePortalJavaScript(WebSettings web) {
        // The Broker portal needs JavaScript. This WebView has no JavaScript-to-native interface.
        web.setJavaScriptEnabled(true);
    }

    private void fail(int message) {
        destroyBrowser();
        error = message;
        loading = false;
        render();
    }

    private void destroyBrowser() {
        files.cancelUpload();
        pendingBack = null;
        externalOrigin = null;
        if (webView == null) return;
        WebView previous = webView;
        webView = null;
        browser.removeView(previous);
        previous.destroy();
    }

    private void render() {
        findViewById(R.id.cancel_connection).setVisibility(connection == null ? View.GONE : View.VISIBLE);
        findViewById(R.id.connection_form).setVisibility(editing ? View.VISIBLE : View.GONE);
        findViewById(R.id.connection_error).setVisibility(!editing && error != 0 ? View.VISIBLE : View.GONE);
        findViewById(R.id.loading).setVisibility(!editing && loading ? View.VISIBLE : View.GONE);
        browser.setVisibility(!editing && webView != null ? View.VISIBLE : View.GONE);
        TextView externalSite = findViewById(R.id.external_site);
        externalSite.setVisibility(!editing && externalOrigin != null ? View.VISIBLE : View.GONE);
        if (externalOrigin != null) externalSite.setText(getString(R.string.external_site, externalOrigin));
        if (error != 0) ((TextView) findViewById(R.id.error_message)).setText(error);
        updateBack();
    }

    private void updateBack() {
        back.setEnabled(editing ? connection != null
                : webView != null && (webView.canGoBack() || isBrokerPage(webView.getUrl())));
    }

    private boolean isBrokerPage(String url) {
        return connection != null && connection.sameOrigin(ConnectionSettings.webOrigin(url));
    }

    private void handlePageBack() {
        WebView view = webView;
        if (view == null) return;
        String url = view.getUrl();
        // Coalesce a quick repeat while the renderer has time to dismiss the focused control.
        if (pendingBack != null && SystemClock.uptimeMillis() - pendingBack.startedAt < BACK_RESPONSE_TIMEOUT_MS) {
            pendingBack.repeat = true;
            return;
        }
        // A later Back can still navigate if the renderer never answers.
        if (pendingBack != null || !isBrokerPage(url)) {
            pendingBack = null;
            goBackOrLeave(view);
            return;
        }
        BackRequest request = new BackRequest();
        pendingBack = request;
        view.evaluateJavascript(DISMISS_OVERLAY, handled -> {
            if (pendingBack != request || view != webView) return;
            pendingBack = null;
            if (editing || !url.equals(view.getUrl())) return;
            if (!"true".equals(handled)) goBackOrLeave(view);
            else if (request.repeat) handlePageBack();
        });
    }

    private void goBackOrLeave(WebView view) {
        if (view.canGoBack()) {
            if (!isBrokerPage(view.getUrl())) {
                view.goBack();
                return;
            }
            // Returning within the portal must not replay OIDC sign-in, OAuth callbacks, or consent requests.
            WebBackForwardList history = view.copyBackForwardList();
            int current = history.getCurrentIndex();
            for (int index = current - 1; index >= 0; index--) {
                String url = history.getItemAtIndex(index).getUrl();
                if (!isBrokerPage(url)) continue;
                String path = Uri.parse(url).getPath();
                if (ConnectionSettings.isPortalHistoryPath(path)) {
                    view.goBackOrForward(index - current);
                    return;
                }
            }
        }
        back.setEnabled(false);
        getOnBackPressedDispatcher().onBackPressed();
        updateBack();
    }

    void notifyUser(int message) {
        Toast.makeText(this, message, Toast.LENGTH_LONG).show();
    }

    @Override
    protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        files.saveState(outState);
        outState.putBoolean(EDITING, editing);
        String url = webView == null ? restoredPage : webView.getUrl();
        if (connection != null && connection.isRestorablePage(url)) {
            outState.putString(BROKER_PAGE, url);
        }
    }

    @Override
    protected void onStop() {
        if (webView != null) CookieManager.getInstance().flush();
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        destroyBrowser();
        super.onDestroy();
    }
}
