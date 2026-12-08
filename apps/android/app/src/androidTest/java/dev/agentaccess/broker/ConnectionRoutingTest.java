package dev.agentaccess.broker;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.View;
import android.webkit.WebView;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;

import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import androidx.webkit.WebViewFeature;

import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Predicate;

@RunWith(AndroidJUnit4.class)
public final class ConnectionRoutingTest {
    private static final String LOOPBACK = "127.0.0.1";
    private static final String SESSION = "broker_android_test_session=active";
    private static final int WAIT_SECONDS = 40;

    @Test
    public void offlineSetupRoutesPortalAndSessionThroughSocksUntilDisabled() throws Exception {
        assertTrue("The test device needs a current Android System WebView",
                WebViewFeature.isFeatureSupported(WebViewFeature.PROXY_OVERRIDE));
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences settings = context.getSharedPreferences(MainActivity.PREFERENCES, Context.MODE_PRIVATE);
        String previousOrigin = settings.getString(MainActivity.SERVER, null);
        String previousProxy = settings.getString(MainActivity.PROXY, null);
        assertTrue(settings.edit().remove(MainActivity.SERVER).remove(MainActivity.PROXY).commit());

        Site directSite = new Site("direct");
        Site proxySite = new Site("proxied");
        AtomicBoolean proxyAvailable = new AtomicBoolean(true);
        try (TcpEndpoint direct = new TcpEndpoint(directSite::serve);
                TcpEndpoint socks = new TcpEndpoint(socket -> {
                    boolean available = proxyAvailable.get();
                    receiveSocksConnect(socket, direct.port(), available);
                    if (available) proxySite.serve(socket);
                });
                ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            String origin = "http://localhost:" + direct.port();
            scenario.onActivity(activity -> {
                assertEquals(View.VISIBLE, activity.findViewById(R.id.connection_form).getVisibility());
                FrameLayout browser = activity.findViewById(R.id.browser);
                assertEquals(0, browser.getChildCount());
                ((EditText) activity.findViewById(R.id.server_url)).setText(origin);
                ((EditText) activity.findViewById(R.id.proxy_address)).setText(socks.address());
                activity.findViewById(R.id.connect).performClick();
            });

            proxySite.awaitHostedSession(origin);
            awaitUi(scenario, "the hosted portal to render the proxied response", activity -> hasTitle(activity, "proxied"));
            assertEquals(origin, settings.getString(MainActivity.SERVER, null));
            assertEquals(socks.address(), settings.getString(MainActivity.PROXY, null));

            int successfulConnections = socks.connectionCount();
            proxyAvailable.set(false);
            scenario.recreate();
            awaitProxyError(scenario);
            assertTrue("The failing proxy must receive a connection", socks.connectionCount() > successfulConnections);
            assertEquals("While SOCKS is enabled, even loopback must use it", 0, direct.connectionCount());

            proxyAvailable.set(true);
            scenario.onActivity(activity -> activity.findViewById(R.id.retry).performClick());
            proxySite.awaitHostedSession(origin);
            awaitUi(scenario, "the hosted portal to render after Retry", activity -> hasTitle(activity, "proxied"));
            assertEquals(0, direct.connectionCount());

            proxyAvailable.set(false);
            scenario.recreate();
            awaitProxyError(scenario);
            editProxy(scenario, origin, "");
            directSite.awaitHostedSession(origin);
            awaitUi(scenario, "the hosted portal to render the direct response", activity -> hasTitle(activity, "direct"));
            assertEquals("", settings.getString(MainActivity.PROXY, null));
        } finally {
            settings.edit().putString(MainActivity.SERVER, previousOrigin).putString(MainActivity.PROXY, previousProxy).commit();
        }
    }

    @Test
    public void initialHttpErrorOffersRecoveryWhileInSessionErrorRendersInWebView() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences settings = context.getSharedPreferences(MainActivity.PREFERENCES, Context.MODE_PRIVATE);
        String previousOrigin = settings.getString(MainActivity.SERVER, null);
        String previousProxy = settings.getString(MainActivity.PROXY, null);
        AtomicBoolean portalAvailable = new AtomicBoolean(false);
        Site site = new Site("direct", portalAvailable);
        try (TcpEndpoint direct = new TcpEndpoint(site::serve)) {
            String origin = "http://" + direct.address();
            assertTrue(settings.edit().putString(MainActivity.SERVER, origin).putString(MainActivity.PROXY, "").commit());
            try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
                awaitUi(scenario, "the initial HTTP error and connection recovery controls", activity -> {
                    TextView error = activity.findViewById(R.id.error_message);
                    return error.isShown()
                            && activity.getString(R.string.server_response_failed).contentEquals(error.getText())
                            && activity.findViewById(R.id.edit_connection).isShown();
                });

                portalAvailable.set(true);
                scenario.onActivity(activity -> activity.findViewById(R.id.retry).performClick());
                site.awaitHostedSession(origin);
                awaitUi(scenario, "Retry to return to the hosted portal", activity -> hasTitle(activity, "direct"));

                // Once the portal has loaded, Broker error pages (e.g. authorization refusals) stay readable.
                scenario.onActivity(activity -> webView(activity).loadUrl(origin + "/ui/authorize/denied"));
                awaitUi(scenario, "the in-session Broker error page to render",
                        activity -> hasTitle(activity, "Access denied · req-42")
                                && activity.findViewById(R.id.connection_error).getVisibility() == View.GONE);
                scenario.onActivity(activity -> activity.getOnBackPressedDispatcher().onBackPressed());
                awaitUi(scenario, "Back to return from the error page to the portal",
                        activity -> (origin + "/ui").equals(webView(activity).getUrl()));
            }
        } finally {
            settings.edit().putString(MainActivity.SERVER, previousOrigin).putString(MainActivity.PROXY, previousProxy).commit();
        }
    }

    @Test
    public void editConnectionShortcutReopensEditorAndCancelReturnsToLivePortal() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences settings = context.getSharedPreferences(MainActivity.PREFERENCES, Context.MODE_PRIVATE);
        String previousOrigin = settings.getString(MainActivity.SERVER, null);
        String previousProxy = settings.getString(MainActivity.PROXY, null);
        Site site = new Site("direct");
        try (TcpEndpoint direct = new TcpEndpoint(site::serve)) {
            String origin = "http://" + direct.address();
            assertTrue(settings.edit().putString(MainActivity.SERVER, origin).putString(MainActivity.PROXY, "").commit());
            try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
                site.awaitHostedSession(origin);
                awaitUi(scenario, "the hosted portal", activity -> hasTitle(activity, "direct"));
                // Mark the live WebView DOM so we prove the shortcut did not recreate the task.
                scenario.onActivity(activity -> webView(activity).evaluateJavascript("document.title = 'live-session';", null));
                awaitUi(scenario, "the live session marker", activity -> hasTitle(activity, "live-session"));

                Intent shortcut = new Intent(context, EditConnectionShortcutActivity.class)
                        .setAction(MainActivity.ACTION_EDIT_CONNECTION)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK
                                | Intent.FLAG_ACTIVITY_CLEAR_TASK
                                | Intent.FLAG_ACTIVITY_TASK_ON_HOME);
                context.startActivity(shortcut);
                awaitUi(scenario, "the connection editor opened via the static shortcut trampoline",
                        activity -> activity.findViewById(R.id.connection_form).getVisibility() == View.VISIBLE
                                && origin.equals(((EditText) activity.findViewById(R.id.server_url)).getText().toString()));
                scenario.onActivity(activity -> activity.findViewById(R.id.cancel_connection).performClick());
                awaitUi(scenario, "Cancel to return to the untouched live WebView",
                        activity -> activity.findViewById(R.id.connection_form).getVisibility() == View.GONE
                                && hasTitle(activity, "live-session"));
            }
        } finally {
            settings.edit().putString(MainActivity.SERVER, previousOrigin).putString(MainActivity.PROXY, previousProxy).commit();
        }
    }

    @Test
    public void gesturePopupIsDiscardedWhileBlankTargetAnchorNavigatesInWebView() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences settings = context.getSharedPreferences(MainActivity.PREFERENCES, Context.MODE_PRIVATE);
        String previousOrigin = settings.getString(MainActivity.SERVER, null);
        String previousProxy = settings.getString(MainActivity.PROXY, null);
        Site site = new Site("direct");
        try (TcpEndpoint direct = new TcpEndpoint(site::serve)) {
            String origin = "http://" + direct.address();
            assertTrue(settings.edit().putString(MainActivity.SERVER, origin).putString(MainActivity.PROXY, "").commit());
            try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
                site.awaitHostedSession(origin);
                awaitUi(scenario, "the hosted portal", activity -> hasTitle(activity, "direct"));

                scenario.onActivity(activity -> webView(activity).evaluateJavascript("""
                        const button = document.createElement('button');
                        button.textContent = 'Connect';
                        button.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;';
                        button.addEventListener('click', () => {
                          const popup = window.open('about:blank', '_blank');
                          const deadline = Date.now() + 5000;
                          const check = () => {
                            if (!popup || popup.closed) {
                              document.title = 'popup-discarded';
                            } else if (Date.now() >= deadline) {
                              document.title = 'popup-open';
                            } else {
                              window.setTimeout(check, 25);
                            }
                          };
                          check();
                        });
                        document.body.replaceChildren(button);
                        document.title = 'popup-ready';
                        """, null));
                awaitUi(scenario, "the popup trigger button", activity -> hasTitle(activity, "popup-ready"));
                tapWebViewCenter(scenario);
                awaitUi(scenario, "gesture-driven window.open to be discarded without leaving the portal",
                        activity -> hasTitle(activity, "popup-discarded")
                                && (origin + "/ui").equals(webView(activity).getUrl()));

                scenario.onActivity(activity -> webView(activity).evaluateJavascript("""
                        const link = document.createElement('a');
                        link.href = '/ui/admin/policies';
                        link.target = '_blank';
                        link.rel = 'noopener noreferrer';
                        link.textContent = 'Open policies';
                        link.style.cssText = 'position:fixed;inset:0;display:block;width:100vw;height:100vh;';
                        document.body.replaceChildren(link);
                        document.title = 'link-ready';
                        """, null));
                awaitUi(scenario, "the target=_blank link", activity -> hasTitle(activity, "link-ready"));
                tapWebViewCenter(scenario);
                awaitUi(scenario, "target=_blank anchor link to open in the WebView",
                        activity -> (origin + "/ui/admin/policies").equals(webView(activity).getUrl())
                                && hasTitle(activity, "direct"));

                scenario.onActivity(activity -> webView(activity).evaluateJavascript("""
                        const link = document.createElement('a');
                        link.href = '/ui';
                        link.target = '_blank';
                        link.rel = 'noopener noreferrer';
                        link.style.cssText = 'position:fixed;inset:0;display:block;width:100vw;height:100vh;';
                        const img = document.createElement('img');
                        img.src = 'data:image/svg+xml,<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>';
                        img.alt = 'Portal home';
                        img.style.cssText = 'display:block;width:100%;height:100%;';
                        link.append(img);
                        document.body.replaceChildren(link);
                        document.title = 'image-link-ready';
                        """, null));
                awaitUi(scenario, "the target=_blank image link", activity -> hasTitle(activity, "image-link-ready"));
                tapWebViewCenter(scenario);
                awaitUi(scenario, "target=_blank image link to open the anchor href rather than image src",
                        activity -> (origin + "/ui").equals(webView(activity).getUrl())
                                && hasTitle(activity, "direct"));
            }
        } finally {
            settings.edit().putString(MainActivity.SERVER, previousOrigin).putString(MainActivity.PROXY, previousProxy).commit();
        }
    }

    @Test
    public void backDismissesHostedOverlayThenSkipsAuthHistory() throws Exception {
        Context context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        SharedPreferences settings = context.getSharedPreferences(MainActivity.PREFERENCES, Context.MODE_PRIVATE);
        String previousOrigin = settings.getString(MainActivity.SERVER, null);
        String previousProxy = settings.getString(MainActivity.PROXY, null);
        Site site = new Site("direct");
        try (TcpEndpoint direct = new TcpEndpoint(site::serve)) {
            String origin = "http://" + direct.address();
            assertTrue(settings.edit().putString(MainActivity.SERVER, origin).putString(MainActivity.PROXY, "").commit());
            try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
                site.awaitHostedSession(origin);
                awaitUi(scenario, "the hosted portal", activity -> hasTitle(activity, "direct"));
                scenario.onActivity(activity -> webView(activity).evaluateJavascript("""
                        const control = document.createElement('button');
                        document.body.append(control);
                        control.focus();
                        control.addEventListener('keydown', event => {
                          if (event.key === 'Escape') {
                            event.preventDefault();
                            event.stopPropagation();
                            control.remove();
                          }
                        });
                        document.addEventListener('keydown', event => {
                          if (event.key === 'Escape') {
                            event.preventDefault();
                            document.title = control.isConnected ? 'Panel closed early' : 'Panel closed';
                          }
                        }, {once: true});
                        document.title = 'Panel open';
                        """, null));
                awaitUi(scenario, "the hosted overlay", activity -> hasTitle(activity, "Panel open"));
                scenario.onActivity(activity -> {
                    assertFalse(webView(activity).canGoBack());
                    activity.getOnBackPressedDispatcher().onBackPressed();
                    activity.getOnBackPressedDispatcher().onBackPressed();
                });
                awaitUi(scenario, "two rapid Back requests to dismiss the control and then the overlay",
                        activity -> hasTitle(activity, "Panel closed"));

                scenario.onActivity(activity -> webView(activity).loadUrl(origin + "/v1/auth/oidc/microsoft/callback"));
                awaitUi(scenario, "a sign-in callback in history", activity -> hasTitle(activity, "Sign in"));
                scenario.onActivity(activity -> webView(activity).loadUrl(origin + "/ui/admin/policies"));
                awaitUi(scenario, "the next portal page to enter history", activity -> webView(activity).canGoBack()
                        && hasTitle(activity, "direct")
                        && (origin + "/ui/admin/policies").equals(webView(activity).getUrl()));
                scenario.onActivity(activity -> activity.getOnBackPressedDispatcher().onBackPressed());
                awaitUi(scenario, "Back to return to the previous portal page over sign-in history",
                        activity -> (origin + "/ui").equals(webView(activity).getUrl()));
            }
        } finally {
            settings.edit().putString(MainActivity.SERVER, previousOrigin).putString(MainActivity.PROXY, previousProxy).commit();
        }
    }

    private static void awaitProxyError(ActivityScenario<MainActivity> scenario) {
        awaitUi(scenario, "the connection error for a failed SOCKS request", activity -> {
            TextView error = activity.findViewById(R.id.error_message);
            return error.isShown() && activity.getString(R.string.proxy_connection_failed).contentEquals(error.getText());
        });
    }

    private static void editProxy(ActivityScenario<MainActivity> scenario, String origin, String proxy) {
        scenario.onActivity(activity -> {
            View connection = activity.findViewById(R.id.edit_connection);
            assertTrue(connection.isShown());
            connection.performClick();
            EditText server = activity.findViewById(R.id.server_url);
            assertEquals(origin, server.getText().toString());
            ((EditText) activity.findViewById(R.id.proxy_address)).setText(proxy);
            activity.findViewById(R.id.connect).performClick();
        });
    }

    private static boolean hasTitle(MainActivity activity, String title) {
        WebView view = webView(activity);
        return view != null && title.equals(view.getTitle());
    }

    private static void tapWebViewCenter(ActivityScenario<MainActivity> scenario) {
        float[] point = new float[2];
        scenario.onActivity(activity -> {
            WebView view = webView(activity);
            int[] location = new int[2];
            view.getLocationOnScreen(location);
            point[0] = location[0] + view.getWidth() / 2f;
            point[1] = location[1] + view.getHeight() / 2f;
        });
        long downTime = SystemClock.uptimeMillis();
        MotionEvent down = MotionEvent.obtain(downTime, downTime, MotionEvent.ACTION_DOWN, point[0], point[1], 0);
        MotionEvent up = MotionEvent.obtain(downTime, downTime + 40, MotionEvent.ACTION_UP, point[0], point[1], 0);
        try {
            InstrumentationRegistry.getInstrumentation().sendPointerSync(down);
            InstrumentationRegistry.getInstrumentation().sendPointerSync(up);
        } finally {
            down.recycle();
            up.recycle();
        }
    }

    private static WebView webView(MainActivity activity) {
        FrameLayout browser = activity.findViewById(R.id.browser);
        return (WebView) browser.getChildAt(0);
    }

    private static void awaitUi(ActivityScenario<MainActivity> scenario, String description,
            Predicate<MainActivity> condition) {
        long deadline = SystemClock.elapsedRealtime() + TimeUnit.SECONDS.toMillis(WAIT_SECONDS);
        AtomicBoolean ready = new AtomicBoolean();
        while (SystemClock.elapsedRealtime() < deadline) {
            scenario.onActivity(activity -> ready.set(condition.test(activity)));
            if (ready.get()) return;
            SystemClock.sleep(100);
        }
        throw new AssertionError("Timed out waiting for " + description);
    }

    private static void receiveSocksConnect(Socket socket, int destinationPort, boolean available) throws IOException {
        DataInputStream input = new DataInputStream(socket.getInputStream());
        OutputStream output = socket.getOutputStream();
        assertEquals(5, input.readUnsignedByte());
        byte[] methods = new byte[input.readUnsignedByte()];
        input.readFully(methods);
        output.write(new byte[] {5, 0});
        assertEquals(5, input.readUnsignedByte());
        assertEquals(1, input.readUnsignedByte());
        assertEquals(0, input.readUnsignedByte());
        assertEquals("SOCKS5 should receive the destination hostname", 3, input.readUnsignedByte());
        byte[] address = new byte[input.readUnsignedByte()];
        input.readFully(address);
        assertEquals("localhost", new String(address, StandardCharsets.US_ASCII));
        assertEquals(destinationPort, input.readUnsignedShort());
        // A tunnel in this fixture only ever serves its own local HTTP responses.
        output.write(new byte[] {5, (byte) (available ? 0 : 4), 0, 1, 0, 0, 0, 0, 0, 0});
    }

    private record Request(String method, String path, Map<String, String> headers) {}

    private static final class Site {
        private final String response;
        private final AtomicBoolean available;
        private final BlockingQueue<Request> requests = new LinkedBlockingQueue<>();

        Site(String response) {
            this(response, new AtomicBoolean(true));
        }

        Site(String response, AtomicBoolean available) {
            this.response = response;
            this.available = available;
        }

        void awaitHostedSession(String origin) throws InterruptedException {
            assertEquals("GET", awaitRequest("/ui").method());
            assertEquals("GET", awaitRequest("/ui/app.js").method());
            Request session = awaitRequest("/v1/auth/session");
            assertEquals("GET", session.method());
            String cookies = session.headers().get("cookie");
            assertNotNull("The session request needs the hosted page's session cookie", cookies);
            assertTrue(cookies.contains(SESSION));
        }

        private Request awaitRequest(String path) throws InterruptedException {
            long deadline = SystemClock.elapsedRealtime() + TimeUnit.SECONDS.toMillis(WAIT_SECONDS);
            while (SystemClock.elapsedRealtime() < deadline) {
                long remaining = deadline - SystemClock.elapsedRealtime();
                Request request = requests.poll(remaining, TimeUnit.MILLISECONDS);
                if (request == null) break;
                if (path.equals(request.path())) return request;
            }
            throw new AssertionError("The " + response + " site did not receive " + path);
        }

        void serve(Socket socket) throws IOException {
            InputStream input = socket.getInputStream();
            BufferedReader reader = new BufferedReader(new InputStreamReader(input, StandardCharsets.US_ASCII));
            String firstLine = reader.readLine();
            if (firstLine == null) return;
            String[] parts = firstLine.split(" ", 3);
            Map<String, String> headers = new HashMap<>();
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                int separator = line.indexOf(':');
                if (separator > 0) headers.put(line.substring(0, separator).toLowerCase(Locale.ROOT),
                        line.substring(separator + 1).trim());
            }
            requests.add(new Request(parts[0], parts[1], headers));

            switch (parts[1]) {
                case "/ui", "/ui/admin/policies" -> {
                    if (!available.get()) {
                        respond(socket, "503 Service Unavailable", "text/plain", "", "temporarily unavailable");
                        return;
                    }
                    respond(socket, "200 OK", "text/html",
                            "Set-Cookie: " + SESSION + "; HttpOnly; Path=/\r\n",
                            "<!doctype html><title>Loading</title><script src='/ui/app.js' defer></script>");
                }
                case "/ui/app.js" -> respond(socket, "200 OK", "application/javascript", "", """
                        fetch('/v1/auth/session', {method: 'GET', credentials: 'same-origin'})
                          .then(response => response.text())
                          .then(body => { document.title = body.trim(); });
                        """);
                case "/v1/auth/session" -> respond(socket, "200 OK", "text/plain", "", response);
                case "/v1/auth/oidc/microsoft/callback" -> respond(socket, "200 OK", "text/html", "",
                        "<!doctype html><title>Sign in</title>");
                case "/ui/authorize/denied" -> respond(socket, "403 Forbidden", "text/html", "",
                        "<!doctype html><title>Access denied · req-42</title><p>Request ID: req-42</p>");
                default -> respond(socket, "404 Not Found", "text/plain", "", "");
            }
        }

        private static void respond(Socket socket, String status, String type, String extraHeaders, String body)
                throws IOException {
            byte[] payload = body.getBytes(StandardCharsets.UTF_8);
            String headers = "HTTP/1.1 " + status + "\r\nContent-Type: " + type + "\r\nCache-Control: no-store"
                    + "\r\nContent-Length: " + payload.length + "\r\nConnection: close\r\n" + extraHeaders + "\r\n";
            OutputStream output = socket.getOutputStream();
            output.write(headers.getBytes(StandardCharsets.US_ASCII));
            output.write(payload);
        }
    }

    @FunctionalInterface
    private interface SocketHandler {
        void serve(Socket socket) throws IOException;
    }

    private static final class TcpEndpoint implements AutoCloseable {
        private final ServerSocket server;
        private final Thread listener;
        private final ExecutorService handlers = Executors.newCachedThreadPool();
        private final AtomicInteger connections = new AtomicInteger();
        private final AtomicReference<AssertionError> unexpected = new AtomicReference<>();

        TcpEndpoint(SocketHandler handler) throws IOException {
            server = new ServerSocket(0, 16, InetAddress.getByName(LOOPBACK));
            listener = new Thread(() -> {
                while (!server.isClosed()) {
                    try {
                        Socket socket = server.accept();
                        connections.incrementAndGet();
                        handlers.execute(() -> {
                            try (socket) {
                                socket.setSoTimeout(10_000);
                                handler.serve(socket);
                            } catch (IOException ignored) {
                                // Chromium can open speculative connections and close them unused.
                            } catch (AssertionError failure) {
                                unexpected.compareAndSet(null, failure);
                            }
                        });
                    } catch (IOException stopped) {
                        if (!server.isClosed()) unexpected.compareAndSet(null, new AssertionError(stopped));
                        return;
                    }
                }
            }, "broker-test-loopback");
            listener.start();
        }

        int port() {
            return server.getLocalPort();
        }

        String address() {
            return LOOPBACK + ":" + port();
        }

        int connectionCount() {
            return connections.get();
        }

        @Override
        public void close() throws IOException {
            server.close();
            try {
                listener.join();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IOException("Fixture cleanup interrupted", interrupted);
            } finally {
                handlers.shutdownNow();
            }
            AssertionError failure = unexpected.get();
            if (failure != null) throw failure;
        }
    }
}
