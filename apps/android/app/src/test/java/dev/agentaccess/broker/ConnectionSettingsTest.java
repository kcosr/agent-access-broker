package dev.agentaccess.broker;

import org.junit.Test;

import java.net.URI;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class ConnectionSettingsTest {
    @Test
    public void normalizesServerOriginAndPreservesCustomPort() {
        assertEquals(URI.create("https://broker.example"),
                ConnectionSettings.parseOrigin(" HTTPS://Broker.Example:443/ "));
        assertEquals(URI.create("https://broker.example:8443"),
                ConnectionSettings.parseOrigin("https://broker.example:8443/"));
        assertEquals("https://broker.example/ui",
                new ConnectionSettings(ConnectionSettings.parseOrigin("https://broker.example"), null).portalUrl());
    }

    @Test
    public void permitsPlainHttpForLoopbackServers() {
        assertEquals(URI.create("http://localhost:8787"), ConnectionSettings.parseOrigin("http://LOCALHOST:8787"));
        assertEquals(URI.create("http://127.0.0.1"), ConnectionSettings.parseOrigin("http://127.0.0.1:80"));
        assertEquals(URI.create("http://[::1]:8787"), ConnectionSettings.parseOrigin("http://[::1]:8787/"));
        assertThrows(IllegalArgumentException.class,
                () -> ConnectionSettings.parseOrigin("http://localhost.example:8787"));
        assertThrows(IllegalArgumentException.class,
                () -> ConnectionSettings.parseOrigin("http://broker.example"));
    }

    @Test
    public void rejectsServerCredentialsAndNonOriginAddresses() {
        for (String url : List.of("broker.example", "//broker.example", "file:///tmp/broker", "blob:opaque",
                "https://user:pass@broker.example", "https://broker.example/ui", "https://broker.example/?q=1",
                "https://broker.example/#policies", "https://broker.example:", "https://broker.example:0",
                "https://broker.example:65536")) {
            assertThrows(url, IllegalArgumentException.class, () -> ConnectionSettings.parseOrigin(url));
        }
    }

    @Test
    public void normalizesOptionalSocksAddressAndDefaultPort() {
        URI origin = ConnectionSettings.parseOrigin("https://broker.example");
        assertNull(ConnectionSettings.parseProxy("  "));
        assertEquals("", new ConnectionSettings(origin, null).proxyAddress());

        URI proxy = ConnectionSettings.parseProxy(" Proxy.Example ");
        assertEquals(URI.create("socks://proxy.example:1080"), proxy);
        assertEquals("proxy.example:1080", new ConnectionSettings(origin, proxy).proxyAddress());
        assertEquals(URI.create("socks://127.0.0.1:8888"), ConnectionSettings.parseProxy("127.0.0.1:8888"));
        assertEquals(URI.create("socks://[2001:db8::a]:1081"), ConnectionSettings.parseProxy("[2001:DB8::A]:1081"));
    }

    @Test
    public void rejectsProxyCredentialsAndMalformedAddresses() {
        for (String address : List.of("user:pass@proxy.example:1080", "http://proxy.example:1080", "proxy.example/",
                "proxy.example?key=value", "proxy.example#fragment", "proxy.example:", "proxy.example:0",
                "proxy.example:65536", "proxy.example:abc", "2001:db8::1", "[fe80::1%eth0]:1080")) {
            assertThrows(address, IllegalArgumentException.class, () -> ConnectionSettings.parseProxy(address));
        }
    }

    @Test
    public void separatesWebNavigationFromBrokerOriginChecks() {
        ConnectionSettings connection = new ConnectionSettings(ConnectionSettings.parseOrigin("https://broker.example"), null);
        assertTrue(connection.sameOrigin(URI.create("https://Broker.Example:443/v1/spec/openapi.json")));

        URI identityProvider = URI.create("https://login.example/oauth/authorize");
        assertTrue(connection.canNavigate(identityProvider));
        assertFalse(connection.sameOrigin(identityProvider));
        assertFalse(connection.sameOrigin(URI.create("https://broker.example:8443/ui")));
        assertFalse(connection.sameOrigin(URI.create("https://broker.example.other/ui")));
        assertFalse(connection.sameOrigin(URI.create("https://user@broker.example/ui")));
        assertFalse(connection.sameOrigin(URI.create("http://broker.example:443/ui")));
        assertFalse(connection.canNavigate(URI.create("intent://broker.example/ui")));
        assertFalse(connection.canNavigate(URI.create("http://localhost:8787/ui")));
        assertFalse(connection.sameOrigin(null));

        ConnectionSettings local = new ConnectionSettings(ConnectionSettings.parseOrigin("http://localhost:8787"), null);
        assertTrue(local.canNavigate(URI.create("http://localhost:8787/ui/admin/policies")));
        assertFalse(local.canNavigate(URI.create("http://localhost:8788/ui")));
    }

    @Test
    public void validatesBrowserOriginsIndependentlyOfPathAndFragmentSyntax() {
        ConnectionSettings connection = new ConnectionSettings(ConnectionSettings.parseOrigin("https://broker.example"), null);
        assertTrue(connection.sameOrigin(ConnectionSettings.webOrigin("https://broker.example/ui/admin/policies?q=[a|b]#top")));
        assertTrue(connection.canNavigate(ConnectionSettings.webOrigin("https://login.example/authorize?params={a|b}")));
        assertFalse(connection.sameOrigin(ConnectionSettings.webOrigin("https://other.example/?target=https://broker.example")));
        assertNull(ConnectionSettings.webOrigin("https://broker.example\\@other.example/"));
        assertNull(ConnectionSettings.webOrigin("https://user@broker.example/"));
        assertNull(ConnectionSettings.webOrigin("file://broker.example/index.html"));
    }

    @Test
    public void restrictsHistoryAndStateRestorationToSafePortalRoutes() {
        ConnectionSettings connection = new ConnectionSettings(ConnectionSettings.parseOrigin("https://broker.example"), null);

        assertTrue(connection.isRestorablePage("https://broker.example/ui"));
        assertTrue(connection.isRestorablePage("https://broker.example/ui/admin/policies?grant=demo"));
        assertTrue(connection.isRestorablePage("https://broker.example/ui/login"));

        assertFalse(connection.isRestorablePage("https://broker.example/"));
        assertFalse(connection.isRestorablePage("https://broker.example/ui-other"));
        assertFalse(connection.isRestorablePage("https://broker.example/ui/login?error=oidc_failed&requestId=1"));
        assertFalse(connection.isRestorablePage("https://broker.example/ui/authorize/req-123"));
        assertFalse(connection.isRestorablePage("https://broker.example/v1/auth/oidc/microsoft/callback?code=abc"));
        assertFalse(connection.isRestorablePage("https://broker.example/v1/oauth/callback/jira?code=abc"));
        assertFalse(connection.isRestorablePage("https://broker.example/ui/../v1/auth/session"));
        assertFalse(connection.isRestorablePage("https://other.example/ui/admin/policies"));
        assertFalse(connection.isRestorablePage(null));

        assertTrue(ConnectionSettings.isPortalHistoryPath("/ui"));
        assertTrue(ConnectionSettings.isPortalHistoryPath("/ui/credentials"));
        assertFalse(ConnectionSettings.isPortalHistoryPath("/ui/authorize/req-123"));
        assertFalse(ConnectionSettings.isPortalHistoryPath("/v1/auth/oidc/microsoft/start"));
        assertFalse(ConnectionSettings.isPortalHistoryPath("/v1/auth/oidc/microsoft/callback"));
        assertFalse(ConnectionSettings.isPortalHistoryPath("/v1/oauth/callback/jira"));
        assertFalse(ConnectionSettings.isPortalHistoryPath("/oauth/authorize"));
        assertFalse(ConnectionSettings.isPortalHistoryPath(null));
    }
}
