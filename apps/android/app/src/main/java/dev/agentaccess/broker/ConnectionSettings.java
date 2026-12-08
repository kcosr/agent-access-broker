package dev.agentaccess.broker;

import java.net.URI;
import java.util.Locale;
import java.util.regex.Pattern;

record ConnectionSettings(URI origin, URI proxy) {
    private static final Pattern WEB_ORIGIN = Pattern.compile("^https?://[^/?#]+", Pattern.CASE_INSENSITIVE);

    static URI parseOrigin(String input) {
        URI uri = URI.create(input.trim());
        String path = uri.getRawPath();
        if (!isWebAddress(uri) || uri.getRawQuery() != null || uri.getRawFragment() != null
                || !(path.isEmpty() || path.equals("/"))
                || (isScheme(uri, "http") && !isLoopback(uri.getHost()))) {
            throw new IllegalArgumentException("Invalid Broker origin");
        }
        return URI.create(canonicalOrigin(uri));
    }

    static URI parseProxy(String input) {
        String address = input.trim();
        if (address.isEmpty()) return null;
        URI uri = URI.create("socks://" + address);
        if (!hasHostAndPort(uri) || !uri.getRawPath().isEmpty()
                || uri.getRawQuery() != null || uri.getRawFragment() != null) {
            throw new IllegalArgumentException("Invalid SOCKS5 address");
        }
        int port = uri.getPort() == -1 ? 1080 : uri.getPort();
        return URI.create("socks://" + uri.getHost().toLowerCase(Locale.ROOT) + ":" + port);
    }

    String proxyAddress() {
        return proxy == null ? "" : proxy.getRawAuthority();
    }

    String portalUrl() {
        return origin + "/ui";
    }

    static URI webOrigin(String url) {
        if (url == null) return null;
        // WebView's path, query and fragment follow browser URL syntax. Only parse the authority here.
        var match = WEB_ORIGIN.matcher(url);
        if (!match.find()) return null;
        try {
            URI address = URI.create(match.group());
            return isWebAddress(address) ? address : null;
        } catch (IllegalArgumentException invalid) {
            return null;
        }
    }

    boolean canNavigate(URI uri) {
        // Other HTTPS origins are for web sign-in redirects, provider OAuth, and links.
        return isWebAddress(uri) && (isScheme(uri, "https") || sameOrigin(uri));
    }

    boolean sameOrigin(URI uri) {
        return isWebAddress(uri) && isScheme(uri, origin.getScheme())
                && uri.getHost().equalsIgnoreCase(origin.getHost())
                && effectivePort(uri) == effectivePort(origin);
    }

    boolean isRestorablePage(String url) {
        if (url == null || !sameOrigin(webOrigin(url))) return false;
        var match = WEB_ORIGIN.matcher(url);
        if (!match.find()) return false;
        String tail = url.substring(match.end());
        int hash = tail.indexOf('#');
        if (hash >= 0) tail = tail.substring(0, hash);
        int queryStart = tail.indexOf('?');
        String path = queryStart >= 0 ? tail.substring(0, queryStart) : tail;
        String query = queryStart >= 0 ? tail.substring(queryStart + 1) : null;
        return isRestorablePortalPath(path, query);
    }

    static boolean isPortalPath(String path) {
        if (path == null || path.contains("..") || path.contains("\\")) return false;
        return "/ui".equals(path) || path.startsWith("/ui/");
    }

    static boolean isAuthorizePath(String path) {
        return "/ui/authorize".equals(path) || (path != null && path.startsWith("/ui/authorize/"));
    }

    static boolean isPortalHistoryPath(String path) {
        return isPortalPath(path) && !isAuthorizePath(path);
    }

    static boolean isRestorablePortalPath(String path, String query) {
        if (!isPortalHistoryPath(path)) return false;
        return !("/ui/login".equals(path) && query != null);
    }

    private static String canonicalOrigin(URI uri) {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        int port = effectivePort(uri);
        return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT)
                + (port == defaultPort(uri) ? "" : ":" + port);
    }

    private static boolean isWebAddress(URI uri) {
        return uri != null && (isScheme(uri, "https") || isScheme(uri, "http")) && hasHostAndPort(uri);
    }

    private static boolean hasHostAndPort(URI uri) {
        return uri.getHost() != null && !uri.getHost().contains("%") && uri.getUserInfo() == null
                && !uri.getRawAuthority().endsWith(":") && uri.getPort() != 0 && uri.getPort() <= 65535;
    }

    private static boolean isScheme(URI uri, String scheme) {
        return scheme.equalsIgnoreCase(uri.getScheme());
    }

    private static boolean isLoopback(String host) {
        return "localhost".equalsIgnoreCase(host) || "127.0.0.1".equals(host) || "[::1]".equals(host);
    }

    private static int effectivePort(URI uri) {
        return uri.getPort() == -1 ? defaultPort(uri) : uri.getPort();
    }

    private static int defaultPort(URI uri) {
        return isScheme(uri, "https") ? 443 : 80;
    }
}
