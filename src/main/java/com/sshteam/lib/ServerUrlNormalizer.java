package com.sshteam.lib;

import java.net.URI;
import java.util.Locale;

/**
 * Normalizes SSH Teams server inputs into a canonical base URL.
 *
 * <p>Accepted forms include:</p>
 * <ul>
 *   <li>{@code https://sshteam.com/}</li>
 *   <li>{@code sshteam.com}</li>
 *   <li>{@code https://sshteam.com:8443/}</li>
 *   <li>{@code sshteam.com:443}</li>
 * </ul>
 *
 * <p>When a scheme is omitted, {@code https://} is assumed. Plaintext HTTP is rejected.</p>
 */
public final class ServerUrlNormalizer {

    private ServerUrlNormalizer() {
    }

    public static String normalize(String rawServerUrl) {
        return normalize(rawServerUrl, false);
    }

    /** Package-private escape hatch for the in-process integration-test server only. */
    static String normalize(String rawServerUrl, boolean allowLoopbackHttpForTesting) {
        if (rawServerUrl == null || rawServerUrl.isBlank()) {
            throw new IllegalArgumentException("Server URL cannot be blank");
        }

        String input = rawServerUrl.trim();
        if (!input.matches("^[a-zA-Z][a-zA-Z0-9+.-]*://.*$")) {
            input = "https://" + input;
        }

        final URI uri;
        try {
            uri = URI.create(input);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid server URL: " + rawServerUrl, ex);
        }

        requireSecureTransport(uri, allowLoopbackHttpForTesting);

        String normalizedScheme = uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost();

        String path = uri.getPath();
        if (path != null && !path.isBlank() && !"/".equals(path)) {
            throw new IllegalArgumentException("Server URL must not include a path");
        }
        if (uri.getQuery() != null || uri.getFragment() != null || uri.getUserInfo() != null) {
            throw new IllegalArgumentException("Server URL must not include user-info, query, or fragment");
        }

        StringBuilder normalized = new StringBuilder();
        normalized.append(normalizedScheme).append("://");

        // URI#getHost strips [] from IPv6; add them back for canonical URL output.
        if (host.contains(":")) {
            normalized.append("[").append(host).append("]");
        } else {
            normalized.append(host);
        }

        if (uri.getPort() != -1) {
            normalized.append(":").append(uri.getPort());
        }

        return normalized.toString();
    }

    static boolean requireSecureTransport(String serverUrl, boolean allowLoopbackHttpForTesting) {
        if (serverUrl == null || serverUrl.isBlank()) {
            throw new IllegalArgumentException("Server URL cannot be blank");
        }

        final URI uri;
        try {
            uri = URI.create(serverUrl);
        } catch (IllegalArgumentException ex) {
            throw new IllegalArgumentException("Invalid server URL: " + serverUrl, ex);
        }
        return requireSecureTransport(uri, allowLoopbackHttpForTesting);
    }

    private static boolean requireSecureTransport(URI uri, boolean allowLoopbackHttpForTesting) {
        String scheme = uri.getScheme();
        if (scheme == null || scheme.isBlank()) {
            throw new IllegalArgumentException("Server URL must include a host");
        }
        String normalizedScheme = scheme.toLowerCase(Locale.ROOT);
        boolean loopbackHttpForTesting = allowLoopbackHttpForTesting && "http".equals(normalizedScheme);
        if (!"https".equals(normalizedScheme) && !loopbackHttpForTesting) {
            throw new IllegalArgumentException("Server URL scheme must be https");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("Server URL must include a host");
        }
        if (loopbackHttpForTesting && !"127.0.0.1".equals(host)) {
            throw new IllegalArgumentException(
                    "Plaintext HTTP is permitted only for the 127.0.0.1 integration-test server");
        }
        return loopbackHttpForTesting;
    }
}
