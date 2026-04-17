package com.phishdetect.common.util;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Optional;

/**
 * URL parsing and decomposition utilities.
 * Used by both feature-engine and data-pipeline modules.
 */
public final class UrlParser {

    private UrlParser() {}

    /**
     * Extracts the host/domain from a raw URL string.
     *
     * @param rawUrl The raw URL (e.g., "http://phish.example.com/login?id=1")
     * @return Host string, or empty if unparseable
     */
    public static Optional<String> extractHost(String rawUrl) {
        try {
            URI uri = new URI(sanitize(rawUrl));
            return Optional.ofNullable(uri.getHost());
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }

    /**
     * Extracts the path component from a raw URL.
     */
    public static Optional<String> extractPath(String rawUrl) {
        try {
            URI uri = new URI(sanitize(rawUrl));
            return Optional.ofNullable(uri.getPath());
        } catch (URISyntaxException e) {
            return Optional.empty();
        }
    }

    /**
     * Extracts TLD from domain (e.g., "example.com" → "com").
     */
    public static String extractTld(String host) {
        if (host == null || host.isBlank()) return "";
        int lastDot = host.lastIndexOf('.');
        return lastDot >= 0 ? host.substring(lastDot + 1) : host;
    }

    /**
     * Extracts subdomain count. "a.b.example.com" → 2
     */
    public static int countSubdomains(String host) {
        if (host == null || host.isBlank()) return 0;
        String[] parts = host.split("\\.");
        return Math.max(0, parts.length - 2);
    }

    /**
     * Checks if URL contains an IP address instead of a hostname.
     */
    public static boolean hasIpAddress(String rawUrl) {
        Optional<String> host = extractHost(rawUrl);
        return host.map(h -> h.matches("\\d{1,3}(\\.\\d{1,3}){3}")).orElse(false);
    }

    /**
     * Counts the number of special characters in the URL.
     */
    public static int countSpecialChars(String rawUrl) {
        if (rawUrl == null) return 0;
        int count = 0;
        for (char c : rawUrl.toCharArray()) {
            if (!Character.isLetterOrDigit(c) && c != '.' && c != '/') count++;
        }
        return count;
    }

    /**
     * Returns URL length capped at MAX_URL_LENGTH.
     */
    public static int safeLength(String rawUrl) {
        if (rawUrl == null) return 0;
        return Math.min(rawUrl.length(), 2048);
    }

    /**
     * Prepends scheme if missing so URI.parse does not fail.
     */
    private static String sanitize(String rawUrl) {
        if (rawUrl == null) return "";
        if (!rawUrl.startsWith("http://") && !rawUrl.startsWith("https://")) {
            return "http://" + rawUrl;
        }
        return rawUrl;
    }
}
