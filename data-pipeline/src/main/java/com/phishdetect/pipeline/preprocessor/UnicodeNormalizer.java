package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.IDN;
import java.text.Normalizer;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Normalizes Unicode in URLs to prevent homoglyph/IDN spoofing attacks.
 *
 * Techniques applied:
 *  1. NFC/NFKC Unicode normalization (composite character decomposition)
 *  2. IDN (Internationalized Domain Name) to ASCII via Punycode (RFC 3492)
 *  3. Unicode confusable detection (basic homoglyph flagging)
 *  4. Preservation of raw Unicode form for research analysis
 *
 * Example attack prevented:
 *   - "pаypal.com" (Cyrillic 'а') → normalized to ASCII "paypal.com" look-alike
 *     but the Punycode form "xn--pypal-4ve.com" is exposed for detection
 *
 * Phase 1 — Preprocessing
 */
public class UnicodeNormalizer {

    private static final Logger log = LoggerFactory.getLogger(UnicodeNormalizer.class);

    // Pattern to detect any non-ASCII character in a URL component
    private static final Pattern NON_ASCII_PATTERN = Pattern.compile("[^\\x00-\\x7F]");

    // Pattern to detect Punycode encoded domains
    private static final Pattern PUNYCODE_PATTERN = Pattern.compile("xn--[a-z0-9-]+", Pattern.CASE_INSENSITIVE);

    /**
     * Normalizes a list of RawUrlRecords in-place.
     * Sets rawUnicodeForm before normalization and updates the url field.
     *
     * @param records List to normalize in-place
     * @return The same list (for chaining)
     */
    public List<RawUrlRecord> normalizeAll(List<RawUrlRecord> records) {
        int normalizedCount = 0;
        for (RawUrlRecord record : records) {
            if (normalize(record)) normalizedCount++;
        }
        log.info("Unicode normalization: {}/{} records required normalization",
                normalizedCount, records.size());
        return records;
    }

    /**
     * Normalizes a single RawUrlRecord.
     *
     * @param record The record to normalize
     * @return true if normalization changed the URL, false if URL was already clean
     */
    public boolean normalize(RawUrlRecord record) {
        String originalUrl = record.getUrl();
        if (originalUrl == null || originalUrl.isBlank()) return false;

        // Preserve original Unicode form
        record.setRawUnicodeForm(originalUrl);

        // Step 1: NFKC normalization (decomposes and recomposes characters)
        String normalized = Normalizer.normalize(originalUrl, Normalizer.Form.NFKC);

        // Step 2: Check for and flag non-Latin script usage
        boolean hasNonLatin = containsNonLatinScript(originalUrl);
        record.setContainsNonLatin(hasNonLatin);

        // Step 3: Apply IDN to ASCII conversion for the host portion
        normalized = convertIdnToAscii(normalized);

        // Step 4: Lowercase (phishing URLs often use mixed case to evade detection)
        normalized = normalized.toLowerCase();

        boolean changed = !normalized.equals(originalUrl);
        if (changed) {
            record.setUrl(normalized);
            if (hasNonLatin) {
                log.debug("Non-Latin URL normalized: {} → {}", originalUrl, normalized);
            }
        }

        return changed;
    }

    /**
     * Converts IDN (Internationalized Domain Name) in the URL to its
     * ASCII-compatible Punycode encoding.
     *
     * Only the host portion is converted; scheme, path, and query remain intact.
     *
     * @param url The URL to convert
     * @return URL with the host converted to Punycode if necessary
     */
    private String convertIdnToAscii(String url) {
        try {
            // Extract scheme
            int schemeEnd = url.indexOf("://");
            if (schemeEnd < 0) {
                // No scheme — try to convert the whole thing as a hostname
                return IDN.toASCII(url, IDN.ALLOW_UNASSIGNED);
            }

            String scheme = url.substring(0, schemeEnd + 3);  // e.g., "http://"
            String rest   = url.substring(schemeEnd + 3);      // "host/path?query"

            // Split host from path
            int slashIdx = rest.indexOf('/');
            String host  = slashIdx >= 0 ? rest.substring(0, slashIdx) : rest;
            String path  = slashIdx >= 0 ? rest.substring(slashIdx)    : "";

            // Strip port before IDN conversion
            String cleanHost = host;
            String port      = "";
            int colonIdx = host.lastIndexOf(':');
            if (colonIdx > 0 && isDigits(host.substring(colonIdx + 1))) {
                cleanHost = host.substring(0, colonIdx);
                port = host.substring(colonIdx);
            }

            String asciiHost = IDN.toASCII(cleanHost, IDN.ALLOW_UNASSIGNED);
            return scheme + asciiHost + port + path;

        } catch (IllegalArgumentException e) {
            log.warn("IDN conversion failed for URL (keeping original): {}", e.getMessage());
            return url;
        }
    }

    /**
     * Detects if a string contains characters from non-Latin Unicode blocks.
     * These are often used in homoglyph/lookalike phishing attacks.
     */
    private boolean containsNonLatinScript(String url) {
        if (url == null) return false;
        return url.codePoints().anyMatch(cp -> {
            Character.UnicodeBlock block = Character.UnicodeBlock.of(cp);
            return !Character.isISOControl(cp) &&
                    block != Character.UnicodeBlock.BASIC_LATIN &&
                    block != Character.UnicodeBlock.LATIN_1_SUPPLEMENT &&
                    block != Character.UnicodeBlock.LATIN_EXTENDED_A &&
                    block != Character.UnicodeBlock.LATIN_EXTENDED_B;
        });
    }

    private boolean isDigits(String s) {
        return s != null && !s.isBlank() && s.chars().allMatch(Character::isDigit);
    }
}
