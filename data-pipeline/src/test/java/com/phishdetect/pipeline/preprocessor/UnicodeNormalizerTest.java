package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for UnicodeNormalizer.
 * Covers IDN conversion, NFKC normalization, and non-Latin detection.
 *
 * Phase 1 — Testing
 */
class UnicodeNormalizerTest {

    private UnicodeNormalizer normalizer;

    @BeforeEach
    void setUp() {
        normalizer = new UnicodeNormalizer();
    }

    @Test
    @DisplayName("Pure ASCII URL should not be modified")
    void testAsciiUrlUnchanged() {
        RawUrlRecord record = new RawUrlRecord("http://paypal.com/login", 1, "TEST");
        boolean changed = normalizer.normalize(record);
        // Lowercase shouldn't change an already lowercase URL
        assertEquals("http://paypal.com/login", record.getUrl());
    }

    @Test
    @DisplayName("Cyrillic 'а' in domain should be preserved in rawUnicodeForm")
    void testCyrillicRawFormPreserved() {
        // Uses Cyrillic 'а' (U+0430) not Latin 'a'
        String cyrillicUrl = "http://p\u0430ypal.com/login";
        RawUrlRecord record = new RawUrlRecord(cyrillicUrl, 1, "TEST");
        normalizer.normalize(record);
        assertEquals(cyrillicUrl, record.getRawUnicodeForm(),
                "rawUnicodeForm must preserve the original Cyrillic URL");
    }

    @Test
    @DisplayName("Non-Latin flag should be set for Cyrillic URLs")
    void testNonLatinFlagSetForCyrillic() {
        // Cyrillic 'о' (U+043E) disguised as Latin 'o'
        String cyrillicUrl = "http://faceb\u043Ek.com";
        RawUrlRecord record = new RawUrlRecord(cyrillicUrl, 1, "TEST");
        normalizer.normalize(record);
        assertTrue(record.isContainsNonLatin(),
                "containsNonLatin must be true for Cyrillic URLs");
    }

    @Test
    @DisplayName("normalizeAll should process multiple records")
    void testNormalizeAll() {
        List<RawUrlRecord> records = Arrays.asList(
                new RawUrlRecord("http://example.com", 0, "TEST"),
                new RawUrlRecord("HTTP://PHISH.EXAMPLE.COM/LOGIN", 1, "TEST"),
                new RawUrlRecord("http://faceb\u043Ek.com", 1, "TEST")
        );
        normalizer.normalizeAll(records);
        // All URLs should be lowercase after normalization
        for (RawUrlRecord r : records) {
            assertEquals(r.getUrl().toLowerCase(), r.getUrl(),
                    "All URLs should be lowercase after normalization");
        }
    }

    @Test
    @DisplayName("Mixed-case URL should be lowercased")
    void testMixedCaseUrlLowercased() {
        RawUrlRecord record = new RawUrlRecord("HTTP://EVIL-SITE.COM/PHISH", 1, "TEST");
        normalizer.normalize(record);
        assertTrue(record.getUrl().equals(record.getUrl().toLowerCase()),
                "URL should be fully lowercased");
    }
}
