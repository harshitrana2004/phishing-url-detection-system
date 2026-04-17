package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Handles URLs containing non-Latin scripts (Cyrillic, Arabic, Chinese, Hindi, etc.)
 * which are commonly used in Internationalized Domain Name (IDN) phishing attacks.
 *
 * Responsibilities:
 *  1. Detect and tag non-Latin script URLs
 *  2. Transliterate common homoglyph characters to their Latin equivalents
 *  3. Flag high-risk mixed-script domains (e.g., Latin+Cyrillic in same label)
 *  4. Generate extended feature flags for the model to leverage
 *
 * Phase 1 — Preprocessing
 */
public class NonLatinScriptHandler {

    private static final Logger log = LoggerFactory.getLogger(NonLatinScriptHandler.class);

    // Unicode ranges for common non-Latin scripts used in IDN attacks
    private static final Pattern CYRILLIC_PATTERN =
            Pattern.compile("[\\u0400-\\u04FF]");
    private static final Pattern ARABIC_PATTERN =
            Pattern.compile("[\\u0600-\\u06FF]");
    private static final Pattern CJK_PATTERN =
            Pattern.compile("[\\u4E00-\\u9FFF\\u3400-\\u4DBF]");
    private static final Pattern DEVANAGARI_PATTERN =
            Pattern.compile("[\\u0900-\\u097F]");
    private static final Pattern GREEK_PATTERN =
            Pattern.compile("[\\u0370-\\u03FF]");
    private static final Pattern ARMENIAN_PATTERN =
            Pattern.compile("[\\u0530-\\u058F]");

    // Common Cyrillic homoglyphs mapped to Latin equivalents
    // These are the most frequently abused in phishing campaigns
    private static final char[][] CYRILLIC_TO_LATIN = {
        {'а', 'a'}, {'е', 'e'}, {'і', 'i'}, {'о', 'o'}, {'р', 'p'},
        {'с', 'c'}, {'у', 'y'}, {'х', 'x'}, {'А', 'A'}, {'В', 'B'},
        {'Е', 'E'}, {'К', 'K'}, {'М', 'M'}, {'Н', 'H'}, {'О', 'O'},
        {'Р', 'P'}, {'С', 'C'}, {'Т', 'T'}, {'У', 'Y'}, {'Х', 'X'}
    };

    /**
     * Processes a list of records, tagging and handling non-Latin script URLs.
     * Records are modified in-place.
     *
     * @param records Records to process
     * @return The same list (modified in-place)
     */
    public List<RawUrlRecord> handleAll(List<RawUrlRecord> records) {
        int[] counts = {0, 0, 0, 0, 0, 0};  // cyrillic, arabic, cjk, devanagari, greek, armenian

        for (RawUrlRecord record : records) {
            ScriptAnalysis analysis = analyze(record.getUrl());
            if (analysis.hasCyrillic)    counts[0]++;
            if (analysis.hasArabic)      counts[1]++;
            if (analysis.hasCjk)         counts[2]++;
            if (analysis.hasDevanagari)  counts[3]++;
            if (analysis.hasGreek)       counts[4]++;
            if (analysis.hasArmenian)    counts[5]++;

            if (analysis.isMixedScript) {
                // Mixed-script domains are high-risk — flag for model attention
                log.debug("Mixed-script URL detected: {}", record.getUrl());
            }

            record.setContainsNonLatin(analysis.hasAnyNonLatin());
        }

        log.info("Non-Latin script analysis: Cyrillic={}, Arabic={}, CJK={}, " +
                "Devanagari={}, Greek={}, Armenian={}",
                counts[0], counts[1], counts[2], counts[3], counts[4], counts[5]);

        return records;
    }

    /**
     * Replaces known Cyrillic homoglyph characters with their Latin ASCII equivalents.
     * This is applied BEFORE tokenization so the model sees canonical forms.
     *
     * @param url Input URL (possibly containing Cyrillic homoglyphs)
     * @return URL with Cyrillic homoglyphs replaced by Latin equivalents
     */
    public String replaceCyrillicHomoglyphs(String url) {
        if (url == null || url.isBlank()) return url;
        StringBuilder sb = new StringBuilder(url);
        for (char[] mapping : CYRILLIC_TO_LATIN) {
            char cyrillicChar = mapping[0];
            char latinChar    = mapping[1];
            for (int i = 0; i < sb.length(); i++) {
                if (sb.charAt(i) == cyrillicChar) {
                    sb.setCharAt(i, latinChar);
                }
            }
        }
        return sb.toString();
    }

    /**
     * Analyzes a URL string for non-Latin script content.
     */
    public ScriptAnalysis analyze(String url) {
        ScriptAnalysis analysis = new ScriptAnalysis();
        if (url == null) return analysis;

        analysis.hasCyrillic   = CYRILLIC_PATTERN.matcher(url).find();
        analysis.hasArabic     = ARABIC_PATTERN.matcher(url).find();
        analysis.hasCjk        = CJK_PATTERN.matcher(url).find();
        analysis.hasDevanagari = DEVANAGARI_PATTERN.matcher(url).find();
        analysis.hasGreek      = GREEK_PATTERN.matcher(url).find();
        analysis.hasArmenian   = ARMENIAN_PATTERN.matcher(url).find();

        // Mixed-script: Latin characters alongside non-Latin in the host
        int nonLatinScriptCount = (analysis.hasCyrillic ? 1 : 0) +
                (analysis.hasArabic ? 1 : 0) +
                (analysis.hasCjk ? 1 : 0) +
                (analysis.hasDevanagari ? 1 : 0) +
                (analysis.hasGreek ? 1 : 0) +
                (analysis.hasArmenian ? 1 : 0);

        analysis.isMixedScript = nonLatinScriptCount > 0 && containsLatin(url);

        return analysis;
    }

    private boolean containsLatin(String url) {
        return url.chars().anyMatch(c -> (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
    }

    /**
     * Immutable result object from script analysis.
     */
    public static class ScriptAnalysis {
        public boolean hasCyrillic;
        public boolean hasArabic;
        public boolean hasCjk;
        public boolean hasDevanagari;
        public boolean hasGreek;
        public boolean hasArmenian;
        public boolean isMixedScript;

        public boolean hasAnyNonLatin() {
            return hasCyrillic || hasArabic || hasCjk || hasDevanagari || hasGreek || hasArmenian;
        }
    }
}
