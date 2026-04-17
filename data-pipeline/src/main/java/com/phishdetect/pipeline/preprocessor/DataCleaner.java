package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.common.util.HashUtils;
import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Cleans and deduplicates raw URL records.
 *
 * Cleaning operations:
 *  1. Remove null/blank URLs
 *  2. Truncate URLs exceeding MAX_URL_LENGTH
 *  3. Strip leading/trailing whitespace
 *  4. Remove control characters
 *  5. Deduplicate by SHA-256 hash of the normalized URL
 *  6. Remove records with invalid/non-HTTP schemes (unless flagged)
 *
 * Phase 1 — Preprocessing
 */
public class DataCleaner {

    private static final Logger log = LoggerFactory.getLogger(DataCleaner.class);
    private static final int MAX_URL_LENGTH = 2048;

    /**
     * Applies full cleaning pipeline to a list of RawUrlRecords.
     *
     * @param records Input records (may contain duplicates and invalid entries)
     * @return Cleaned and deduplicated records
     */
    public List<RawUrlRecord> clean(List<RawUrlRecord> records) {
        if (records == null || records.isEmpty()) return new ArrayList<>();

        int originalSize = records.size();

        // Step 1: Filter and sanitize URLs
        List<RawUrlRecord> cleaned = records.stream()
                .filter(this::isValidRecord)
                .map(this::sanitizeRecord)
                .collect(Collectors.toList());

        int afterFilterSize = cleaned.size();

        // Step 2: Deduplicate by URL hash
        Map<String, RawUrlRecord> deduped = new LinkedHashMap<>();
        for (RawUrlRecord record : cleaned) {
            String hash = HashUtils.sha256(record.getUrl());
            record.setUrlHash(hash);
            deduped.putIfAbsent(hash, record);
        }

        List<RawUrlRecord> result = new ArrayList<>(deduped.values());

        log.info("DataCleaner: {} → {} (filter) → {} (dedup) records",
                originalSize, afterFilterSize, result.size());

        return result;
    }

    /**
     * Validates that a record has a usable URL.
     */
    private boolean isValidRecord(RawUrlRecord record) {
        if (record == null) return false;
        String url = record.getUrl();
        if (url == null || url.isBlank()) {
            log.debug("Removed: null/blank URL");
            return false;
        }
        // Must start with http:// or https:// (after stripping whitespace)
        String trimmed = url.trim().toLowerCase();
        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
            log.debug("Removed non-HTTP URL: {}", url);
            return false;
        }
        return true;
    }

    /**
     * Sanitizes a single record:
     *  - Trims whitespace
     *  - Removes control characters
     *  - Truncates to max length
     */
    private RawUrlRecord sanitizeRecord(RawUrlRecord record) {
        String url = record.getUrl();

        // Remove leading/trailing whitespace
        url = url.strip();

        // Remove ASCII control characters (0x00–0x1F and 0x7F)
        url = url.replaceAll("[\\x00-\\x1F\\x7F]", "");

        // Truncate if necessary
        if (url.length() > MAX_URL_LENGTH) {
            log.debug("Truncating URL from {} to {} chars", url.length(), MAX_URL_LENGTH);
            url = url.substring(0, MAX_URL_LENGTH);
        }

        record.setUrl(url);
        return record;
    }
}
