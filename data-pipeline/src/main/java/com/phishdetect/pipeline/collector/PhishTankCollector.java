package com.phishdetect.pipeline.collector;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishdetect.common.constants.PhishDetectConstants;
import com.phishdetect.common.util.HashUtils;
import com.phishdetect.pipeline.model.RawUrlRecord;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.zip.GZIPInputStream;

/**
 * Collects phishing URL data from the PhishTank public data feed.
 *
 * PhishTank provides both JSON and CSV formats:
 *   - JSON (Gzipped): https://data.phishtank.com/data/online-valid.json.gz
 *   - CSV  (Gzipped): https://data.phishtank.com/data/online-valid.csv.gz
 *
 * An API key can optionally be provided for higher rate limits.
 *
 * Phase 1 — Data Collection
 */
public class PhishTankCollector {

    private static final Logger log = LoggerFactory.getLogger(PhishTankCollector.class);
    private static final String SOURCE_NAME = "PHISHTANK";

    private final OkHttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String apiKey;

    /**
     * @param apiKey Optional PhishTank API key. Provide empty string if none.
     */
    public PhishTankCollector(String apiKey) {
        this.apiKey = apiKey;
        this.httpClient = new OkHttpClient.Builder()
                .connectTimeout(30, TimeUnit.SECONDS)
                .readTimeout(120, TimeUnit.SECONDS)
                .build();
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Fetches the latest PhishTank verified phishing URL list.
     *
     * @return List of RawUrlRecord with label=1 (phishing)
     * @throws IOException if network or parsing fails
     */
    public List<RawUrlRecord> fetchLatestPhishingUrls() throws IOException {
        String url = buildRequestUrl();
        log.info("Fetching PhishTank feed from: {}", url);

        Request request = new Request.Builder()
                .url(url)
                .header("User-Agent", "PhishDetector-Research/1.0")
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new IOException("PhishTank HTTP error: " + response.code());
            }

            byte[] compressedBytes = response.body().bytes();
            log.info("Downloaded {} bytes (compressed)", compressedBytes.length);

            return parseJsonFeed(compressedBytes);
        }
    }

    /**
     * Parses the gzipped JSON feed from PhishTank.
     * Each entry in the JSON array is a phishing record.
     */
    private List<RawUrlRecord> parseJsonFeed(byte[] gzippedData) throws IOException {
        List<RawUrlRecord> records = new ArrayList<>();

        try (GZIPInputStream gzis = new GZIPInputStream(new ByteArrayInputStream(gzippedData))) {
            List<Map<String, Object>> entries = objectMapper.readValue(
                    gzis, new TypeReference<>() {});

            log.info("PhishTank feed contains {} entries", entries.size());

            for (Map<String, Object> entry : entries) {
                try {
                    RawUrlRecord record = mapEntryToRecord(entry);
                    records.add(record);
                } catch (Exception e) {
                    log.warn("Skipping malformed PhishTank entry: {}", e.getMessage());
                }
            }
        }

        log.info("Successfully parsed {} PhishTank records", records.size());
        return records;
    }

    /**
     * Maps a single PhishTank JSON entry to a RawUrlRecord.
     *
     * PhishTank JSON fields used:
     *   - phish_detail_url → not used directly
     *   - url              → the phishing URL
     *   - submission_time  → timestamp
     *   - verified         → "yes" / "no"
     *   - online            → "yes" / "no"
     *   - target           → target brand (e.g., "PayPal")
     */
    @SuppressWarnings("unchecked")
    private RawUrlRecord mapEntryToRecord(Map<String, Object> entry) {
        String rawUrl = (String) entry.getOrDefault("url", "");

        RawUrlRecord record = new RawUrlRecord(rawUrl, PhishDetectConstants.LABEL_PHISHING, SOURCE_NAME);
        record.setUrlHash(HashUtils.sha256(rawUrl));

        // Submission time
        String submissionTime = (String) entry.getOrDefault("submission_time", "");
        if (!submissionTime.isBlank()) {
            try {
                record.setCapturedAt(Instant.parse(submissionTime.replace(" ", "T") + "Z"));
            } catch (Exception ignored) {
                record.setCapturedAt(Instant.now());
            }
        }

        // Verified status
        record.setVerified("yes".equalsIgnoreCase((String) entry.getOrDefault("verified", "no")));

        // Online status
        record.setOnlineStatus("yes".equalsIgnoreCase((String) entry.getOrDefault("online", "no")));

        // Target brand
        record.setTargetBrand((String) entry.getOrDefault("target", null));

        return record;
    }

    /**
     * Builds the PhishTank API URL, appending the API key if provided.
     */
    private String buildRequestUrl() {
        if (apiKey != null && !apiKey.isBlank()) {
            return "https://data.phishtank.com/data/" + apiKey + "/online-valid.json.gz";
        }
        return PhishDetectConstants.PHISHTANK_API_URL;
    }
}
