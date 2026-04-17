package com.phishdetect.pipeline.collector;

import com.phishdetect.common.constants.PhishDetectConstants;
import com.phishdetect.common.util.HashUtils;
import com.phishdetect.pipeline.model.RawUrlRecord;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.TimeUnit;

/**
 * Collects phishing URL data from the OpenPhish community feed.
 *
 * OpenPhish provides a plain-text feed of active phishing URLs,
 * one URL per line: https://openphish.com/feed.txt
 *
 * Note: Only the community/free feed is used here. The premium API
 * would add further metadata (target brand, risk score, etc.).
 *
 * Phase 1 — Data Collection
 */
public class OpenPhishCollector {

    private static final Logger log = LoggerFactory.getLogger(OpenPhishCollector.class);
    private static final String SOURCE_NAME = "OPENPHISH";

    private final OkHttpClient httpClient;

    public OpenPhishCollector() {
        this.httpClient = new OkHttpClient.Builder()
                .connectTimeout(30, TimeUnit.SECONDS)
                .readTimeout(60, TimeUnit.SECONDS)
                .build();
    }

    /**
     * Fetches the latest OpenPhish phishing URL list.
     *
     * @return List of RawUrlRecord with label=1 (phishing)
     * @throws IOException if network fetch fails
     */
    public List<RawUrlRecord> fetchLatestPhishingUrls() throws IOException {
        log.info("Fetching OpenPhish feed from: {}", PhishDetectConstants.OPENPHISH_FEED_URL);

        Request request = new Request.Builder()
                .url(PhishDetectConstants.OPENPHISH_FEED_URL)
                .header("User-Agent", "PhishDetector-Research/1.0")
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            if (!response.isSuccessful()) {
                throw new IOException("OpenPhish HTTP error: " + response.code());
            }

            String body = response.body().string();
            return parseTextFeed(body);
        }
    }

    /**
     * Parses plain-text feed: one URL per line.
     * Lines that are blank or start with '#' are skipped.
     */
    private List<RawUrlRecord> parseTextFeed(String feedContent) {
        List<RawUrlRecord> records = new ArrayList<>();

        String[] lines = feedContent.split("\\R"); // handles \n, \r\n, \r
        log.info("OpenPhish feed contains {} lines", lines.length);

        for (String line : lines) {
            String url = line.trim();

            // Skip empty lines and comments
            if (url.isEmpty() || url.startsWith("#")) continue;

            RawUrlRecord record = new RawUrlRecord(url, PhishDetectConstants.LABEL_PHISHING, SOURCE_NAME);
            record.setUrlHash(HashUtils.sha256(url));
            record.setCapturedAt(Instant.now());
            record.setVerified(true);    // OpenPhish URLs are community-verified active
            record.setOnlineStatus(true);

            records.add(record);
        }

        log.info("Successfully parsed {} OpenPhish records", records.size());
        return records;
    }
}
