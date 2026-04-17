package com.phishdetect.pipeline.collector;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Aggregates URL records from multiple data sources (PhishTank, OpenPhish, etc.)
 * into a single deduplicated dataset.
 *
 * Deduplication is performed using the pre-computed SHA-256 URL hash
 * stored in each RawUrlRecord.
 *
 * Phase 1 — Data Collection
 */
public class DataSourceAggregator {

    private static final Logger log = LoggerFactory.getLogger(DataSourceAggregator.class);

    private final PhishTankCollector phishTankCollector;
    private final OpenPhishCollector openPhishCollector;

    public DataSourceAggregator(String phishTankApiKey) {
        this.phishTankCollector = new PhishTankCollector(phishTankApiKey);
        this.openPhishCollector = new OpenPhishCollector();
    }

    /**
     * Fetches from all enabled sources and merges into a deduplicated list.
     *
     * @param includePhishTank  Whether to include PhishTank data
     * @param includeOpenPhish  Whether to include OpenPhish data
     * @param legitimateUrls    Optional list of pre-collected legitimate URLs (label=0)
     * @return Merged, deduplicated list of RawUrlRecord
     */
    public List<RawUrlRecord> aggregate(
            boolean includePhishTank,
            boolean includeOpenPhish,
            List<RawUrlRecord> legitimateUrls) {

        Map<String, RawUrlRecord> deduplicationMap = new LinkedHashMap<>();

        // ── Collect from PhishTank ──────────────────────────────────────────
        if (includePhishTank) {
            try {
                List<RawUrlRecord> ptRecords = phishTankCollector.fetchLatestPhishingUrls();
                mergeInto(deduplicationMap, ptRecords);
                log.info("PhishTank contributed {} unique records", ptRecords.size());
            } catch (IOException e) {
                log.error("Failed to fetch PhishTank data: {}", e.getMessage());
            }
        }

        // ── Collect from OpenPhish ──────────────────────────────────────────
        if (includeOpenPhish) {
            try {
                List<RawUrlRecord> opRecords = openPhishCollector.fetchLatestPhishingUrls();
                int beforeSize = deduplicationMap.size();
                mergeInto(deduplicationMap, opRecords);
                int added = deduplicationMap.size() - beforeSize;
                log.info("OpenPhish contributed {} unique records (after dedup)", added);
            } catch (IOException e) {
                log.error("Failed to fetch OpenPhish data: {}", e.getMessage());
            }
        }

        // ── Add Legitimate URLs ─────────────────────────────────────────────
        if (legitimateUrls != null && !legitimateUrls.isEmpty()) {
            int beforeSize = deduplicationMap.size();
            mergeInto(deduplicationMap, legitimateUrls);
            int added = deduplicationMap.size() - beforeSize;
            log.info("Legitimate URL source contributed {} unique records", added);
        }

        List<RawUrlRecord> aggregated = new ArrayList<>(deduplicationMap.values());

        // Summary statistics
        long phishingCount = aggregated.stream().filter(r -> r.getLabel() == 1).count();
        long legitimateCount = aggregated.stream().filter(r -> r.getLabel() == 0).count();
        log.info("Aggregation complete: {} total records ({} phishing, {} legitimate)",
                aggregated.size(), phishingCount, legitimateCount);

        return aggregated;
    }

    /**
     * Merges a list of records into the deduplication map.
     * If a URL hash already exists, the existing record is kept (first-wins).
     */
    private void mergeInto(Map<String, RawUrlRecord> map, List<RawUrlRecord> records) {
        for (RawUrlRecord record : records) {
            String hash = record.getUrlHash();
            if (hash != null && !hash.isBlank()) {
                map.putIfAbsent(hash, record);
            } else {
                log.warn("Skipping record with null/blank hash: {}", record.getUrl());
            }
        }
    }
}
