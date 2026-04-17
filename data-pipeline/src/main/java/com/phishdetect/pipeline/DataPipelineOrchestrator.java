package com.phishdetect.pipeline;

import com.phishdetect.pipeline.collector.DataSourceAggregator;
import com.phishdetect.pipeline.model.RawUrlRecord;
import com.phishdetect.pipeline.preprocessor.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Phase 1 Pipeline Orchestrator.
 *
 * Executes the full data collection and preprocessing pipeline in sequence:
 *
 *  Step 1: Collect from PhishTank + OpenPhish (+ optional legitimate sources)
 *  Step 2: Clean & deduplicate records
 *  Step 3: Normalize Unicode (NFKC + IDN Punycode)
 *  Step 4: Handle & flag non-Latin scripts
 *  Step 5: Balance dataset (undersampling or oversampling)
 *
 * This produces a clean, balanced List<RawUrlRecord> ready for
 * feature extraction (Phase 2).
 *
 * Usage example:
 * <pre>
 *   DataPipelineOrchestrator pipeline = new DataPipelineOrchestrator("YOUR_API_KEY");
 *   List<RawUrlRecord> dataset = pipeline.run(true, true, null, false);
 * </pre>
 *
 * Phase 1 — Entry Point
 */
public class DataPipelineOrchestrator {

    private static final Logger log = LoggerFactory.getLogger(DataPipelineOrchestrator.class);

    private final DataSourceAggregator aggregator;
    private final DataCleaner         cleaner;
    private final UnicodeNormalizer    unicodeNormalizer;
    private final NonLatinScriptHandler nonLatinHandler;
    private final DatasetBalancer      balancer;

    public DataPipelineOrchestrator(String phishTankApiKey) {
        this.aggregator        = new DataSourceAggregator(phishTankApiKey);
        this.cleaner           = new DataCleaner();
        this.unicodeNormalizer = new UnicodeNormalizer();
        this.nonLatinHandler   = new NonLatinScriptHandler();
        this.balancer          = new DatasetBalancer();
    }

    /**
     * Runs the full Phase 1 pipeline.
     *
     * @param includePhishTank  Fetch from PhishTank
     * @param includeOpenPhish  Fetch from OpenPhish
     * @param legitimateUrls    Optional external legitimate URL list (label=0)
     * @param useOversampling   If true, oversample minority; if false, undersample majority
     * @return Cleaned, normalized, balanced dataset ready for feature extraction
     */
    public List<RawUrlRecord> run(
            boolean includePhishTank,
            boolean includeOpenPhish,
            List<RawUrlRecord> legitimateUrls,
            boolean useOversampling) {

        log.info("═══════════════════════════════════════════════");
        log.info("  PHASE 1: Data Collection & Preprocessing");
        log.info("═══════════════════════════════════════════════");

        // ── Step 1: Collect & Aggregate ─────────────────────────────────────
        log.info("[1/5] Aggregating data sources...");
        List<RawUrlRecord> rawRecords = aggregator.aggregate(
                includePhishTank, includeOpenPhish, legitimateUrls);
        log.info("[1/5] ✓ Collected {} raw records", rawRecords.size());

        // ── Step 2: Clean & Deduplicate ─────────────────────────────────────
        log.info("[2/5] Cleaning and deduplicating...");
        List<RawUrlRecord> cleaned = cleaner.clean(rawRecords);
        log.info("[2/5] ✓ {} records after cleaning", cleaned.size());

        // ── Step 3: Unicode Normalization ───────────────────────────────────
        log.info("[3/5] Applying Unicode normalization (NFKC + IDN)...");
        unicodeNormalizer.normalizeAll(cleaned);
        log.info("[3/5] ✓ Unicode normalization complete");

        // ── Step 4: Non-Latin Script Handling ───────────────────────────────
        log.info("[4/5] Detecting and handling non-Latin scripts...");
        nonLatinHandler.handleAll(cleaned);
        long nonLatinCount = cleaned.stream().filter(RawUrlRecord::isContainsNonLatin).count();
        log.info("[4/5] ✓ {} records contain non-Latin scripts", nonLatinCount);

        // ── Step 5: Balance Dataset ──────────────────────────────────────────
        log.info("[5/5] Balancing dataset (strategy: {})...",
                useOversampling ? "OVERSAMPLING" : "UNDERSAMPLING");
        List<RawUrlRecord> balanced = useOversampling
                ? balancer.balanceByOversampling(cleaned)
                : balancer.balanceByUndersampling(cleaned);
        log.info("[5/5] ✓ Final dataset: {} records", balanced.size());

        log.info("═══════════════════════════════════════════════");
        log.info("  PHASE 1 COMPLETE — {} records ready for Phase 2", balanced.size());
        log.info("═══════════════════════════════════════════════");

        return balanced;
    }
}
