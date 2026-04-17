package com.phishdetect.common.constants;

/**
 * Global constants used across all modules.
 * Phase: Cross-cutting
 */
public final class PhishDetectConstants {

    private PhishDetectConstants() {}

    // ─── Dataset Labels ──────────────────────────────────────────────────────
    public static final int LABEL_PHISHING   = 1;
    public static final int LABEL_LEGITIMATE = 0;

    // ─── PhishTank API ───────────────────────────────────────────────────────
    public static final String PHISHTANK_API_URL =
            "https://data.phishtank.com/data/online-valid.json.gz";
    public static final String PHISHTANK_CSV_URL =
            "https://data.phishtank.com/data/online-valid.csv.gz";

    // ─── OpenPhish API ───────────────────────────────────────────────────────
    public static final String OPENPHISH_FEED_URL =
            "https://openphish.com/feed.txt";

    // ─── Feature Extraction ──────────────────────────────────────────────────
    public static final int MAX_URL_LENGTH        = 2048;
    public static final int MAX_TOKEN_SEQUENCE    = 256;
    public static final int VOCAB_SIZE            = 8000;
    public static final String PADDING_TOKEN      = "<PAD>";
    public static final String UNKNOWN_TOKEN      = "<UNK>";
    public static final String START_TOKEN        = "<SOS>";
    public static final String END_TOKEN          = "<EOS>";

    // ─── Model Configuration ─────────────────────────────────────────────────
    public static final int TRANSFORMER_D_MODEL   = 128;
    public static final int TRANSFORMER_NUM_HEADS  = 4;
    public static final int TRANSFORMER_NUM_LAYERS = 2;
    public static final double DROPOUT_RATE        = 0.1;
    public static final double CLASSIFICATION_THRESHOLD = 0.5;

    // ─── Cache TTLs (seconds) ────────────────────────────────────────────────
    public static final long WHOIS_CACHE_TTL_SECONDS = 86_400L;  // 24 hours
    public static final long DNS_CACHE_TTL_SECONDS   = 3_600L;   //  1 hour
    public static final long SSL_CACHE_TTL_SECONDS   = 43_200L;  // 12 hours

    // ─── Dataset Balancing ───────────────────────────────────────────────────
    public static final double TARGET_PHISHING_RATIO = 0.50; // 50/50 balance

    // ─── API ─────────────────────────────────────────────────────────────────
    public static final String API_BASE_PATH    = "/api/v1";
    public static final String API_DETECT_PATH  = API_BASE_PATH + "/detect";
    public static final String API_EXPLAIN_PATH = API_BASE_PATH + "/explain";
    public static final String API_HEALTH_PATH  = API_BASE_PATH + "/health";

    // ─── Drift Detection ─────────────────────────────────────────────────────
    public static final double DRIFT_WARNING_THRESHOLD = 0.02;
    public static final double DRIFT_CHANGE_THRESHOLD  = 0.05;

    // ─── Differential Privacy ────────────────────────────────────────────────
    public static final double DP_EPSILON = 1.0;
    public static final double DP_DELTA   = 1e-5;
}
