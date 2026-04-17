package com.phishdetect.pipeline.model;

import java.time.Instant;

/**
 * Data Transfer Object representing a single raw URL record
 * collected from any phishing or legitimate URL data source.
 *
 * Phase 1 — Data Collection & Preprocessing
 */
public class RawUrlRecord {

    // ─── Core Fields ──────────────────────────────────────────────────────────

    /** The raw URL string as received from the data source */
    private String url;

    /** Classification label: 1 = phishing, 0 = legitimate */
    private int label;

    /** Source identifier (e.g., "PHISHTANK", "OPENPHISH", "MANUAL") */
    private String source;

    /** SHA-256 hash of the URL — used for deduplication */
    private String urlHash;

    /** Timestamp when the URL was added to the source feed */
    private Instant capturedAt;

    /** True if the URL has been verified as phishing by the source */
    private boolean verified;

    /** Online status as reported by source (may be null if not available) */
    private Boolean onlineStatus;

    /** Target brand being imitated (e.g., "PayPal", "Amazon") — may be null */
    private String targetBrand;

    /** Country code from WHOIS/GEOIP — populated during preprocessing */
    private String countryCode;

    /** Raw Unicode form before normalization (preserved for research) */
    private String rawUnicodeForm;

    /** Whether this URL contains non-Latin script characters */
    private boolean containsNonLatin;

    /** Whether this URL was synthetically generated for balancing */
    private boolean synthetic;

    // ─── Constructors ─────────────────────────────────────────────────────────

    public RawUrlRecord() {}

    public RawUrlRecord(String url, int label, String source) {
        this.url = url;
        this.label = label;
        this.source = source;
        this.capturedAt = Instant.now();
    }

    // ─── Getters & Setters ────────────────────────────────────────────────────

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    public int getLabel() { return label; }
    public void setLabel(int label) { this.label = label; }

    public String getSource() { return source; }
    public void setSource(String source) { this.source = source; }

    public String getUrlHash() { return urlHash; }
    public void setUrlHash(String urlHash) { this.urlHash = urlHash; }

    public Instant getCapturedAt() { return capturedAt; }
    public void setCapturedAt(Instant capturedAt) { this.capturedAt = capturedAt; }

    public boolean isVerified() { return verified; }
    public void setVerified(boolean verified) { this.verified = verified; }

    public Boolean getOnlineStatus() { return onlineStatus; }
    public void setOnlineStatus(Boolean onlineStatus) { this.onlineStatus = onlineStatus; }

    public String getTargetBrand() { return targetBrand; }
    public void setTargetBrand(String targetBrand) { this.targetBrand = targetBrand; }

    public String getCountryCode() { return countryCode; }
    public void setCountryCode(String countryCode) { this.countryCode = countryCode; }

    public String getRawUnicodeForm() { return rawUnicodeForm; }
    public void setRawUnicodeForm(String rawUnicodeForm) { this.rawUnicodeForm = rawUnicodeForm; }

    public boolean isContainsNonLatin() { return containsNonLatin; }
    public void setContainsNonLatin(boolean containsNonLatin) { this.containsNonLatin = containsNonLatin; }

    public boolean isSynthetic() { return synthetic; }
    public void setSynthetic(boolean synthetic) { this.synthetic = synthetic; }

    @Override
    public String toString() {
        return "RawUrlRecord{" +
                "url='" + url + '\'' +
                ", label=" + label +
                ", source='" + source + '\'' +
                ", verified=" + verified +
                ", synthetic=" + synthetic +
                '}';
    }
}
