package com.phishdetect.features.model;

import com.phishdetect.common.constants.PhishDetectConstants;
import java.util.Arrays;

/**
 * Data Transfer Object representing the extracted features for a URL.
 * This is the input tensor format required by the Transformer model.
 * 
 * Contains:
 * 1. Tokenized URL sequence (padded/truncated)
 * 2. Lexical features (length, entropy, subdomains, etc.)
 * 3. Network features (DNS, WHOIS, SSL)
 *
 * Phase 2 — Feature Engine
 */
public class FeatureVector {

    // ── Token Sequence (Input for Transformer) ──────────────────────────────
    private int[] tokenSequence = new int[PhishDetectConstants.MAX_TOKEN_SEQUENCE];
    private int sequenceLength;

    // ── Lexical Features ────────────────────────────────────────────────────
    private int urlLength;
    private int subdomainCount;
    private int specialCharCount;
    private double shannonEntropy;
    private boolean isIpAddress;
    private boolean hasSuspiciousTld;

    // ── Network & Metadata Features ─────────────────────────────────────────
    private int domainAgeDays;
    private int dnsTtl;
    private boolean hasMxRecord;
    private boolean sslValid;
    private int sslDaysToExpiry;

    public FeatureVector() {
        // Initialize token sequence with padding token (0)
        Arrays.fill(tokenSequence, 0);
    }

    // Geets & Setters
    public int[] getTokenSequence() { return tokenSequence; }
    public void setTokenSequence(int[] sequence, int length) {
        this.tokenSequence = sequence;
        this.sequenceLength = length;
    }

    public int getSequenceLength() { return sequenceLength; }

    public int getUrlLength() { return urlLength; }
    public void setUrlLength(int urlLength) { this.urlLength = urlLength; }

    public int getSubdomainCount() { return subdomainCount; }
    public void setSubdomainCount(int subdomainCount) { this.subdomainCount = subdomainCount; }

    public int getSpecialCharCount() { return specialCharCount; }
    public void setSpecialCharCount(int specialCharCount) { this.specialCharCount = specialCharCount; }

    public double getShannonEntropy() { return shannonEntropy; }
    public void setShannonEntropy(double shannonEntropy) { this.shannonEntropy = shannonEntropy; }

    public boolean isIpAddress() { return isIpAddress; }
    public void setIpAddress(boolean ipAddress) { this.isIpAddress = ipAddress; }

    public boolean isHasSuspiciousTld() { return hasSuspiciousTld; }
    public void setHasSuspiciousTld(boolean hasSuspiciousTld) { this.hasSuspiciousTld = hasSuspiciousTld; }

    public int getDomainAgeDays() { return domainAgeDays; }
    public void setDomainAgeDays(int domainAgeDays) { this.domainAgeDays = domainAgeDays; }

    public int getDnsTtl() { return dnsTtl; }
    public void setDnsTtl(int dnsTtl) { this.dnsTtl = dnsTtl; }

    public boolean isHasMxRecord() { return hasMxRecord; }
    public void setHasMxRecord(boolean hasMxRecord) { this.hasMxRecord = hasMxRecord; }

    public boolean isSslValid() { return sslValid; }
    public void setSslValid(boolean sslValid) { this.sslValid = sslValid; }

    public int getSslDaysToExpiry() { return sslDaysToExpiry; }
    public void setSslDaysToExpiry(int sslDaysToExpiry) { this.sslDaysToExpiry = sslDaysToExpiry; }

    /**
     * Converts numerical metadata features to a flat float array for Hybrid ML model.
     */
    public float[] toMetadataArray() {
        return new float[]{
            urlLength,
            subdomainCount,
            specialCharCount,
            (float) shannonEntropy,
            isIpAddress ? 1.0f : 0.0f,
            hasSuspiciousTld ? 1.0f : 0.0f,
            domainAgeDays,
            dnsTtl,
            hasMxRecord ? 1.0f : 0.0f,
            sslValid ? 1.0f : 0.0f,
            sslDaysToExpiry
        };
    }
}
