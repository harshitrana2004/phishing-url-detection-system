package com.phishdetect.api.dto;

import com.phishdetect.xai.report.ExplanationReportBuilder.XaiReport;

/**
 * Outbound response payload sending the model verdict and explainability back to
 * the frontend browser extension.
 *
 * Phase 8 — API Layer
 */
public class ScanResponse {

    private String originalUrl;
    private XaiReport verdict;
    private long executionTimeMs;

    public ScanResponse(String originalUrl, XaiReport verdict, long executionTimeMs) {
        this.originalUrl = originalUrl;
        this.verdict = verdict;
        this.executionTimeMs = executionTimeMs;
    }

    public String getOriginalUrl() { return originalUrl; }
    public XaiReport getVerdict() { return verdict; }
    public long getExecutionTimeMs() { return executionTimeMs; }
}
