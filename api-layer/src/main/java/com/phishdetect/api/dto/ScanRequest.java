package com.phishdetect.api.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

/**
 * Incoming request payload for a URL scan.
 * Contains standard bean validation.
 *
 * Phase 8 — API Layer
 */
public class ScanRequest {

    @NotBlank(message = "URL cannot be conceptually blank")
    @Pattern(regexp = "^(http|https)://.*", message = "Must be a valid HTTP or HTTPS protocol URL")
    private String url;

    public ScanRequest() {}

    public String getUrl() {
        return url;
    }

    public void setUrl(String url) {
        this.url = url;
    }
}
