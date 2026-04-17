package com.phishdetect.ml.threatintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.phishdetect.common.util.UrlParser;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.Response;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Enriches the model scoring with Threat Intelligence feeds (e.g., VirusTotal, Open Threat Exchange).
 * Used by the Hybrid Ensemble model as a definitive boolean rule if the score is extremely high.
 *
 * Phase 3 — ML Core
 */
public class ThreatIntelEnricher {

    private static final Logger log = LoggerFactory.getLogger(ThreatIntelEnricher.class);
    private final String vtApiKey;
    private final OkHttpClient httpClient;
    private final ObjectMapper objectMapper;

    public ThreatIntelEnricher(String vtApiKey) {
        this.vtApiKey = vtApiKey;
        this.httpClient = new OkHttpClient.Builder()
                .connectTimeout(5, TimeUnit.SECONDS)
                .readTimeout(5, TimeUnit.SECONDS)
                .build();
        this.objectMapper = new ObjectMapper();
    }

    /**
     * Queries VirusTotal v3 API for the domain.
     * Returns true if flagged by a significant number of security vendors.
     */
    public boolean checkDomainReputation(String url) {
        if (vtApiKey == null || vtApiKey.isBlank()) {
            return false; // Silently bypass if no API key provided.
        }

        Optional<String> hostOpt = UrlParser.extractHost(url);
        if (hostOpt.isEmpty()) return false;
        
        String domain = hostOpt.get();
        String requestUrl = "https://www.virustotal.com/api/v3/domains/" + domain;

        Request request = new Request.Builder()
                .url(requestUrl)
                .header("x-apikey", vtApiKey)
                .build();

        try (Response response = httpClient.newCall(request).execute()) {
            if (response.isSuccessful() && response.body() != null) {
                JsonNode rootNode = objectMapper.readTree(response.body().string());
                JsonNode stats = rootNode.path("data").path("attributes").path("last_analysis_stats");
                
                int maliciousCount = stats.path("malicious").asInt(0);
                int suspiciousCount = stats.path("suspicious").asInt(0);
                
                // If 3 or more engines flag it, consider it a definitive threat match
                return (maliciousCount + suspiciousCount) >= 3;
            } else if (response.code() == 429) {
                log.warn("VirusTotal API quota exceeded. Bypassing Threat Intel.");
            }
        } catch (Exception e) {
            log.debug("Threat Intel check failed for domain {}: {}", domain, e.getMessage());
        }
        
        return false;
    }
}
