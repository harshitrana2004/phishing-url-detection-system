package com.phishdetect.features.extractor;

import com.phishdetect.common.util.UrlParser;
import com.phishdetect.features.cache.WhoisCacheService;
import com.phishdetect.features.model.FeatureVector;
import org.apache.commons.net.whois.WhoisClient;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.io.IOException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Extracts WHOIS features (domain age) for the given URL.
 * Requires Apache Commons Net. I will add it to the pom.xml in the next step.
 * Phase 2 — Feature Engine
 */
public class WhoisFeatureExtractor {

    private static final Logger log = LoggerFactory.getLogger(WhoisFeatureExtractor.class);
    private final WhoisCacheService cacheService;
    private static final Pattern CREATION_DATE_PATTERN = Pattern.compile("Creation Date: (\\S+)");

    public WhoisFeatureExtractor(WhoisCacheService cacheService) {
        this.cacheService = cacheService;
    }

    public void extractWhoisFeatures(String url, FeatureVector vector) {
        Optional<String> hostOpt = UrlParser.extractHost(url);
        if (hostOpt.isEmpty()) {
            vector.setDomainAgeDays(0);
            return;
        }

        String domain = getRootDomain(hostOpt.get());
        if (UrlParser.hasIpAddress("http://" + domain)) {
            vector.setDomainAgeDays(0);
            return;
        }

        Optional<Integer> cachedAge = cacheService.getDomainAge(domain);
        if (cachedAge.isPresent()) {
            vector.setDomainAgeDays(Math.max(cachedAge.get(), 0));
            return;
        }

        int ageDays = fetchDomainAge(domain);
        cacheService.putDomainAge(domain, ageDays);
        vector.setDomainAgeDays(Math.max(ageDays, 0));
    }

    private int fetchDomainAge(String domain) {
        WhoisClient whois = new WhoisClient();
        try {
            whois.connect(WhoisClient.DEFAULT_HOST); // Usually whois.iana.org
            String result = whois.query("=" + domain);
            whois.disconnect();

            Matcher matcher = CREATION_DATE_PATTERN.matcher(result);
            if (matcher.find()) {
                String dateStr = matcher.group(1);
                try {
                    Instant creationDate = Instant.from(DateTimeFormatter.ISO_INSTANT.parse(dateStr));
                    return (int) ChronoUnit.DAYS.between(creationDate, Instant.now());
                } catch (Exception e) {
                    log.debug("Failed to parse creation date '{}' for domain {}: {}", dateStr, domain, e.getMessage());
                }
            }
        } catch (IOException e) {
            log.debug("WHOIS lookup failed for domain {}: {}", domain, e.getMessage());
        }
        return -1; // Indicate failure or not found
    }

    private String getRootDomain(String host) {
        // Simplified root domain extraction (Real implementation might use Guava InternetDomainName)
        String[] parts = host.split("\\.");
        if (parts.length >= 2) {
            return parts[parts.length - 2] + "." + parts[parts.length - 1];
        }
        return host;
    }
}
