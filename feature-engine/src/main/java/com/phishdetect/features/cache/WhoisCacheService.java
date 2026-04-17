package com.phishdetect.features.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.phishdetect.common.constants.PhishDetectConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Caches WHOIS query results to avoid rate limiting from WHOIS servers
 * and to dramatically speed up feature extraction.
 */
public class WhoisCacheService {
    private static final Logger log = LoggerFactory.getLogger(WhoisCacheService.class);

    // Cache stores domain age in days. -1 implies lookup failed or domain doesn't exist.
    private final Cache<String, Integer> cache;

    public WhoisCacheService() {
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(PhishDetectConstants.WHOIS_CACHE_TTL_SECONDS, TimeUnit.SECONDS)
                .maximumSize(100_000)
                .build();
    }

    public Optional<Integer> getDomainAge(String domain) {
        Integer age = cache.getIfPresent(domain);
        return Optional.ofNullable(age);
    }

    public void putDomainAge(String domain, int ageInDays) {
        cache.put(domain, ageInDays);
    }
}
