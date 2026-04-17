package com.phishdetect.features.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.phishdetect.common.constants.PhishDetectConstants;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

public class DnsCacheService {
    
    // Stores DnsResult (TTL, hasMx) using domain as key
    private final Cache<String, DnsResult> cache;

    public DnsCacheService() {
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(PhishDetectConstants.DNS_CACHE_TTL_SECONDS, TimeUnit.SECONDS)
                .maximumSize(50_000)
                .build();
    }

    public Optional<DnsResult> get(String domain) {
        return Optional.ofNullable(cache.getIfPresent(domain));
    }

    public void put(String domain, DnsResult result) {
        cache.put(domain, result);
    }

    public static class DnsResult {
        public final int minTtl;
        public final boolean hasMxRecord;

        public DnsResult(int minTtl, boolean hasMxRecord) {
            this.minTtl = minTtl;
            this.hasMxRecord = hasMxRecord;
        }
    }
}
