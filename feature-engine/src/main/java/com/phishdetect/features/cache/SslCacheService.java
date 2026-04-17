package com.phishdetect.features.cache;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.phishdetect.common.constants.PhishDetectConstants;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

public class SslCacheService {

    private final Cache<String, SslResult> cache;

    public SslCacheService() {
        this.cache = Caffeine.newBuilder()
                .expireAfterWrite(PhishDetectConstants.SSL_CACHE_TTL_SECONDS, TimeUnit.SECONDS)
                .maximumSize(50_000)
                .build();
    }

    public Optional<SslResult> get(String domain) {
        return Optional.ofNullable(cache.getIfPresent(domain));
    }

    public void put(String domain, SslResult result) {
        cache.put(domain, result);
    }

    public static class SslResult {
        public final boolean isValid;
        public final int daysToExpiry;

        public SslResult(boolean isValid, int daysToExpiry) {
            this.isValid = isValid;
            this.daysToExpiry = daysToExpiry;
        }
    }
}
