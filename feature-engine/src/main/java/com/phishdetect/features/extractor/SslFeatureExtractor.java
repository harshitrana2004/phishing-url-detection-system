package com.phishdetect.features.extractor;

import com.phishdetect.common.util.UrlParser;
import com.phishdetect.features.cache.SslCacheService;
import com.phishdetect.features.model.FeatureVector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.HttpsURLConnection;
import java.net.URL;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Optional;

/**
 * Extracts SSL features (Validity, Days to Expiry) for the given URL.
 * 
 * Phase 2 — Feature Engine
 */
public class SslFeatureExtractor {

    private static final Logger log = LoggerFactory.getLogger(SslFeatureExtractor.class);
    private final SslCacheService cacheService;

    public SslFeatureExtractor(SslCacheService cacheService) {
        this.cacheService = cacheService;
    }

    public void extractSslFeatures(String urlStr, FeatureVector vector) {
        if (!urlStr.startsWith("https://")) {
            vector.setSslValid(false);
            vector.setSslDaysToExpiry(0);
            return;
        }

        Optional<String> hostOpt = UrlParser.extractHost(urlStr);
        if (hostOpt.isEmpty()) {
            vector.setSslValid(false);
            vector.setSslDaysToExpiry(0);
            return;
        }

        String domain = hostOpt.get();

        Optional<SslCacheService.SslResult> cachedResult = cacheService.get(domain);
        if (cachedResult.isPresent()) {
            vector.setSslValid(cachedResult.get().isValid);
            vector.setSslDaysToExpiry(cachedResult.get().daysToExpiry);
            return;
        }

        SslCacheService.SslResult result = fetchSslDetails(domain);
        cacheService.put(domain, result);
        
        vector.setSslValid(result.isValid);
        vector.setSslDaysToExpiry(result.daysToExpiry);
    }

    private SslCacheService.SslResult fetchSslDetails(String domain) {
        try {
            URL url = new URL("https://" + domain);
            HttpsURLConnection conn = (HttpsURLConnection) url.openConnection();
            conn.setConnectTimeout(3000);
            conn.setReadTimeout(3000);
            conn.connect();

            Certificate[] certs = conn.getServerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate cert = (X509Certificate) certs[0];
                cert.checkValidity(); // Throws exception if expired or not yet valid
                
                Instant expiry = cert.getNotAfter().toInstant();
                int daysToExpiry = (int) ChronoUnit.DAYS.between(Instant.now(), expiry);
                return new SslCacheService.SslResult(true, Math.max(daysToExpiry, 0));
            }
        } catch (Exception e) {
            log.debug("SSL check failed for domain {}: {}", domain, e.getMessage());
        }
        return new SslCacheService.SslResult(false, 0);
    }
}
