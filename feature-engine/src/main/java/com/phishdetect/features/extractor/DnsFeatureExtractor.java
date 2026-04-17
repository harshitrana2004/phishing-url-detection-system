package com.phishdetect.features.extractor;

import com.phishdetect.common.util.UrlParser;
import com.phishdetect.features.cache.DnsCacheService;
import com.phishdetect.features.model.FeatureVector;
import org.xbill.DNS.Lookup;
import org.xbill.DNS.Type;
import org.xbill.DNS.Record;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import java.util.Optional;

/**
 * Extracts DNS features (TTL, MX records) for the given URL.
 * 
 * Phase 2 — Feature Engine
 */
public class DnsFeatureExtractor {
    
    private static final Logger log = LoggerFactory.getLogger(DnsFeatureExtractor.class);
    private final DnsCacheService cacheService;

    public DnsFeatureExtractor(DnsCacheService cacheService) {
        this.cacheService = cacheService;
    }

    public void extractDnsFeatures(String url, FeatureVector vector) {
        Optional<String> hostOpt = UrlParser.extractHost(url);
        if (hostOpt.isEmpty()) {
            vector.setDnsTtl(0);
            vector.setHasMxRecord(false);
            return;
        }
        
        String domain = hostOpt.get();
        // Skip IP addresses
        if (UrlParser.hasIpAddress("http://" + domain)) {
            vector.setDnsTtl(0);
            vector.setHasMxRecord(false);
            return;
        }

        // Check Cache
        Optional<DnsCacheService.DnsResult> cachedResult = cacheService.get(domain);
        if (cachedResult.isPresent()) {
            vector.setDnsTtl(cachedResult.get().minTtl);
            vector.setHasMxRecord(cachedResult.get().hasMxRecord);
            return;
        }

        // Perform lookups if not in cache
        int minTtl = fetchTtl(domain);
        boolean hasMx = fetchMx(domain);
        
        cacheService.put(domain, new DnsCacheService.DnsResult(minTtl, hasMx));
        vector.setDnsTtl(minTtl);
        vector.setHasMxRecord(hasMx);
    }

    private int fetchTtl(String domain) {
        try {
            Record[] records = new Lookup(domain, Type.A).run();
            if (records != null && records.length > 0) {
                long minTtl = records[0].getTTL();
                for (Record r : records) {
                    if (r.getTTL() < minTtl) {
                        minTtl = r.getTTL();
                    }
                }
                return (int) minTtl;
            }
        } catch (Exception e) {
            log.debug("A Record lookup failed for domain {}: {}", domain, e.getMessage());
        }
        return 0; // Default if not found or error
    }

    private boolean fetchMx(String domain) {
        try {
            Record[] records = new Lookup(domain, Type.MX).run();
            return records != null && records.length > 0;
        } catch (Exception e) {
            log.debug("MX lookup failed for domain {}: {}", domain, e.getMessage());
            return false;
        }
    }
}
