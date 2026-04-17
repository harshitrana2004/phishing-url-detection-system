package com.phishdetect.features.extractor;

import com.phishdetect.common.util.UrlParser;
import com.phishdetect.features.model.FeatureVector;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Extracts lexical attributes from the URL (length, entropy, subdomains, etc.).
 * 
 * Phase 2 — Feature Engine
 */
public class LexicalFeatureExtractor {

    private static final String[] SUSPICIOUS_TLDS = { "xyz", "top", "pw", "cc", "club", "online", "stream", "site" };

    public void extractLexicalFeatures(String url, FeatureVector vector) {
        vector.setUrlLength(UrlParser.safeLength(url));
        vector.setIpAddress(UrlParser.hasIpAddress(url));
        vector.setSpecialCharCount(UrlParser.countSpecialChars(url));
        
        Optional<String> hostOpt = UrlParser.extractHost(url);
        if (hostOpt.isPresent()) {
            String host = hostOpt.get();
            vector.setSubdomainCount(UrlParser.countSubdomains(host));
            String tld = UrlParser.extractTld(host).toLowerCase();
            vector.setHasSuspiciousTld(isSuspiciousTld(tld));
        } else {
            vector.setSubdomainCount(0);
            vector.setHasSuspiciousTld(false);
        }

        vector.setShannonEntropy(calculateEntropy(url));
    }

    private boolean isSuspiciousTld(String tld) {
        for (String stld : SUSPICIOUS_TLDS) {
            if (stld.equals(tld)) return true;
        }
        return false;
    }

    private double calculateEntropy(String s) {
        if (s == null || s.isEmpty()) return 0.0;
        Map<Character, Integer> counts = new HashMap<>();
        for (char c : s.toCharArray()) {
            counts.put(c, counts.getOrDefault(c, 0) + 1);
        }
        double entropy = 0.0;
        int len = s.length();
        for (int count : counts.values()) {
            double p = (double) count / len;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }
}
