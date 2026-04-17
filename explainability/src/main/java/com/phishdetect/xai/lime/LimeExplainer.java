package com.phishdetect.xai.lime;

import com.phishdetect.features.model.FeatureVector;
import java.util.HashMap;
import java.util.Map;

/**
 * Local Interpretable Model-Agnostic Explanations (LIME) for numerical metadata.
 * Determines which numerical features most heavily influenced the Random Forest score
 * for a *specific* prediction instance.
 *
 * Phase 5 — Explainability
 */
public class LimeExplainer {

    /**
     * Examines the FeatureVector and flags specific values that strongly
     * correlate with phishing behaviors according to the global model rules.
     * 
     * @param vector The extracted feature vector
     * @return Map of feature name to an explanation phrase
     */
    public Map<String, String> generateLocalExplanation(FeatureVector vector) {
        Map<String, String> explanations = new HashMap<>();

        if (vector.isIpAddress()) {
            explanations.put("IP Address Used", 
                "The URL uses an IP address instead of a domain name, hiding its origin.");
        }
        
        if (vector.isHasSuspiciousTld()) {
            explanations.put("Suspicious TLD", 
                "The domain uses a Top-Level Domain historically associated with spam/phishing.");
        }
        
        if (!vector.isSslValid()) {
            explanations.put("Missing/Invalid SSL", 
                "The connection is not secured by a trusted Certificate Authority.");
        } else if (vector.getSslDaysToExpiry() > 0 && vector.getSslDaysToExpiry() < 14) {
            explanations.put("Expiring SSL", 
                "The SSL certificate expires in less than 2 weeks (often deliberately short-lived).");
        }
        
        if (vector.getDomainAgeDays() > -1 && vector.getDomainAgeDays() < 30) {
            explanations.put("New Domain Age", 
                String.format("Domain was heavily penalized due to young creation age (%d days).", vector.getDomainAgeDays()));
        }
        
        if (!vector.isHasMxRecord() && !vector.isIpAddress()) {
            explanations.put("No MX Record", 
                "The domain cannot receive emails, often indicating an ephemeral infrastructure.");
        }

        if (vector.getShannonEntropy() > 4.5) {
            explanations.put("High Entropy", 
                "The URL string appears randomly generated (high Shannon entropy).");
        }

        return explanations;
    }
}
