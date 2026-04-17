package com.phishdetect.privacy.differential;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Audit logger that guarantees local values sent back to the cloud 
 * for Continual Learning (Phase 4) are anonymized via Differential Privacy.
 *
 * Phase 6 — Privacy-Preserving Inference
 */
public class AnonymizedLogger {

    private static final Logger log = LoggerFactory.getLogger(AnonymizedLogger.class);
    
    private final DifferentialPrivacyEngine dpEngine;
    private final PrivacyBudgetTracker budgetTracker;

    public AnonymizedLogger(DifferentialPrivacyEngine dpEngine, PrivacyBudgetTracker budgetTracker) {
        this.dpEngine = dpEngine;
        this.budgetTracker = budgetTracker;
    }

    /**
     * Safely logs telemetry data. For example, if we want to report 
     * exactly how many suspicious domains a user visited.
     */
    public void logPhishingFrequency(int realCount) {
        double queryCost = 0.5; // Cost of this query
        
        if (budgetTracker.requestBudget(queryCost)) {
            // Apply noise to protect the exact number of sites visited by the user
            int noisyCount = dpEngine.injectLaplaceNoiseToInt(realCount);
            
            // Cannot logically visit negative sites
            noisyCount = Math.max(0, noisyCount);
            
            log.info("DP-TELEMETRY: Phishing Frequency = {}", noisyCount);
            // Submit noisyCount to central aggregator...
        }
    }
}
