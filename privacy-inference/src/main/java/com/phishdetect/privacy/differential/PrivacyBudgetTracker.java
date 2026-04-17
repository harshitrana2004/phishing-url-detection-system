package com.phishdetect.privacy.differential;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Tracks the cumulative Epsilon privacy budget depletion for a user session.
 * Differential Privacy guarantees degrade if multiple queries are made
 * against the same underlying individual's data (composition theorem).
 *
 * Phase 6 — Privacy-Preserving Inference
 */
public class PrivacyBudgetTracker {

    private static final Logger log = LoggerFactory.getLogger(PrivacyBudgetTracker.class);
    
    // Absolute maximum privacy budget allowed to be spent per session
    private final double maxEpsilonBudget;
    
    // Total budget consumed so far
    private double consumedEpsilon;

    public PrivacyBudgetTracker(double maxEpsilonBudget) {
        this.maxEpsilonBudget = maxEpsilonBudget;
        this.consumedEpsilon = 0.0;
    }

    /**
     * Attempts to consume a certain amount of epsilon budget for a query via the composition theorem.
     * @param queryEpsilon Cost of the current query
     * @return true if budget allows, false if privacy guarantees would be broken.
     */
    public synchronized boolean requestBudget(double queryEpsilon) {
        if (consumedEpsilon + queryEpsilon > maxEpsilonBudget) {
            log.warn("Privacy Budget Exhausted! Cannot safely extract telemetry. " +
                     "Consumed: {}, Requested: {}, Max: {}", consumedEpsilon, queryEpsilon, maxEpsilonBudget);
            return false;
        }
        
        consumedEpsilon += queryEpsilon;
        log.debug("Consumed {} Epsilon. Remaining Budget: {}", 
                  queryEpsilon, (maxEpsilonBudget - consumedEpsilon));
        return true;
    }
}
