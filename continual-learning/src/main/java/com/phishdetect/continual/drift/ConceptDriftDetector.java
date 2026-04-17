package com.phishdetect.continual.drift;

import com.phishdetect.common.constants.PhishDetectConstants;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Implements a lightweight Concept Drift Detection algorithm inspired by
 * Early Drift Detection Method (EDDM).
 * It monitors the error rate (false positives / false negatives) over time.
 * If the error rate increases significantly beyond the statistical baseline,
 * it triggers a drift warning or a full drift alert requiring retraining.
 *
 * Phase 4 — Continual Learning
 */
public class ConceptDriftDetector {

    private static final Logger log = LoggerFactory.getLogger(ConceptDriftDetector.class);

    private int totalInstances;
    private int errorCount;
    
    private double pMin; // Minimum error rate seen so far
    private double sMin; // Minimum standard deviation seen so far
    
    public enum DriftStatus {
        STABLE,
        WARNING, // Error rate rising; start collecting more buffer data
        DRIFT    // Error rate exceeded boundary; trigger retraining
    }

    public ConceptDriftDetector() {
        reset();
    }

    /**
     * Updates the detector with a new ground truth observation.
     * @param isCorrect True if the model's prediction matched the verified label
     * @return Current drift status
     */
    public synchronized DriftStatus addObservation(boolean isCorrect) {
        totalInstances++;
        if (!isCorrect) {
            errorCount++;
        }

        // We need an initial warmup window before calculating drift
        if (totalInstances < 100) {
            return DriftStatus.STABLE;
        }

        // Current error rate (p) and standard deviation for binomial distribution (s)
        double pCurrent = (double) errorCount / totalInstances;
        double sCurrent = Math.sqrt((pCurrent * (1 - pCurrent)) / totalInstances);

        // Track minimums indicating peak model performance
        if (totalInstances == 100 || (pCurrent + sCurrent < pMin + sMin)) {
            pMin = pCurrent;
            sMin = sCurrent;
        }

        // EDDM Thresholds evaluation
        // Usually WARNING = 0.95, DRIFT = 0.90 for EDDM on distance between errors.
        // Here we use DDM-style probability bounds for simplicity.
        double warningLevel = pMin + 2 * sMin;
        double driftLevel = pMin + 3 * sMin;

        if (pCurrent + sCurrent > driftLevel) {
            log.warn("🚨 CONCEPT DRIFT DETECTED: Error rate {} exceeds threshold {}", pCurrent, driftLevel);
            return DriftStatus.DRIFT;
        } else if (pCurrent + sCurrent > warningLevel) {
            log.debug("⚠️ Drift Warning region entered: Error rate {}", pCurrent);
            return DriftStatus.WARNING;
        }

        return DriftStatus.STABLE;
    }

    /**
     * Resets the detector baseline. Called automatically after the model is retrained.
     */
    public synchronized void reset() {
        this.totalInstances = 0;
        this.errorCount = 0;
        this.pMin = Double.MAX_VALUE;
        this.sMin = Double.MAX_VALUE;
        log.info("Concept Drift Detector reset to baseline.");
    }

    public double getCurrentErrorRate() {
        return totalInstances == 0 ? 0.0 : (double) errorCount / totalInstances;
    }
}
