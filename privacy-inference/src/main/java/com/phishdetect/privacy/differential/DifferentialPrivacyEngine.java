package com.phishdetect.privacy.differential;

import com.phishdetect.common.constants.PhishDetectConstants;
import java.util.Random;

/**
 * Implements Differential Privacy (DP) via the Laplace Mechanism.
 * In a phishing system, telemetry data (like feature frequencies) must be sent
 * back to the server for continual learning WITHOUT exposing individual browsing habits.
 * 
 * By adding calibrated noise to the aggregated metrics before transmission,
 * we guarantee $\epsilon$-differential privacy.
 *
 * Phase 6 — Privacy-Preserving Inference
 */
public class DifferentialPrivacyEngine {

    private final Random random;
    private final double epsilon;
    private final double sensitivity;

    /**
     * @param epsilon The privacy budget parameter. Smaller = more privacy, more noise.
     * @param sensitivity The maximum change a single user's data can cause to the output.
     */
    public DifferentialPrivacyEngine(double epsilon, double sensitivity) {
        this.random = new Random();
        this.epsilon = epsilon > 0 ? epsilon : PhishDetectConstants.DP_EPSILON;
        this.sensitivity = sensitivity > 0 ? sensitivity : 1.0;
    }

    /**
     * Injects Laplace noise into a numerical query result to guarantee DP.
     */
    public double injectLaplaceNoise(double trueValue) {
        // Laplace distribution parameter (scale) `b` = sensitivity / epsilon
        double b = sensitivity / epsilon;

        // Generate Laplace noise using Inverse Transform Sampling
        // u is uniformly distributed between -0.5 and 0.5
        double u = random.nextDouble() - 0.5;
        double noise = -b * Math.signum(u) * Math.log(1 - 2 * Math.abs(u));

        return trueValue + noise;
    }

    /**
     * Injects noise and rounds to nearest integer for counts/frequencies.
     */
    public int injectLaplaceNoiseToInt(int trueValue) {
        return (int) Math.round(injectLaplaceNoise(trueValue));
    }
}
