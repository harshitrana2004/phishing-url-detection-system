package com.phishdetect.evaluation.metrics;

/**
 * Calculates standard Machine Learning metrics across a test set eval run.
 *
 * Phase 7 — Evaluation
 */
public class ClassificationMetrics {

    private int truePositives = 0;   // Phishing correctly identified
    private int falsePositives = 0;  // Legit incorrectly identified as Phishing
    private int trueNegatives = 0;   // Legit correctly identified
    private int falseNegatives = 0;  // Phishing incorrectly identified as Legit

    public void recordPrediction(boolean isActuallyPhishing, boolean predictedPhishing) {
        if (isActuallyPhishing && predictedPhishing) truePositives++;
        else if (!isActuallyPhishing && predictedPhishing) falsePositives++;
        else if (!isActuallyPhishing && !predictedPhishing) trueNegatives++;
        else falseNegatives++;
    }

    public double getPrecision() {
        if (truePositives + falsePositives == 0) return 0.0;
        return (double) truePositives / (truePositives + falsePositives);
    }

    public double getRecall() {
        if (truePositives + falseNegatives == 0) return 0.0;
        return (double) truePositives / (truePositives + falseNegatives);
    }

    public double getF1Score() {
        double p = getPrecision();
        double r = getRecall();
        if (p + r == 0) return 0.0;
        return 2 * (p * r) / (p + r);
    }

    public double getAccuracy() {
        int total = truePositives + falsePositives + trueNegatives + falseNegatives;
        if (total == 0) return 0.0;
        return (double) (truePositives + trueNegatives) / total;
    }

    @Override
    public String toString() {
        return String.format(
            "Metrics [Accuracy=%.4f, Precision=%.4f, Recall=%.4f, F1=%.4f] (TP=%d, FP=%d, TN=%d, FN=%d)",
            getAccuracy(), getPrecision(), getRecall(), getF1Score(),
            truePositives, falsePositives, trueNegatives, falseNegatives
        );
    }
}
