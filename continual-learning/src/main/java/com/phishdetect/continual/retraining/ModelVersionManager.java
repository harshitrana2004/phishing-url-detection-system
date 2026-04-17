package com.phishdetect.continual.retraining;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.atomic.AtomicReference;

/**
 * Manages the active model version (A/B swap functionality).
 * Ensures that live inference requests seamlessly transition to the new 
 * weights once the IncrementalRetrainer completes a job.
 *
 * Phase 4 — Continual Learning
 */
public class ModelVersionManager {

    private static final Logger log = LoggerFactory.getLogger(ModelVersionManager.class);

    private final AtomicReference<String> activeModelPath;

    public ModelVersionManager(String initialModelPath) {
        this.activeModelPath = new AtomicReference<>(initialModelPath);
    }

    public String getActiveModelPath() {
        return activeModelPath.get();
    }

    /**
     * Swaps the active pointer to the newly trained model file.
     * Future inference calls will pick up the new model instance.
     * 
     * @param newModelPath path to the new .onnx model
     */
    public void promoteNewVersion(String newModelPath) {
        String oldVersion = activeModelPath.getAndSet(newModelPath);
        log.info("Model Registry promoted new version: {} (Retired: {})", newModelPath, oldVersion);
        
        // In a real application, you might emit a Spring Event here so the PhishingClassifier 
        // can call close() on the old DJL predictor and initialize() on the new path.
    }
}
