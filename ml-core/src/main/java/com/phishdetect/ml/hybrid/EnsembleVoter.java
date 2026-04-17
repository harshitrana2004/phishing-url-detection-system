package com.phishdetect.ml.hybrid;

import ai.djl.translate.TranslateException;
import com.phishdetect.features.model.FeatureVector;
import com.phishdetect.ml.threatintel.ThreatIntelEnricher;
import com.phishdetect.ml.transformer.PhishingClassifier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Orchestrates the Hybrid ML predictions.
 * Combines scores from the Deep Learning Transformer (character/sequence level)
 * and the Weka Random Forest (metadata/network level) using a weighted average.
 * Finally applies Threat Intelligence as a hard override if applicable.
 *
 * Phase 3 — ML Core
 */
public class EnsembleVoter {
    
    private static final Logger log = LoggerFactory.getLogger(EnsembleVoter.class);
    
    private final PhishingClassifier transformer;
    private final RandomForestModule wekaModule;
    private final ThreatIntelEnricher threatIntel;
    
    // Weights for the soft voting ensemble
    private static final float TRANSFORMER_WEIGHT = 0.65f;
    private static final float METADATA_WEIGHT = 0.35f;

    public EnsembleVoter(PhishingClassifier transformer, RandomForestModule wekaModule, ThreatIntelEnricher threatIntel) {
        this.transformer = transformer;
        this.wekaModule = wekaModule;
        this.threatIntel = threatIntel;
    }

    /**
     * Executes the hybrid model inference.
     * @param url The original URL (needed for Threat Intel)
     * @param vector The extracted FeatureVector
     * @return Final phishing probability score [0.0, 1.0]
     */
    public EnsembleResult predict(String url, FeatureVector vector) {
        float transformerScore = 0.0f;
        float metadataScore = 0.0f;
        
        try {
            if (transformer != null) {
                transformerScore = transformer.predict(vector);
            }
        } catch (TranslateException e) {
            log.error("Transformer prediction failed", e);
        }

        if (wekaModule != null) {
            metadataScore = wekaModule.predictMetadata(vector);
        }

        // Apply weighted voting
        float finalScore = (transformerScore * TRANSFORMER_WEIGHT) + (metadataScore * METADATA_WEIGHT);
        boolean threatIntelFlagged = false;
        
        // Use Threat Intel only if the model is highly uncertain or marginally leaning legit
        // It's expensive, so don't call the API for obviously malicious URLs (score > 0.8)
        if (threatIntel != null && finalScore > 0.4f && finalScore < 0.8f) {
            threatIntelFlagged = threatIntel.checkDomainReputation(url);
            if (threatIntelFlagged) {
                log.info("Threat Intel Override applied for: {}", url);
                finalScore = 0.99f; 
            }
        }
        
        return new EnsembleResult(transformerScore, metadataScore, finalScore, threatIntelFlagged);
    }
    
    public static class EnsembleResult {
        public final float transformerScore;
        public final float metadataScore;
        public final float finalScore;
        public final boolean threatIntelFlagged;

        public EnsembleResult(float transformerScore, float metadataScore, float finalScore, boolean threatIntelFlagged) {
            this.transformerScore = transformerScore;
            this.metadataScore = metadataScore;
            this.finalScore = finalScore;
            this.threatIntelFlagged = threatIntelFlagged;
        }
        
        public boolean isPhishing() {
            return finalScore >= 0.5f;
        }
    }
}
