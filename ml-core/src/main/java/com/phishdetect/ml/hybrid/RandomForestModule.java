package com.phishdetect.ml.hybrid;

import com.phishdetect.features.model.FeatureVector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import weka.classifiers.trees.RandomForest;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instance;
import weka.core.Instances;

import java.util.ArrayList;

/**
 * Wraps a Weka Random Forest model to process numerical metadata features 
 * (lexical sizes, entropy, DNS/SSL flags) independently of the Transformer.
 *
 * Phase 3 — ML Core
 */
public class RandomForestModule {

    private static final Logger log = LoggerFactory.getLogger(RandomForestModule.class);
    
    private RandomForest rfSgd;
    private Instances datasetStructure;

    public RandomForestModule() {
        // Intentionally left blank. Model should be loaded via initialize().
    }

    /**
     * Initializes the Weka module (In a real scenario, this would load a saved .model file).
     */
    public void initialize() throws Exception {
        log.info("Initializing Weka Random Forest Hybrid Module...");
        this.rfSgd = new RandomForest(); // Mock initialization
        
        // Define Weka Dataset Schema mapping to FeatureVector.toMetadataArray()
        ArrayList<Attribute> attributes = new ArrayList<>();
        attributes.add(new Attribute("urlLength"));
        attributes.add(new Attribute("subdomainCount"));
        attributes.add(new Attribute("specialCharCount"));
        attributes.add(new Attribute("shannonEntropy"));
        attributes.add(new Attribute("isIpAddress"));
        attributes.add(new Attribute("hasSuspiciousTld"));
        attributes.add(new Attribute("domainAgeDays"));
        attributes.add(new Attribute("dnsTtl"));
        attributes.add(new Attribute("hasMxRecord"));
        attributes.add(new Attribute("sslValid"));
        attributes.add(new Attribute("sslDaysToExpiry"));
        
        // Class attribute (0.0 = Legit, 1.0 = Phishing)
        ArrayList<String> classValues = new ArrayList<>();
        classValues.add("Legit");
        classValues.add("Phishing");
        attributes.add(new Attribute("label_class", classValues));

        this.datasetStructure = new Instances("MetadataDataset", attributes, 0);
        this.datasetStructure.setClassIndex(datasetStructure.numAttributes() - 1);
        
        // Dummy build for stub functionality
        // this.rfSgd.buildClassifier(datasetStructure); 
        log.info("Weka Random Forest configured successfully.");
    }

    /**
     * Predicts the phishing probability based *only* on metadata features.
     */
    public float predictMetadata(FeatureVector vector) {
        if (rfSgd == null || datasetStructure == null) {
            log.warn("RandomForestModule is not initialized. Using stub evaluation.");
            return mockRuleBasedPrediction(vector);
        }

        try {
            float[] numericFeatures = vector.toMetadataArray();
            Instance instance = new DenseInstance(numericFeatures.length + 1); // +1 for class
            instance.setDataset(datasetStructure);
            
            for (int i = 0; i < numericFeatures.length; i++) {
                instance.setValue(i, numericFeatures[i]);
            }
            
            // For a mock return, we just return a base calculation to avoid Weka crashing on an unbuilt model.
            // In a real deployed app, it would be: 
            // double[] dist = rfSgd.distributionForInstance(instance);
            // return (float) dist[1];
            
            return mockRuleBasedPrediction(vector);
            
        } catch (Exception e) {
            log.error("Weka inference failed: {}", e.getMessage());
            return 0.5f; // Uncertainty fallback
        }
    }

    /**
     * Fallback mock logic for the stub so tests can pass without a pretrained Weka model on disk.
     */
    private float mockRuleBasedPrediction(FeatureVector vector) {
        float score = 0.0f;
        if (vector.isIpAddress()) score += 0.4f;
        if (vector.isHasSuspiciousTld()) score += 0.3f;
        if (!vector.isSslValid()) score += 0.2f;
        if (!vector.isHasMxRecord()) score += 0.2f;
        if (vector.getDomainAgeDays() < 30 && vector.getDomainAgeDays() >= 0) score += 0.2f;
        if (vector.getShannonEntropy() > 4.5) score += 0.1f;
        
        return Math.min(score, 1.0f);
    }
}
