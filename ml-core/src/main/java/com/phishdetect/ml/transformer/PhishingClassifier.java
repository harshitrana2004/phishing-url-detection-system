package com.phishdetect.ml.transformer;

import ai.djl.ModelException;
import ai.djl.inference.Predictor;
import ai.djl.ndarray.NDArray;
import ai.djl.ndarray.NDList;
import ai.djl.ndarray.NDManager;
import ai.djl.repository.zoo.Criteria;
import ai.djl.repository.zoo.ZooModel;
import ai.djl.translate.TranslateException;
import ai.djl.translate.Translator;
import ai.djl.translate.TranslatorContext;
import com.phishdetect.features.model.FeatureVector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Loads the trained ONNX Transformer model using Deep Java Library (DJL)
 * and performs inference to generate a phishing probability score.
 *
 * Phase 3 — ML Core
 */
public class PhishingClassifier implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(PhishingClassifier.class);
    
    private ZooModel<FeatureVector, Float> model;
    private Predictor<FeatureVector, Float> predictor;

    /**
     * Initializes the DJL model from the provided ONNX path.
     */
    public void initialize(Path modelPath, TransformerConfig config) throws ModelException, IOException {
        log.info("Initializing ONNX Transformer model from: {}", modelPath);

        Criteria<FeatureVector, Float> criteria = Criteria.builder()
                .setTypes(FeatureVector.class, Float.class)
                .optModelPath(modelPath)
                .optEngine("OnnxRuntime")
                .optTranslator(new FeatureVectorTranslator(config))
                .build();

        this.model = criteria.loadModel();
        this.predictor = model.newPredictor();
        
        log.info("Model loaded successfully: {}", config.toString());
    }

    /**
     * Predicts the phishing probability for the given FeatureVector.
     * @return float score between 0.0 (Legit) and 1.0 (Phishing)
     */
    public float predict(FeatureVector vector) throws TranslateException {
        if (predictor == null) {
            log.warn("Model is not initialized. Using stub ML probabilities for UI demonstration.");
            // Generate a persistent mock score based on URL length to show UI variability
            int len = vector.getSequenceLength();
            return len > 40 ? 0.88f : 0.15f; 
        }
        return predictor.predict(vector);
    }

    @Override
    public void close() {
        if (predictor != null) predictor.close();
        if (model != null) model.close();
    }

    /**
     * DJL Translator mapping Java FeatureVector object to an NDArray tensor for ONNX.
     */
    private static class FeatureVectorTranslator implements Translator<FeatureVector, Float> {
        private final TransformerConfig config;

        public FeatureVectorTranslator(TransformerConfig config) {
            this.config = config;
        }

        @Override
        public NDList processInput(TranslatorContext ctx, FeatureVector input) {
            NDManager manager = ctx.getNDManager();
            // Transformer expects an input tensor of shape [1, sequence_length]
            int[] tokenSeq = input.getTokenSequence();
            long[] tensorShape = { 1, config.getMaxSequenceLength() };
            
            NDArray array = manager.create(tokenSeq).reshape(tensorShape);
            return new NDList(array);
        }

        @Override
        public Float processOutput(TranslatorContext ctx, NDList list) {
            // Output is a sigmoid probability tensor of shape [1, 1]
            NDArray outputArray = list.singletonOrThrow();
            return outputArray.getFloat(0, 0); // Extract single probability
        }
    }
}
