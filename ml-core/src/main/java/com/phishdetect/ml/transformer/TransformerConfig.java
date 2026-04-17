package com.phishdetect.ml.transformer;

import com.phishdetect.common.constants.PhishDetectConstants;

/**
 * Configuration for the self-attention Transformer model.
 * Holds hyperparameter constraints required when loading the ONNX diagram.
 *
 * Phase 3 — ML Core
 */
public class TransformerConfig {
    
    private final int maxSequenceLength;
    private final int vocabSize;
    private final int dModel;
    private final int numHeads;
    private final int numLayers;
    private final double classificationThreshold;

    public TransformerConfig() {
        this.maxSequenceLength = PhishDetectConstants.MAX_TOKEN_SEQUENCE;
        this.vocabSize = PhishDetectConstants.VOCAB_SIZE;
        this.dModel = PhishDetectConstants.TRANSFORMER_D_MODEL;
        this.numHeads = PhishDetectConstants.TRANSFORMER_NUM_HEADS;
        this.numLayers = PhishDetectConstants.TRANSFORMER_NUM_LAYERS;
        this.classificationThreshold = PhishDetectConstants.CLASSIFICATION_THRESHOLD;
    }

    public int getMaxSequenceLength() { return maxSequenceLength; }
    public int getVocabSize() { return vocabSize; }
    public int getDModel() { return dModel; }
    public int getNumHeads() { return numHeads; }
    public int getNumLayers() { return numLayers; }
    public double getClassificationThreshold() { return classificationThreshold; }

    @Override
    public String toString() {
        return String.format("TransformerConfig[seqLen=%d, vocab=%d, dModel=%d, heads=%d, layers=%d]",
                maxSequenceLength, vocabSize, dModel, numHeads, numLayers);
    }
}
