package com.phishdetect.xai.heatmap;

import ai.djl.ndarray.NDArray;
import ai.djl.ndarray.NDManager;
import com.phishdetect.features.model.FeatureVector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Extracts the self-attention weights from the Transformer inference graph.
 * 
 * In a fully realized ONNX deployment, the attention weights tensor must
 * be exposed as an output node in the model graph. This extractor reads
 * that tensor and averages the weights across attention heads.
 *
 * Phase 5 — Explainability
 */
public class TokenAttentionExtractor {

    private static final Logger log = LoggerFactory.getLogger(TokenAttentionExtractor.class);

    /**
     * Extracts and averages attention weights for each character token.
     * 
     * @param attentionTensor The raw NDArray from DJL representing attention matrices
     *                        Expected shape: [batch_size, num_heads, seq_len, seq_len]
     * @param validSequenceLength The actual length of the URL before padding
     * @return A flattened array of impact weights corresponding to each character
     */
    public float[] extractAveragedAttention(NDArray attentionTensor, int validSequenceLength) {
        if (attentionTensor == null) {
            log.warn("Attention tensor is null. Cannot extract heatmap weights.");
            return generateMockWeights(validSequenceLength); // Fallback for stub
        }

        try {
            // 1. Average across all attention heads (dim 1)
            NDArray meanHeads = attentionTensor.mean(new int[]{1});
            
            // 2. We want the attention the [CLS] token (or the final pooling layer) 
            // pays to all other tokens. Assuming [CLS] is at index 0 and 
            // shape is now [batch_size, seq_len, seq_len].
            NDArray clsAttention = meanHeads.get("0, 0, :"); 
            
            float[] rawWeights = clsAttention.toFloatArray();
            float[] validWeights = new float[validSequenceLength];
            
            System.arraycopy(rawWeights, 0, validWeights, 0, Math.min(rawWeights.length, validSequenceLength));
            
            return normalize(validWeights);
        } catch (Exception e) {
            log.error("Failed to parse attention tensor", e);
            return generateMockWeights(validSequenceLength);
        }
    }

    /**
     * Normalizes weights to [0.0, 1.0] range using Min-Max scaling.
     */
    private float[] normalize(float[] weights) {
        if (weights.length == 0) return weights;
        
        float min = Float.MAX_VALUE;
        float max = Float.MIN_VALUE;
        for (float w : weights) {
            if (w < min) min = w;
            if (w > max) max = w;
        }
        
        float range = max - min;
        if (range == 0) range = 1.0f; // Prevent division by zero
        
        for (int i = 0; i < weights.length; i++) {
            weights[i] = (weights[i] - min) / range;
        }
        return weights;
    }

    /**
     * Stub method to generate simulated attention weights for testing
     * the XAI UI without needing a fully trained ONNX model on disk.
     */
    private float[] generateMockWeights(int length) {
        float[] mock = new float[length];
        for (int i = 0; i < length; i++) {
            // Random baseline noise
            mock[i] = (float) (Math.random() * 0.2);
        }
        return mock;
    }
}
