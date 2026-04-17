package com.phishdetect.privacy.ondevice;

import ai.onnxruntime.OnnxTensor;
import ai.onnxruntime.OrtEnvironment;
import ai.onnxruntime.OrtException;
import ai.onnxruntime.OrtSession;
import com.phishdetect.features.model.FeatureVector;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.nio.IntBuffer;
import java.util.Collections;
import java.util.Map;

/**
 * Executes the ONNX model locally using the Microsoft ONNX Runtime C++ binaries
 * directly mapped via JNI. This bypasses the need for sending data to an external 
 * Python/REST API, guaranteeing that user URLs never leave the execution context.
 *
 * Phase 6 — Privacy-Preserving Inference
 */
public class OnnxLocalInferenceEngine implements AutoCloseable {

    private static final Logger log = LoggerFactory.getLogger(OnnxLocalInferenceEngine.class);
    
    private final OrtEnvironment environment;
    private OrtSession session;

    public OnnxLocalInferenceEngine() {
        // Initialize the ONNX Runtime Environment (singleton per process usually)
        this.environment = OrtEnvironment.getEnvironment();
    }

    /**
     * Loads the model into memory.
     */
    public void loadModel(Path secureModelPath) throws OrtException {
        if (session != null) {
            session.close();
        }
        
        OrtSession.SessionOptions options = new OrtSession.SessionOptions();
        options.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.BASIC_OPT);
        // Force CPU execution to guarantee local constraints; GPU requires CUDA setup
        
        this.session = environment.createSession(secureModelPath.toString(), options);
        log.info("ONNX Runtime initialized locally for secure inference.");
    }

    /**
     * Executes inference entirely locally.
     * @return Float array of logit scores
     */
    public float[] executeLocalInference(FeatureVector featureVector) throws OrtException {
        if (session == null) throw new IllegalStateException("Local ONNX session uninitialized");

        int seqLen = featureVector.getSequenceLength();
        long[] shape = {1, seqLen}; // Batch Size = 1
        int[] tensorData = featureVector.getTokenSequence();
        
        // Trim sequence to valid length
        int[] validData = new int[seqLen];
        System.arraycopy(tensorData, 0, validData, 0, seqLen);

        // Convert Java array to ONNX Tensor format securely in memory via JNI
        try (OnnxTensor inputTensor = OnnxTensor.createTensor(environment, IntBuffer.wrap(validData), shape)) {
            // Assume the model's input node is named "input_ids"
            Map<String, OnnxTensor> inputs = Collections.singletonMap("input_ids", inputTensor);
            
            try (OrtSession.Result result = session.run(inputs)) {
                // Extract float probabilities from the first output node
                float[][] outputs = (float[][]) result.get(0).getValue();
                return outputs[0];
            }
        }
    }

    @Override
    public void close() {
        try {
            if (session != null) session.close();
            if (environment != null) environment.close();
        } catch (OrtException e) {
            log.error("Failed to close ONNX environment securely", e);
        }
    }
}
