package com.phishdetect.privacy.ondevice;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileNotFoundException;
import java.nio.file.Path;

/**
 * Ensures the ML model is strictly loaded from a secure local execution directory.
 * Prevents remote loading of unverified models to protect data locality.
 *
 * Phase 6 — Privacy-Preserving Inference
 */
public class LocalModelLoader {

    private static final Logger log = LoggerFactory.getLogger(LocalModelLoader.class);

    private final Path secureModelDirectory;

    public LocalModelLoader(Path secureModelDirectory) {
        this.secureModelDirectory = secureModelDirectory;
        
        File dir = secureModelDirectory.toFile();
        if (!dir.exists() && !dir.mkdirs()) {
            throw new IllegalStateException("Failed to initialize secure model directory: " + secureModelDirectory);
        }
    }

    /**
     * Resolves the secure path to the specified model file.
     * Ensures directory traversal attacks are mitigated.
     */
    public Path getSecureModelPath(String modelFileName) throws FileNotFoundException {
        // Prevent directory traversal attacks
        if (modelFileName.contains("..") || modelFileName.contains("/") || modelFileName.contains("\\")) {
            throw new IllegalArgumentException("Invalid model filename. Traversal not permitted: " + modelFileName);
        }

        File modelFile = new File(secureModelDirectory.toFile(), modelFileName);
        if (!modelFile.exists() || !modelFile.isFile()) {
            throw new FileNotFoundException("Model file not found in secure context: " + modelFile.getAbsolutePath());
        }

        log.info("Securely loaded local model artifact: {}", modelFile.getName());
        return modelFile.toPath();
    }
}
