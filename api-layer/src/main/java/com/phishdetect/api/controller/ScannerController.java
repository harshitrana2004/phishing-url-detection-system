package com.phishdetect.api.controller;

import com.phishdetect.api.dto.ScanRequest;
import com.phishdetect.api.dto.ScanResponse;
import com.phishdetect.features.extractor.FeatureVectorBuilder;
import com.phishdetect.features.model.FeatureVector;
import com.phishdetect.ml.hybrid.EnsembleVoter;
import com.phishdetect.xai.report.ExplanationReportBuilder;
import com.phishdetect.xai.report.ExplanationReportBuilder.XaiReport;
import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/scan")
@CrossOrigin(origins = "*") // Allows the browser extension to POST
public class ScannerController {

    private static final Logger log = LoggerFactory.getLogger(ScannerController.class);

    private final FeatureVectorBuilder featureEngine;
    private final EnsembleVoter ensembleModel;
    private final ExplanationReportBuilder xaiBuilder;

    public ScannerController(
            FeatureVectorBuilder featureEngine, 
            EnsembleVoter ensembleModel, 
            ExplanationReportBuilder xaiBuilder) {
        this.featureEngine = featureEngine;
        this.ensembleModel = ensembleModel;
        this.xaiBuilder = xaiBuilder;
    }

    /**
     * Primary endpoint invoked by the user clicking "Scan" on the extension.
     */
    @PostMapping
    public ResponseEntity<ScanResponse> scanUrl(@Valid @RequestBody ScanRequest request) {
        long startTime = System.currentTimeMillis();
        String url = request.getUrl();
        log.info("Received scan request for URL: {}", url);

        try {
            // 1. Phase 2: Feature Extraction (Tokenization + Network Metadata)
            FeatureVector vector = featureEngine.build(url);

            // 2. Phase 3 & 6: Machine Learning Inference (Transformer + Weka RF + Threat Intel)
            EnsembleVoter.EnsembleResult result = ensembleModel.predict(url, vector);

            // 3. Phase 5: XAI Heatmap & LIME Interpretability
            // In a real flow, we'd grab the raw attention weights from the `result` or DJL context. 
            // Here we pass a mocked extraction array for the architectural stub.
            float[] simulatedAttention = new float[vector.getSequenceLength()]; 
            XaiReport report = xaiBuilder.buildReport(url, vector, simulatedAttention, result);

            long executionMs = System.currentTimeMillis() - startTime;
            log.info("Scan completed in {} ms. Verdict: {}", executionMs, report.isPhishing ? "PHISHING" : "LEGIT");

            return ResponseEntity.ok(new ScanResponse(url, report, executionMs));

        } catch (Exception e) {
            log.error("Fatal error during URL scanning", e);
            return ResponseEntity.internalServerError().build();
        }
    }
}
