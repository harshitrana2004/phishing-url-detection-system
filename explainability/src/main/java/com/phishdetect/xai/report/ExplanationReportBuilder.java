package com.phishdetect.xai.report;

import com.phishdetect.features.model.FeatureVector;
import com.phishdetect.ml.hybrid.EnsembleVoter;
import com.phishdetect.xai.heatmap.HeatmapGenerator;
import com.phishdetect.xai.heatmap.HeatmapRenderer;
import com.phishdetect.xai.lime.LimeExplainer;

import java.util.List;
import java.util.Map;

/**
 * Builds the final Human-Readable XAI Report.
 * Combines:
 * 1. Final Ensemble Score
 * 2. Visual Token Heatmap Spans (JSON format)
 * 3. LIME natural language feature explanations
 * 4. Threat Intel hard overrides
 *
 * Phase 5 — Explainability
 */
public class ExplanationReportBuilder {

    private final HeatmapGenerator heatmapGenerator;
    private final HeatmapRenderer heatmapRenderer;
    private final LimeExplainer limeExplainer;

    public ExplanationReportBuilder(
            HeatmapGenerator heatmapGenerator,
            HeatmapRenderer heatmapRenderer,
            LimeExplainer limeExplainer) {
        this.heatmapGenerator = heatmapGenerator;
        this.heatmapRenderer = heatmapRenderer;
        this.limeExplainer = limeExplainer;
    }

    /**
     * Composes the full explanation report.
     * 
     * @param originalUrl The raw URL
     * @param vector The extracted FeatureVector
     * @param attentionWeights The attention array extracted via TokenAttentionExtractor
     * @param result The final voting block output from the ensemble
     * @return XaiReport DTO 
     */
    public XaiReport buildReport(
            String originalUrl,
            FeatureVector vector,
            float[] attentionWeights,
            EnsembleVoter.EnsembleResult result) {

        // 1. Generate Heatmap Spans (Visual Extractor)
        List<HeatmapGenerator.HeatmapSpan> spans = heatmapGenerator.generateSpans(originalUrl, attentionWeights);
        String heatmapJson = heatmapRenderer.renderJson(spans);

        // 2. Generate LIME explanations (Metadata Extractor)
        Map<String, String> localExplanations = limeExplainer.generateLocalExplanation(vector);

        return new XaiReport(
                result.finalScore,
                result.isPhishing(),
                result.threatIntelFlagged,
                heatmapJson,
                localExplanations
        );
    }

    /**
     * DTO for returning over the REST API in Phase 8.
     */
    public static class XaiReport {
        public final float finalScore;
        public final boolean isPhishing;
        public final boolean threatIntelFlagged;
        public final String transformerHeatmapJson;
        public final Map<String, String> metadataExplanations;

        public XaiReport(float finalScore, boolean isPhishing, boolean threatIntelFlagged, 
                         String transformerHeatmapJson, Map<String, String> metadataExplanations) {
            this.finalScore = finalScore;
            this.isPhishing = isPhishing;
            this.threatIntelFlagged = threatIntelFlagged;
            this.transformerHeatmapJson = transformerHeatmapJson;
            this.metadataExplanations = metadataExplanations;
        }
    }
}
