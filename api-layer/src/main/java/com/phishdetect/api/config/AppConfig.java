package com.phishdetect.api.config;

import com.phishdetect.features.extractor.FeatureVectorBuilder;
import com.phishdetect.ml.hybrid.EnsembleVoter;
import com.phishdetect.ml.hybrid.RandomForestModule;
import com.phishdetect.ml.threatintel.ThreatIntelEnricher;
import com.phishdetect.ml.transformer.PhishingClassifier;
import com.phishdetect.xai.heatmap.HeatmapGenerator;
import com.phishdetect.xai.heatmap.HeatmapRenderer;
import com.phishdetect.xai.lime.LimeExplainer;
import com.phishdetect.xai.report.ExplanationReportBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Spring DI Configuration.
 * Instantiates the core modules from Phases 1-6 as Spring-managed singletons.
 *
 * Phase 8 — API Layer
 */
@Configuration
public class AppConfig {

    // --- Phase 2: Feature Engine ---
    @Bean
    public FeatureVectorBuilder featureVectorBuilder() {
        return new FeatureVectorBuilder();
    }

    // --- Phase 3 & 6: ML Core & Local Inference ---
    @Bean
    public PhishingClassifier phishingClassifier() {
        return new PhishingClassifier(); // In reality, we'd call initialize() with the path here
    }

    @Bean
    public RandomForestModule randomForestModule() {
        RandomForestModule rf = new RandomForestModule();
        try {
            rf.initialize(); // Stub init
        } catch (Exception e) {
            // Log warning
        }
        return rf;
    }

    @Bean
    public ThreatIntelEnricher threatIntelEnricher() {
        // Read API key from env/properties ideally
        return new ThreatIntelEnricher("YOUR_VIRUSTOTAL_API_KEY");
    }

    @Bean
    public EnsembleVoter ensembleVoter(
            PhishingClassifier transformer, 
            RandomForestModule rf, 
            ThreatIntelEnricher threatIntel) {
        return new EnsembleVoter(transformer, rf, threatIntel);
    }

    // --- Phase 5: Explainable AI ---
    @Bean
    public HeatmapGenerator heatmapGenerator() {
        return new HeatmapGenerator();
    }

    @Bean
    public HeatmapRenderer heatmapRenderer() {
        return new HeatmapRenderer();
    }

    @Bean
    public LimeExplainer limeExplainer() {
        return new LimeExplainer();
    }

    @Bean
    public ExplanationReportBuilder explanationReportBuilder(
            HeatmapGenerator generator,
            HeatmapRenderer renderer,
            LimeExplainer lime) {
        return new ExplanationReportBuilder(generator, renderer, lime);
    }
}
