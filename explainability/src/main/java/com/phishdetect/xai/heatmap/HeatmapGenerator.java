package com.phishdetect.xai.heatmap;

import java.util.ArrayList;
import java.util.List;

/**
 * Maps the extracted attention weights backwards to the original URL string
 * to create highlight spans. Combines highly adjacent weighted characters
 * into readable token substrings.
 *
 * Phase 5 — Explainability
 */
public class HeatmapGenerator {

    /**
     * Threshold for considering a character "suspicious".
     * Any character with an attention weight above this will be highlighted.
     */
    private static final float ATTENTION_THRESHOLD = 0.65f;

    public List<HeatmapSpan> generateSpans(String originalUrl, float[] attentionWeights) {
        List<HeatmapSpan> spans = new ArrayList<>();
        
        if (originalUrl == null || attentionWeights == null) return spans;
        
        int length = Math.min(originalUrl.length(), attentionWeights.length);
        
        StringBuilder currentText = new StringBuilder();
        boolean inHighlight = false;
        float currentPeakWeight = 0.0f;
        int startIndex = 0;

        for (int i = 0; i < length; i++) {
            char c = originalUrl.charAt(i);
            float weight = attentionWeights[i];
            boolean isSuspicious = weight >= ATTENTION_THRESHOLD;

            if (isSuspicious != inHighlight) {
                // State change, flush the previous span
                if (currentText.length() > 0) {
                    spans.add(new HeatmapSpan(
                            currentText.toString(), 
                            startIndex, 
                            i - 1, 
                            inHighlight ? currentPeakWeight : 0.0f, 
                            inHighlight
                    ));
                }
                // Start tracking new state
                currentText = new StringBuilder();
                currentText.append(c);
                startIndex = i;
                inHighlight = isSuspicious;
                currentPeakWeight = weight;
            } else {
                // Continuation of current state
                currentText.append(c);
                if (isSuspicious && weight > currentPeakWeight) {
                    currentPeakWeight = weight; // Track maximum weight within the span
                }
            }
        }

        // Flush remainder
        if (currentText.length() > 0) {
            spans.add(new HeatmapSpan(
                    currentText.toString(), 
                    startIndex, 
                    length - 1, 
                    inHighlight ? currentPeakWeight : 0.0f, 
                    inHighlight
            ));
        }

        return spans;
    }

    /**
     * DTO representing a highlighted substring of the URL.
     */
    public static class HeatmapSpan {
        public final String text;
        public final int startIndex;
        public final int endIndex;
        public final float peakWeight;
        public final boolean isSuspicious;

        public HeatmapSpan(String text, int startIndex, int endIndex, float peakWeight, boolean isSuspicious) {
            this.text = text;
            this.startIndex = startIndex;
            this.endIndex = endIndex;
            this.peakWeight = peakWeight;
            this.isSuspicious = isSuspicious;
        }
    }
}
