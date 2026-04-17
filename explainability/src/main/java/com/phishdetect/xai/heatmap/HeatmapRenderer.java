package com.phishdetect.xai.heatmap;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * Converts HeatmapSpans into an easily consumable JSON API payload.
 *
 * Phase 5 — Explainability
 */
public class HeatmapRenderer {

    private static final Logger log = LoggerFactory.getLogger(HeatmapRenderer.class);
    private final ObjectMapper mapper;

    public HeatmapRenderer() {
        this.mapper = new ObjectMapper();
    }

    /**
     * Renders a frontend-consumable JSON representation of the heatmap.
     */
    public String renderJson(List<HeatmapGenerator.HeatmapSpan> spans) {
        try {
            return mapper.writeValueAsString(spans);
        } catch (JsonProcessingException e) {
            log.error("Failed to render heatmap JSON", e);
            return "[]";
        }
    }
}
