package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for DatasetBalancer.
 * Verifies undersampling, oversampling, and balance ratios.
 *
 * Phase 1 — Testing
 */
class DatasetBalancerTest {

    private DatasetBalancer balancer;

    @BeforeEach
    void setUp() {
        balancer = new DatasetBalancer(12345L); // Fixed seed for reproducibility
    }

    @Test
    @DisplayName("Undersampling should produce equal class sizes")
    void testUndersamplingProducesEqualClasses() {
        List<RawUrlRecord> records = buildDataset(800, 200); // 800 phishing, 200 legitimate

        List<RawUrlRecord> balanced = balancer.balanceByUndersampling(records);

        long phishingCount   = balanced.stream().filter(r -> r.getLabel() == 1).count();
        long legitimateCount = balanced.stream().filter(r -> r.getLabel() == 0).count();

        assertEquals(phishingCount, legitimateCount,
                "Undersampling must produce equal class sizes");
        assertEquals(200, phishingCount,
                "Minority class size (200) must define the target");
    }

    @Test
    @DisplayName("Oversampling should produce roughly equal class sizes")
    void testOversamplingProducesBalancedOutput() {
        List<RawUrlRecord> records = buildDataset(800, 200);

        List<RawUrlRecord> balanced = balancer.balanceByOversampling(records);

        long phishingCount   = balanced.stream().filter(r -> r.getLabel() == 1).count();
        long legitimateCount = balanced.stream().filter(r -> r.getLabel() == 0).count();

        // After oversampling minority (legitimate=200 → 800), both should be 800
        assertEquals(800, phishingCount);
        assertEquals(800, legitimateCount);
    }

    @Test
    @DisplayName("Synthetic records should be flagged as synthetic=true")
    void testSyntheticFlagSet() {
        List<RawUrlRecord> records = buildDataset(100, 20);
        List<RawUrlRecord> balanced = balancer.balanceByOversampling(records);

        long syntheticCount = balanced.stream().filter(RawUrlRecord::isSynthetic).count();
        assertTrue(syntheticCount > 0, "Oversampling must generate synthetic records");
    }

    @Test
    @DisplayName("Empty dataset should return empty list")
    void testEmptyDataset() {
        List<RawUrlRecord> balanced = balancer.balanceByUndersampling(List.of());
        assertTrue(balanced.isEmpty());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    private List<RawUrlRecord> buildDataset(int phishingCount, int legitimateCount) {
        java.util.List<RawUrlRecord> records = new java.util.ArrayList<>();
        for (int i = 0; i < phishingCount; i++) {
            records.add(new RawUrlRecord("http://phish" + i + ".evil.com/login", 1, "TEST"));
        }
        for (int i = 0; i < legitimateCount; i++) {
            records.add(new RawUrlRecord("http://legit" + i + ".com", 0, "TEST"));
        }
        return records;
    }
}
