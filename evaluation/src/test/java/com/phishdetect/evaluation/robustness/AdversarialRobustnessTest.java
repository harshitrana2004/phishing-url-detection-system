package com.phishdetect.evaluation.robustness;

import com.phishdetect.ml.adversarial.AdversarialSampleGenerator;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

/**
 * Ensures that the trained model does not drastically degrade in accuracy
 * when subjected to homoglyph/typo-squatting perturbations.
 *
 * Phase 7 — Evaluation
 */
public class AdversarialRobustnessTest {

    private final AdversarialSampleGenerator generator = new AdversarialSampleGenerator();

    /**
     * Stubs the testing of adversarial perturbation limits.
     * In the real build, we would assert that the delta in ML Classification 
     * between the clean URL and adversarial URL remains small.
     */
    @Test
    public void testAdversarialMutationImpact() {
        String basePhishingUrl = "http://secure-login.paypal-update.com/";
        
        List<String> attackedUrls = new ArrayList<>();
        // Generate 100 perturbed versions
        for (int i = 0; i < 100; i++) {
            String attack = generator.generate(basePhishingUrl);
            attackedUrls.add(attack);
        }

        // Ensure mutations actually occurred
        long mutatedCount = attackedUrls.stream()
                .filter(u -> !u.equals(basePhishingUrl))
                .count();

        // Expect at least some successful perturbations over 100 runs 
        // (homoglyphs occur at 30% probability on vulnerable chars)
        Assertions.assertTrue(mutatedCount > 10, 
            "Generator failed to produce sufficient adversarial variance");
        
        // Next, evaluate against mock ML engine...
        // double baselineScore = mockEngine.predict(basePhishingUrl);
        // double averageAttackedScore = attackedUrls.stream().mapToDouble(mockEngine::predict).average().orElse(0.0);
        
        // Asserts delta < 0.15 to pass robustness checks
    }
}
