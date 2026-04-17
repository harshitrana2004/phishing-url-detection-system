package com.phishdetect.ml.adversarial;

import java.util.Random;

/**
 * Generates adversarial perturbations for URLs to augment training data.
 * Tests the robustness of the Transformer against homoglyph swapping,
 * character deletion, and character padding (e.g., FGSM-style string level attacks).
 *
 * Phase 3 — ML Core
 */
public class AdversarialSampleGenerator {

    private final Random random;

    // Common visually similar character substitutions (Homoglyphs)
    private static final char[][] HOMOGLYPHS = {
        {'a', 'а'}, // Latin a -> Cyrillic a
        {'e', 'е'}, // Latin e -> Cyrillic e
        {'i', 'і'}, // Latin i -> Cyrillic i
        {'o', 'о'}, // Latin o -> Cyrillic o
        {'p', 'р'}, // Latin p -> Cyrillic p
        {'c', 'с'}, // Latin c -> Cyrillic c
        {'l', '1'}, // L -> One
        {'O', '0'}, // O -> Zero
        {'I', 'l'}  // i -> L
    };

    public AdversarialSampleGenerator() {
        this.random = new Random(42); 
    }

    /**
     * Applies a random adversarial perturbation to the given URL string.
     */
    public String generate(String originalUrl) {
        if (originalUrl == null || originalUrl.length() < 10) {
            return originalUrl;
        }

        int attackType = random.nextInt(3);
        switch (attackType) {
            case 0: return applyHomoglyphAttack(originalUrl);
            case 1: return applyTypoSquattingDrop(originalUrl);
            case 2: return applySubdomainPadding(originalUrl);
            default: return originalUrl;
        }
    }

    private String applyHomoglyphAttack(String url) {
        StringBuilder sb = new StringBuilder(url);
        int substitutions = 0;
        
        for (int i = 0; i < sb.length(); i++) {
            char c = sb.charAt(i);
            for (char[] pair : HOMOGLYPHS) {
                // If we match a target char, 30% chance to substitute it
                if (c == pair[0] && random.nextDouble() < 0.3) {
                    sb.setCharAt(i, pair[1]);
                    substitutions++;
                    break;
                }
            }
            if (substitutions >= 2) break; // Don't over-perturb
        }
        return sb.toString();
    }

    private String applyTypoSquattingDrop(String url) {
        int domainStart = url.indexOf("://") + 3;
        int domainEnd = url.indexOf('/', domainStart);
        if (domainStart < 3 || domainEnd < 0 || (domainEnd - domainStart) < 5) return url;
        
        // Drop a random character in the domain
        int dropIndex = domainStart + 1 + random.nextInt(domainEnd - domainStart - 2);
        return url.substring(0, dropIndex) + url.substring(dropIndex + 1);
    }

    private String applySubdomainPadding(String url) {
        int schemeEnd = url.indexOf("://") + 3;
        if (schemeEnd < 3) return url;
        // Prepend a deeply nested subdomain (e.g. login.update.secure.)
        String padding = "login.update.secure.auth.";
        return url.substring(0, schemeEnd) + padding + url.substring(schemeEnd);
    }
}
