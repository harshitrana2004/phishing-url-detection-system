package com.phishdetect.features.tokenizer;

import com.phishdetect.common.constants.PhishDetectConstants;
import java.util.Arrays;

/**
 * Character-Level Tokenizer for URLs.
 * Converts a URL string into an array of integers representing character indices.
 * Truncates or pads to MAX_TOKEN_SEQUENCE.
 *
 * Phase 2 — Feature Engine
 */
public class CharLevelTokenizer {

    private final VocabBuilder vocabBuilder;

    public CharLevelTokenizer(VocabBuilder vocabBuilder) {
        this.vocabBuilder = vocabBuilder;
    }

    /**
     * Tokenizes a URL string.
     * @param url The input URL string
     * @return Integer array of fixed length (MAX_TOKEN_SEQUENCE)
     */
    public int[] tokenize(String url) {
        int[] sequence = new int[PhishDetectConstants.MAX_TOKEN_SEQUENCE];
        Arrays.fill(sequence, 0); // 0 is PADDING index
        
        if (url == null || url.isEmpty()) {
            return sequence;
        }

        int length = Math.min(url.length(), PhishDetectConstants.MAX_TOKEN_SEQUENCE);
        for (int i = 0; i < length; i++) {
            sequence[i] = vocabBuilder.getIndex(url.charAt(i));
        }

        return sequence;
    }
}
