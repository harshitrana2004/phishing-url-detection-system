package com.phishdetect.features.tokenizer;

import java.util.HashMap;
import java.util.Map;

/**
 * Manages the vocabulary for Character-Level Tokenization.
 * Phase 2 — Feature Engine
 */
public class VocabBuilder {

    private final Map<Character, Integer> charToIndex = new HashMap<>();

    public VocabBuilder() {
        // Initialize with default ASCII/Extended printable chars (32 to 126)
        int index = 1; // 0 is reserved for PADDING
        for (char c = 32; c <= 126; c++) {
            charToIndex.put(c, index++);
        }
        // Additional common chars used in URLs
        char[] extras = {'\n', '\r', '\t'};
        for (char c : extras) {
            charToIndex.put(c, index++);
        }
    }

    public int getIndex(char c) {
        return charToIndex.getOrDefault(c, 0); // 0 acts as UNK or PAD for unrecognized chars in this simple implementation
    }

    public int getVocabSize() {
        return charToIndex.size() + 1; // +1 for padding index 0
    }
}
