package com.phishdetect.features.extractor;

import com.phishdetect.features.cache.DnsCacheService;
import com.phishdetect.features.cache.SslCacheService;
import com.phishdetect.features.cache.WhoisCacheService;
import com.phishdetect.features.model.FeatureVector;
import com.phishdetect.features.tokenizer.CharLevelTokenizer;
import com.phishdetect.features.tokenizer.VocabBuilder;

/**
 * Orchestrates the full feature extraction pipeline.
 * Given a URL, delegates to tokenizers and extractors to build the FeatureVector.
 *
 * Phase 2 — Feature Engine
 */
public class FeatureVectorBuilder {
    
    private final CharLevelTokenizer tokenizer;
    private final LexicalFeatureExtractor lexicalExtractor;
    private final DnsFeatureExtractor dnsExtractor;
    private final WhoisFeatureExtractor whoisExtractor;
    private final SslFeatureExtractor sslExtractor;

    public FeatureVectorBuilder() {
        VocabBuilder vocabBuilder = new VocabBuilder();
        this.tokenizer = new CharLevelTokenizer(vocabBuilder);
        
        this.lexicalExtractor = new LexicalFeatureExtractor();
        
        // In a real Spring application, these would be injected beans
        this.dnsExtractor = new DnsFeatureExtractor(new DnsCacheService());
        this.whoisExtractor = new WhoisFeatureExtractor(new WhoisCacheService());
        this.sslExtractor = new SslFeatureExtractor(new SslCacheService());
    }

    /**
     * Builds a complete feature vector for the given URL.
     */
    public FeatureVector build(String url) {
        FeatureVector vector = new FeatureVector();
        
        // 1. Token Sequence
        int[] tokenSequence = tokenizer.tokenize(url);
        vector.setTokenSequence(tokenSequence, Math.min(url.length(), tokenSequence.length));
        
        // 2. Lexical Features
        lexicalExtractor.extractLexicalFeatures(url, vector);
        
        // 3. Network & Metadata Features
        dnsExtractor.extractDnsFeatures(url, vector);
        whoisExtractor.extractWhoisFeatures(url, vector);
        sslExtractor.extractSslFeatures(url, vector);
        
        return vector;
    }
}
