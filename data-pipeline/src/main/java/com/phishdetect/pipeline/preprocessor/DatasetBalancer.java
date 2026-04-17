package com.phishdetect.pipeline.preprocessor;

import com.phishdetect.common.constants.PhishDetectConstants;
import com.phishdetect.common.util.HashUtils;
import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.stream.Collectors;

/**
 * Balances the phishing/legitimate URL dataset to prevent class-imbalance bias.
 *
 * Two strategies are implemented:
 *
 * 1. RANDOM UNDERSAMPLING (default):
 *    Reduces the majority class by randomly dropping records until a target
 *    ratio is achieved. Simple and fast; recommended when data is abundant.
 *
 * 2. URL MUTATION OVERSAMPLING (for minority class augmentation):
 *    Generates synthetic phishing URL variants by applying mutations
 *    (e.g., adding path suffixes, swapping TLD, inserting hyphens) to
 *    existing phishing URLs. This is a domain-specific alternative to SMOTE
 *    because URL feature spaces are discrete/symbolic, not continuous.
 *
 * Target: 50% phishing / 50% legitimate (configurable via PhishDetectConstants)
 *
 * Phase 1 — Preprocessing
 */
public class DatasetBalancer {

    private static final Logger log = LoggerFactory.getLogger(DatasetBalancer.class);

    private final Random random;

    // Common path suffixes appended during synthetic URL generation
    private static final String[] SYNTHETIC_PATH_SUFFIXES = {
        "/login", "/signin", "/account/verify", "/secure/update",
        "/confirm", "/auth", "/reset-password", "/verify-email"
    };

    // TLD substitutions for synthetic URL generation
    private static final String[] SYNTHETIC_TLDS = {
        ".net", ".org", ".info", ".biz", ".online", ".site", ".xyz"
    };

    public DatasetBalancer() {
        this.random = new Random(42L); // Fixed seed for reproducibility
    }

    public DatasetBalancer(long seed) {
        this.random = new Random(seed);
    }

    /**
     * Balances the dataset using random undersampling of the majority class.
     *
     * @param records The full dataset (mixed phishing and legitimate)
     * @return Balanced dataset at the target ratio
     */
    public List<RawUrlRecord> balanceByUndersampling(List<RawUrlRecord> records) {
        List<RawUrlRecord> phishing   = filterByLabel(records, PhishDetectConstants.LABEL_PHISHING);
        List<RawUrlRecord> legitimate = filterByLabel(records, PhishDetectConstants.LABEL_LEGITIMATE);

        log.info("Before balancing: {} phishing, {} legitimate", phishing.size(), legitimate.size());

        if (phishing.isEmpty() || legitimate.isEmpty()) {
            log.warn("One class is empty — cannot balance. Returning as-is.");
            return new ArrayList<>(records);
        }

        // Determine target size for each class
        int targetSize = Math.min(phishing.size(), legitimate.size());

        List<RawUrlRecord> balancedPhishing   = randomSample(phishing, targetSize);
        List<RawUrlRecord> balancedLegitimate = randomSample(legitimate, targetSize);

        List<RawUrlRecord> balanced = new ArrayList<>();
        balanced.addAll(balancedPhishing);
        balanced.addAll(balancedLegitimate);

        // Shuffle to mix classes
        Collections.shuffle(balanced, random);

        log.info("After undersampling: {} phishing, {} legitimate ({} total)",
                balancedPhishing.size(), balancedLegitimate.size(), balanced.size());

        return balanced;
    }

    /**
     * Balances the dataset using URL mutation to oversample the minority class.
     * Suitable when legitimate URL data is scarce.
     *
     * @param records The full dataset
     * @return Balanced dataset with synthetic minority-class samples
     */
    public List<RawUrlRecord> balanceByOversampling(List<RawUrlRecord> records) {
        List<RawUrlRecord> phishing   = filterByLabel(records, PhishDetectConstants.LABEL_PHISHING);
        List<RawUrlRecord> legitimate = filterByLabel(records, PhishDetectConstants.LABEL_LEGITIMATE);

        log.info("Before balancing: {} phishing, {} legitimate", phishing.size(), legitimate.size());

        int majoritySize = Math.max(phishing.size(), legitimate.size());
        int minoritySize = Math.min(phishing.size(), legitimate.size());
        int needed       = majoritySize - minoritySize;

        boolean phishingIsMinority = phishing.size() < legitimate.size();
        List<RawUrlRecord> minorityClass = phishingIsMinority ? phishing : legitimate;
        int targetLabel = phishingIsMinority ?
                PhishDetectConstants.LABEL_PHISHING : PhishDetectConstants.LABEL_LEGITIMATE;

        List<RawUrlRecord> synthetic = generateSyntheticUrls(minorityClass, needed, targetLabel);

        List<RawUrlRecord> balanced = new ArrayList<>();
        balanced.addAll(phishing);
        balanced.addAll(legitimate);
        balanced.addAll(synthetic);

        Collections.shuffle(balanced, random);

        log.info("After oversampling: {} total ({} synthetic added)", balanced.size(), synthetic.size());
        return balanced;
    }

    /**
     * Generates synthetic URL variants by mutating existing records.
     *
     * Mutations applied (rotated randomly):
     *  - Add a phishing-typical path suffix
     *  - Duplicate the subdomain (e.g., "secure.paypal.com" → "secure.secure.paypal.com")
     *  - Insert a random hyphen into the domain
     *  - Substitute TLD with an alternative
     */
    private List<RawUrlRecord> generateSyntheticUrls(
            List<RawUrlRecord> source, int count, int label) {

        List<RawUrlRecord> synthetic = new ArrayList<>();
        int sourceSize = source.size();
        if (sourceSize == 0) return synthetic;

        for (int i = 0; i < count; i++) {
            RawUrlRecord original = source.get(random.nextInt(sourceSize));
            String mutated = mutateUrl(original.getUrl(), i);

            RawUrlRecord syntheticRecord = new RawUrlRecord(mutated, label, "SYNTHETIC");
            syntheticRecord.setUrlHash(HashUtils.sha256(mutated));
            syntheticRecord.setSynthetic(true);
            syntheticRecord.setVerified(false);
            synthetic.add(syntheticRecord);
        }

        return synthetic;
    }

    /**
     * Applies a URL mutation based on the mutation index (cyclic rotation of strategies).
     */
    private String mutateUrl(String url, int index) {
        if (url == null || url.length() < 10) return url;
        int strategy = index % 4;
        try {
            switch (strategy) {
                case 0: // Add phishing path suffix
                    String suffix = SYNTHETIC_PATH_SUFFIXES[random.nextInt(SYNTHETIC_PATH_SUFFIXES.length)];
                    // Strip existing path and append phishing suffix
                    int pathStart = url.indexOf('/', url.indexOf("://") + 3);
                    String base = pathStart > 0 ? url.substring(0, pathStart) : url;
                    return base + suffix;

                case 1: // Duplicate subdomain prefix
                    int schemeEnd = url.indexOf("://") + 3;
                    if (schemeEnd <= 2) return url;
                    return url.substring(0, schemeEnd) + "secure." + url.substring(schemeEnd);

                case 2: // Insert hyphen into domain
                    int domainStart = url.indexOf("://") + 3;
                    int domainEnd   = url.indexOf('/', domainStart);
                    if (domainEnd < 0) domainEnd = url.length();
                    String domain = url.substring(domainStart, domainEnd);
                    int insertPos = domain.length() / 2;
                    String mutatedDomain = domain.substring(0, insertPos) + "-" + domain.substring(insertPos);
                    return url.substring(0, domainStart) + mutatedDomain + url.substring(domainEnd);

                case 3: // Append numeric parameter
                    char sep = url.contains("?") ? '&' : '?';
                    return url + sep + "id=" + random.nextInt(9999);

                default:
                    return url;
            }
        } catch (Exception e) {
            return url; // Return original if mutation fails
        }
    }

    private List<RawUrlRecord> filterByLabel(List<RawUrlRecord> records, int label) {
        return records.stream()
                .filter(r -> r.getLabel() == label)
                .collect(Collectors.toList());
    }

    private List<RawUrlRecord> randomSample(List<RawUrlRecord> records, int n) {
        if (records.size() <= n) return new ArrayList<>(records);
        List<RawUrlRecord> shuffled = new ArrayList<>(records);
        Collections.shuffle(shuffled, random);
        return shuffled.subList(0, n);
    }
}
