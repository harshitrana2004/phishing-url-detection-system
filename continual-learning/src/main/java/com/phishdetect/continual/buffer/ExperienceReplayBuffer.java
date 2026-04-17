package com.phishdetect.continual.buffer;

import com.phishdetect.pipeline.model.RawUrlRecord;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.LinkedList;
import java.util.List;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.stream.Collectors;

/**
 * Maintains a sliding window of recent predictions and ground truths.
 * This acts as the replay buffer for incremental retraining, preventing
 * catastrophic forgetting of historical phishing patterns.
 *
 * Phase 4 — Continual Learning
 */
public class ExperienceReplayBuffer {

    private static final Logger log = LoggerFactory.getLogger(ExperienceReplayBuffer.class);
    
    private final int maxCapacity;
    private final LinkedList<RawUrlRecord> buffer;
    private final ReentrantReadWriteLock lock;

    public ExperienceReplayBuffer(int maxCapacity) {
        this.maxCapacity = maxCapacity;
        this.buffer = new LinkedList<>();
        this.lock = new ReentrantReadWriteLock();
    }

    /**
     * Adds a newly verified record to the replay buffer.
     * Starts dropping the oldest records if capacity is exceeded.
     */
    public void addRecord(RawUrlRecord record) {
        if (!record.isVerified()) {
            return; // Only store verified ground truth in the replay buffer
        }
        
        lock.writeLock().lock();
        try {
            if (buffer.size() >= maxCapacity) {
                buffer.removeFirst(); // Drop oldest
            }
            buffer.addLast(record);
        } finally {
            lock.writeLock().unlock();
        }
    }

    public void addRecords(List<RawUrlRecord> records) {
        for (RawUrlRecord record : records) {
            addRecord(record);
        }
    }

    /**
     * Retrieves a snapshot of current buffer contents for retraining.
     */
    public List<RawUrlRecord> getSnapshot() {
        lock.readLock().lock();
        try {
            return buffer.stream()
                    .map(this::cloneRecord) // Return detached clones to avoid concurrency issues
                    .collect(Collectors.toList());
        } finally {
            lock.readLock().unlock();
        }
    }

    public int size() {
        lock.readLock().lock();
        try {
            return buffer.size();
        } finally {
            lock.readLock().unlock();
        }
    }

    public void clear() {
        lock.writeLock().lock();
        try {
            buffer.clear();
            log.info("Experience Replay Buffer cleared.");
        } finally {
            lock.writeLock().unlock();
        }
    }

    private RawUrlRecord cloneRecord(RawUrlRecord original) {
        RawUrlRecord clone = new RawUrlRecord();
        clone.setUrl(original.getUrl());
        clone.setLabel(original.getLabel());
        clone.setSource(original.getSource());
        clone.setUrlHash(original.getUrlHash());
        clone.setCapturedAt(original.getCapturedAt());
        clone.setVerified(original.isVerified());
        clone.setOnlineStatus(original.getOnlineStatus());
        clone.setTargetBrand(original.getTargetBrand());
        clone.setCountryCode(original.getCountryCode());
        clone.setContainsNonLatin(original.isContainsNonLatin());
        clone.setSynthetic(original.isSynthetic());
        return clone;
    }
}
