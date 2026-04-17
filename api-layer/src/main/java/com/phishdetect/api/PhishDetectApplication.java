package com.phishdetect.api;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Entry point for the Phishing URL Detection System deployment.
 * Bootstraps the backend REST API that interfaces with the browser extension.
 *
 * Phase 8 — API Layer
 */
@SpringBootApplication(scanBasePackages = "com.phishdetect")
public class PhishDetectApplication {

    public static void main(String[] args) {
        SpringApplication.run(PhishDetectApplication.class, args);
        System.out.println("\n✅ Phishing Detection API is LIVE on http://localhost:8080/api/v1/scan\n");
    }
}
