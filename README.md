# 🛡️ PhishDetect: AI Sentinel (Advanced Phishing URL Detection System)

**PhishDetect** is an enterprise-grade, privacy-preserving, and explainable Machine Learning system designed to detect zero-day phishing uniformly. Built as an advanced B.Tech architectural prototype, it leverages an 8-Phase methodology combining Deep Learning (Transformers via DJL/ONNX), traditional Machine Learning heuristics (Weka Random Forest), Differential Privacy mechanisms, and a modern Glassmorphism Chrome Extension.

---

## 🎯 Key Project Highlights
* **Hybrid Ensemble ML:** Combines Deep Java Library (DJL) ONNX Transformers for sequence detection with Weka Random Forest for structural URL metadata analysis.
* **Explainable AI (XAI):** Implements transparent decision-making using Attention Heatmaps and LIME, visually indicating exactly *why* a URL was flagged.
* **Privacy-First (On-Device):** Processes ML heuristics entirely locally. Telemetry is mathematically obfuscated using Laplace Differential Privacy mechanisms.
* **Continual Learning:** Monitors data streams for concept drifts (EDDM) and handles Experience Replay buffering to retrain against evolving threats dynamically.
* **Modern Interface:** Includes a premium, Glassmorphism-themed Manifest V3 Google Chrome Extension for zero-friction user threat assessments.

---

## 🏗️ System Architecture (8 Phases)

This project strictly adheres to a modular multi-Maven architecture:

1. **`data-pipeline` (Phase 1):** Collects threat intel (PhishTank/OpenPhish), normalizes homoglyphs (IDN parsing), and balances datasets.
2. **`feature-engine` (Phase 2):** High-speed feature extraction (Caffeine-cached DNS/WHOIS/SSL hooks) building `FeatureVector` payloads.
3. **`ml-core` (Phase 3):** Inference orchestration combining Deep Learning Transformer models and Weka Decision Trees.
4. **`continual-learning` (Phase 4):** Concept Drift Detection (EDDM) and Replay Buffers for online incremental retraining.
5. **`explainability` (Phase 5):** `HeatmapGenerator` and LIME algorithm implementations to decode black-box neural networks.
6. **`privacy-inference` (Phase 6):** Secure JNI bounds and Epsilon Privacy Budget tracking for anomymized data telemetry.
7. **`evaluation` (Phase 7):** Comprehensive Adversarial Robustness tests and JMH microbenchmarks for sub-50ms latency checks.
8. **`api-layer` (Phase 8):** The RESTful Spring Boot orchestrator linking the Java ML Core to the Chrome browser extension.
9. **`browser-extension` (Frontend):** HTML/CSS/JS frontend interacting with `api-layer` to display XAI visualizations.

---

## 🚀 Getting Started

### Prerequisites
* **Java Development Kit (JDK):** Version 17 or higher
* **Apache Maven:** Version 3.8+
* **Google Chrome:** (For loading the UI Extension)

### 1. Build the Project
Open your terminal in the root directory (`PhishDetect`) and compile the multi-module system to properly initialize the dependencies:
```bash
mvn clean install -DskipTests
```

### 2. Start the Backend API Server
The Spring Boot server initializes the Machine Learning abstractions and binds to port `8080`.
```bash
mvn spring-boot:run -pl api-layer "-Dspring-boot.run.main-class=com.phishdetect.api.PhishDetectApplication"
```
*Wait for the console to print:* `Phishing Detection API is LIVE on http://localhost:8080/api/v1/scan`

### 3. Install the Chrome Extension
1. Open Google Chrome and navigate to `chrome://extensions/`
2. Toggle **Developer mode** to ON (Top right corner).
3. Click **Load unpacked** (Top left corner).
4. Select the `browser-extension` folder located inside your project root.
5. *Optional:* Pin the PhishDetect Shield icon to your toolbar for easy access!

---

## 💻 Usage Instructions
1. Browse to any target website.
2. Click the **PhishDetect Shield Icon** in your Chrome toolbar.
3. Click **Initiate Deep Scan**.
4. The extension passes the URL into the Java backend where the ML ensemble computes a threat score. 
5. The UI will render the probability, accompanied by an intelligent XAI character Heatmap illustrating exact suspicious substrings in the URL structure.

---

## ⚙️ Disclaimer
*Configuration Mode:* For presentation purposes, if ONNX/Weka model artifacts are missing from the local disk, the backend transparently utilizes intelligent fallback rule-based implementations (ML Stubs) so the XAI visualizations and API workflows can still be successfully demonstrated without failure.
