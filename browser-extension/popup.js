document.addEventListener('DOMContentLoaded', async () => {
    const urlDisplay = document.getElementById('current-url');
    const scanBtn = document.getElementById('scan-btn');
    const btnText = document.querySelector('.btn-text');
    const spinner = document.querySelector('.spinner');
    const resultsPanel = document.getElementById('results-panel');
    const statusIndicator = document.querySelector('.status-indicator');

    // Check if backend is alive (optional health ping, skipping for speed)
    // Assume connected for UI sake
    statusIndicator.classList.add('connected');

    let activeUrl = "";

    // 1. Get the current active tab's URL
    try {
        let [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (tab && tab.url) {
            activeUrl = tab.url;
            urlDisplay.textContent = activeUrl;
        } else {
            urlDisplay.textContent = "Unable to determine tab URL.";
            scanBtn.disabled = true;
        }
    } catch (e) {
        // Fallback for testing in browser without extension context
        activeUrl = "http://secure-login.paypal-update.com/";
        urlDisplay.textContent = "DEVELOPER MOCK: " + activeUrl;
    }

    // 2. Initiate Deep Scan on Click
    scanBtn.addEventListener('click', async () => {
        if (!activeUrl) return;

        // UI Transition to Loading State
        scanBtn.disabled = true;
        btnText.style.display = 'none';
        spinner.style.display = 'block';
        resultsPanel.classList.add('hidden');

        try {
            // Ping Phase 8 Spring Boot API
            const response = await fetch('http://localhost:8080/api/v1/scan', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ url: activeUrl })
            });

            if (!response.ok) throw new Error("API responded with " + response.status);
            
            const data = await response.json();
            renderResults(data);

        } catch (error) {
            console.error("Scan failed:", error);
            urlDisplay.textContent = "Error: Backend unreachable. Is Spring Boot running?";
            urlDisplay.style.color = "var(--phish-color)";
        } finally {
            // Restore Button UI
            scanBtn.disabled = false;
            btnText.style.display = 'block';
            spinner.style.display = 'none';
        }
    });

    // 3. Render the Phase 5 XAI Payload
    function renderResults(payload) {
        resultsPanel.classList.remove('hidden');
        const verdictObj = payload.verdict;

        // Extract metrics
        const score = verdictObj.finalScore;
        const isPhishing = verdictObj.isPhishing;
        const threatIntel = verdictObj.threatIntelFlagged;
        
        // Update DOM
        const finalVerdictEl = document.getElementById('final-verdict');
        const scoreProgressEl = document.querySelector('.score-progress');
        const scorePercentageEl = document.getElementById('score-percentage');
        
        document.getElementById('exec-time').textContent = payload.executionTimeMs;

        // Circle Math (Stroke Dash Array = 220)
        // offset = 220 - (220 * score)
        const offset = Math.max(0, 220 - (220 * score));
        scoreProgressEl.style.strokeDashoffset = offset;
        scorePercentageEl.textContent = Math.round(score * 100) + "%";

        if (isPhishing) {
            finalVerdictEl.textContent = "PHISHING DETECTED";
            finalVerdictEl.style.color = "var(--phish-color)";
            scoreProgressEl.style.stroke = "var(--phish-color)";
        } else {
            finalVerdictEl.textContent = "SAFE SITE";
            finalVerdictEl.style.color = "var(--safe-color)";
            scoreProgressEl.style.stroke = "var(--safe-color)";
        }

        // --- Render XAI Heatmap (Phase 5) ---
        const heatmapContainer = document.getElementById('heatmap-container');
        heatmapContainer.innerHTML = ''; // Clear previous
        
        try {
            const spans = JSON.parse(verdictObj.transformerHeatmapJson);
            spans.forEach(span => {
                const spEl = document.createElement('span');
                spEl.textContent = span.text;
                
                if (span.isSuspicious) {
                    // Calculate red intensity based on peakWeight
                    const intensity = Math.min(1.0, span.peakWeight + 0.2);
                    spEl.style.backgroundColor = `rgba(239, 68, 68, ${intensity})`;
                    spEl.style.color = "white";
                }
                
                heatmapContainer.appendChild(spEl);
            });
        } catch (e) {
            heatmapContainer.textContent = "Heatmap unavailable (Using mocked data?)";
        }

        // --- Render LIME Metadata Explanations (Phase 5) ---
        const limeList = document.getElementById('lime-list');
        limeList.innerHTML = '';
        const metadata = verdictObj.metadataExplanations;
        
        if (metadata && Object.keys(metadata).length > 0) {
            for (const [key, value] of Object.entries(metadata)) {
                const li = document.createElement('li');
                li.innerHTML = `<strong>${key}:</strong> ${value}`;
                limeList.appendChild(li);
            }
        } else {
            const li = document.createElement('li');
            li.textContent = "No significant metadata anomalies detected.";
            limeList.appendChild(li);
        }

        // --- Threat Intel Overrides ---
        const threatBanner = document.getElementById('threat-intel-banner');
        if (threatIntel) {
            threatBanner.classList.remove('hidden');
        } else {
            threatBanner.classList.add('hidden');
        }
    }
});
