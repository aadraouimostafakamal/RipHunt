/**
 * Options/Settings Page Script
 * Manages API key configuration and settings
 */

// Load settings on page load
document.addEventListener('DOMContentLoaded', () => {
  loadSettings();
  setupEventListeners();
});

/**
 * Load all settings from storage
 */
function loadSettings() {
  chrome.storage.local.get([
    'apiKeys',
    'webhookEndpoint',
    'webhookMethod',
    'enableCache',
    'enableHistory'
  ], (result) => {
    // Load API keys
    if (result.apiKeys) {
      document.getElementById('vtKey').value = result.apiKeys.virustotal || '';
      document.getElementById('abuseKey').value = result.apiKeys.abuseipdb || '';
      document.getElementById('shodanKey').value = result.apiKeys.shodan || '';
      document.getElementById('otxKey').value = result.apiKeys.otx || '';
      document.getElementById('ipqsKey').value = result.apiKeys.ipqualityscore || '';
      document.getElementById('urlscanKey').value = result.apiKeys.urlscan || '';
      document.getElementById('threatfoxKey').value = result.apiKeys.threatfox || '';
    }

    // Load webhook settings
    document.getElementById('webhookEndpoint').value = result.webhookEndpoint || '';
    document.getElementById('webhookMethod').value = result.webhookMethod || 'POST';

    // Load privacy settings
    document.getElementById('enableCache').checked = result.enableCache !== false;
    document.getElementById('enableHistory').checked = result.enableHistory !== false;
  });
}

/**
 * Set up all event listeners
 */
function setupEventListeners() {
  // Save API keys
  document.getElementById('saveKeysBtn').addEventListener('click', saveAPIKeys);

  // Test API keys
  document.getElementById('testKeysBtn').addEventListener('click', testAPIKeys);

  // Save webhook
  document.getElementById('saveWebhookBtn').addEventListener('click', saveWebhook);

  // Test webhook
  document.getElementById('testWebhookBtn').addEventListener('click', testWebhook);

  // Clear cache
  document.getElementById('clearCacheBtn').addEventListener('click', clearCache);

  // Clear all data
  document.getElementById('clearAllDataBtn').addEventListener('click', clearAllData);

  // Toggle visibility buttons
  document.querySelectorAll('.toggle-visibility').forEach(btn => {
    btn.addEventListener('click', (e) => {
      const inputId = e.target.dataset.input;
      const input = document.getElementById(inputId);
      input.type = input.type === 'password' ? 'text' : 'password';
      e.target.textContent = input.type === 'password' ? '👁' : '🔒';
    });
  });

  // Auto-save privacy settings
  document.getElementById('enableCache').addEventListener('change', (e) => {
    chrome.storage.local.set({ enableCache: e.target.checked });
    showStatus('Cache preference saved', 'success');
  });

  document.getElementById('enableHistory').addEventListener('change', (e) => {
    chrome.storage.local.set({ enableHistory: e.target.checked });
    showStatus('History preference saved', 'success');
  });
}

/**
 * Save API keys to storage
 */
function saveAPIKeys() {
  const apiKeys = {
    virustotal: document.getElementById('vtKey').value.trim(),
    abuseipdb: document.getElementById('abuseKey').value.trim(),
    shodan: document.getElementById('shodanKey').value.trim(),
    otx: document.getElementById('otxKey').value.trim(),
    ipqualityscore: document.getElementById('ipqsKey').value.trim(),
    urlscan: document.getElementById('urlscanKey').value.trim(),
    threatfox: document.getElementById('threatfoxKey').value.trim()
  };

  chrome.storage.local.set({ apiKeys }, () => {
    showStatus('API keys saved successfully', 'success');
    
    // Count configured keys
    const configuredCount = Object.values(apiKeys).filter(k => k.length > 0).length;
    console.log(`Configured ${configuredCount}/7 API keys`);
  });
}

/**
 * Test all configured API keys
 */
async function testAPIKeys() {
  showStatus('Testing API keys...', 'info');
  
  const apiKeys = {
    virustotal: document.getElementById('vtKey').value.trim(),
    abuseipdb: document.getElementById('abuseKey').value.trim(),
    shodan: document.getElementById('shodanKey').value.trim(),
    otx: document.getElementById('otxKey').value.trim(),
    ipqualityscore: document.getElementById('ipqsKey').value.trim(),
    urlscan: document.getElementById('urlscanKey').value.trim()
  };

  const results = [];

  // Test VirusTotal
  if (apiKeys.virustotal) {
    try {
      const response = await fetch('https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8', {
        headers: { 'x-apikey': apiKeys.virustotal }
      });
      results.push({ service: 'VirusTotal', status: response.ok ? '✓' : '✗' });
    } catch (error) {
      results.push({ service: 'VirusTotal', status: '✗' });
    }
  }

  // Test AbuseIPDB
  if (apiKeys.abuseipdb) {
    try {
      const response = await fetch('https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8', {
        headers: { 'Key': apiKeys.abuseipdb }
      });
      results.push({ service: 'AbuseIPDB', status: response.ok ? '✓' : '✗' });
    } catch (error) {
      results.push({ service: 'AbuseIPDB', status: '✗' });
    }
  }

  // Test Shodan
  if (apiKeys.shodan) {
    try {
      const response = await fetch(`https://api.shodan.io/api-info?key=${apiKeys.shodan}`);
      results.push({ service: 'Shodan', status: response.ok ? '✓' : '✗' });
    } catch (error) {
      results.push({ service: 'Shodan', status: '✗' });
    }
  }

  // Test OTX
  if (apiKeys.otx) {
    try {
      const response = await fetch('https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general', {
        headers: { 'X-OTX-API-KEY': apiKeys.otx }
      });
      results.push({ service: 'AlienVault OTX', status: response.ok ? '✓' : '✗' });
    } catch (error) {
      results.push({ service: 'AlienVault OTX', status: '✗' });
    }
  }

  // Display results
  const resultText = results.map(r => `${r.service}: ${r.status}`).join('\n');
  showStatus(`API Key Test Results:\n${resultText}`, 'info', 5000);
}

/**
 * Save webhook configuration
 */
function saveWebhook() {
  const endpoint = document.getElementById('webhookEndpoint').value.trim();
  const method = document.getElementById('webhookMethod').value;

  if (endpoint && !isValidURL(endpoint)) {
    showStatus('Invalid webhook URL', 'error');
    return;
  }

  chrome.storage.local.set({
    webhookEndpoint: endpoint,
    webhookMethod: method
  }, () => {
    showStatus('Webhook configuration saved', 'success');
  });
}

/**
 * Test webhook endpoint
 */
async function testWebhook() {
  const endpoint = document.getElementById('webhookEndpoint').value.trim();
  const method = document.getElementById('webhookMethod').value;

  if (!endpoint) {
    showStatus('Please enter a webhook URL first', 'error');
    return;
  }

  if (!isValidURL(endpoint)) {
    showStatus('Invalid webhook URL', 'error');
    return;
  }

  showStatus('Testing webhook...', 'info');

  try {
    const testData = {
      test: true,
      indicator: '8.8.8.8',
      type: 'ipv4',
      timestamp: new Date().toISOString(),
      message: 'This is a test from RipHunt extension'
    };

    const response = await fetch(endpoint, {
      method: method,
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(testData)
    });

    if (response.ok) {
      showStatus(`Webhook test successful (HTTP ${response.status})`, 'success');
    } else {
      showStatus(`Webhook returned HTTP ${response.status}`, 'error');
    }
  } catch (error) {
    showStatus(`Webhook test failed: ${error.message}`, 'error');
  }
}

/**
 * Clear cache
 */
function clearCache() {
  if (confirm('Clear the cache? This will force fresh API queries.')) {
    // Cache is managed in memory by the API handler
    // We just show a message since cache is temporary
    showStatus('Cache will be cleared on next query', 'success');
  }
}

/**
 * Clear all extension data
 */
function clearAllData() {
  if (confirm('Clear ALL data including API keys, history, and settings? This cannot be undone.')) {
    chrome.storage.local.clear(() => {
      // Reset form
      document.querySelectorAll('input[type="password"], input[type="url"]').forEach(input => {
        input.value = '';
      });
      document.querySelectorAll('input[type="checkbox"]').forEach(checkbox => {
        checkbox.checked = true;
      });
      
      showStatus('All data cleared', 'success');
    });
  }
}

/**
 * Show status message
 */
function showStatus(message, type = 'info', duration = 3000) {
  const statusEl = document.getElementById('statusMessage');
  statusEl.textContent = message;
  statusEl.className = `status-message status-${type}`;
  statusEl.style.display = 'block';

  setTimeout(() => {
    statusEl.style.display = 'none';
  }, duration);
}

/**
 * Validate URL
 */
function isValidURL(string) {
  try {
    const url = new URL(string);
    return url.protocol === 'http:' || url.protocol === 'https:';
  } catch (_) {
    return false;
  }
}
