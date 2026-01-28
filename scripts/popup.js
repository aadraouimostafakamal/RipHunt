/**
 * Popup Script v2.0
 * Enhanced UI with threat analysis and analyst workspace
 */

// Global state
let currentEnrichmentData = null;
let allSourcesCollapsed = false;

/**
 * Initialize popup on load
 */
document.addEventListener('DOMContentLoaded', async () => {
  // Check if there's a current query from context menu
  const result = await chrome.storage.local.get(['currentQuery']);
  
  if (result.currentQuery) {
    const query = result.currentQuery;
    // Clear the stored query
    chrome.storage.local.remove('currentQuery');
    
    // Start enrichment
    await performEnrichment(query.indicator, query.type);
  }
  
  // Setup event listeners
  setupEventListeners();
});

/**
 * Setup all event listeners
 */
function setupEventListeners() {
  // Manual enrichment
  document.getElementById('manualEnrichBtn').addEventListener('click', async () => {
    const input = document.getElementById('manualIndicator').value.trim();
    if (!input) return;
    
    const indicator = extractIndicator(input);
    if (!indicator || !indicator.valid) {
      showError('Invalid IP address or domain name');
      return;
    }
    
    await performEnrichment(indicator.value, indicator.type);
  });
  
  // Enter key in manual input
  document.getElementById('manualIndicator').addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
      document.getElementById('manualEnrichBtn').click();
    }
  });
  
  // History button
  document.getElementById('historyBtn').addEventListener('click', () => {
    showHistory();
  });
  
  // Settings button
  document.getElementById('settingsBtn').addEventListener('click', () => {
    chrome.runtime.openOptionsPage();
  });
  
  // Close button
  document.getElementById('closeBtn').addEventListener('click', () => {
    window.close();
  });
  
  // Collapse all sources
  document.getElementById('collapseAllBtn').addEventListener('click', () => {
    toggleAllSources();
  });
  
  // Save workspace
  document.getElementById('saveWorkspaceBtn').addEventListener('click', async () => {
    await saveWorkspace();
  });
  
  // Workspace toggle
  const workspaceHeader = document.querySelector('.workspace-header');
  if (workspaceHeader) {
    workspaceHeader.addEventListener('click', toggleWorkspace);
  }
  
  // Export buttons
  document.querySelectorAll('.export-btn').forEach(btn => {
    btn.addEventListener('click', async () => {
      const format = btn.dataset.format;
      await exportData(format);
    });
  });
  
  // Copy JSON button
  document.getElementById('copyJsonBtn').addEventListener('click', async () => {
    await copyToClipboard();
  });
}

/**
 * Perform threat intelligence enrichment
 */
async function performEnrichment(indicator, type) {
  try {
    // Hide error, show loading
    hideError();
    showLoading();
    
    // Show indicator info
    document.getElementById('indicatorValue').textContent = indicator;
    document.getElementById('indicatorType').textContent = formatType(type);
    document.getElementById('indicatorSection').style.display = 'block';
    
    // Update loading text with random messages
    const loadingMessages = [
      'Querying VirusTotal...',
      'Checking AbuseIPDB...',
      'Scanning with Shodan...',
      'Analyzing with AlienVault OTX...',
      'Checking fraud scores...',
      'Analyzing malware IOCs...',
      'Consolidating results...',
      'Calculating threat level...'
    ];
    
    let msgIndex = 0;
    const loadingInterval = setInterval(() => {
      document.getElementById('loadingSubtext').textContent = loadingMessages[msgIndex];
      msgIndex = (msgIndex + 1) % loadingMessages.length;
    }, 1500);
    
    // Call background script for enrichment
    const response = await chrome.runtime.sendMessage({
      action: 'enrichIndicator',
      indicator: indicator,
      type: type
    });
    
    clearInterval(loadingInterval);
    
    if (response.error) {
      throw new Error(response.error);
    }
    
    // Store the data globally
    currentEnrichmentData = response;
    
    // History is already saved by background.js
    console.log('Enrichment complete:', response);
    
    // Display results
    hideLoading();
    displayResults(response);
    
  } catch (error) {
    console.error('Enrichment error:', error);
    hideLoading();
    showError(`Enrichment failed: ${error.message}`);
  }
}

/**
 * Display enrichment results
 */
function displayResults(data) {
  // Show results container
  document.getElementById('resultsContainer').style.display = 'block';
  
  // Display threat summary
  displayThreatSummary(data.summary);
  
  // Display metadata
  displayMetadata(data.metadata);
  
  // Display intelligence sources
  displaySources(data.results);
  
  // Display geolocation if available
  if (data.geolocation && data.geolocation.city) {
    displayGeolocation(data.geolocation);
  }
  
  // Display historical data if available
  if (data.historicalData && data.historicalData.previousScans > 0) {
    displayHistoricalData(data.historicalData);
  }
  
  // Load analyst workspace data
  loadAnalystWorkspace(data.analystWorkspace);
}

/**
 * Display threat summary section
 */
function displayThreatSummary(summary) {
  if (!summary) return;
  
  // Threat level indicator
  const threatDot = document.getElementById('threatDot');
  const threatLevel = document.getElementById('threatLevel');
  
  threatDot.className = `threat-dot threat-${summary.overallThreat.toLowerCase()}`;
  threatLevel.textContent = summary.overallThreat;
  
  // Confidence score
  document.getElementById('confidence').textContent = `${summary.confidence}%`;
  
  // Recommendation
  document.getElementById('recommendation').textContent = summary.recommendation;
  
  // Key findings
  if (summary.keyFindings && summary.keyFindings.length > 0) {
    const findingsList = document.getElementById('findingsList');
    findingsList.innerHTML = summary.keyFindings
      .map(finding => `<div class="finding-item">• ${escapeHtml(finding)}</div>`)
      .join('');
    document.getElementById('keyFindings').style.display = 'block';
  }
  
  // Conflicts
  if (summary.conflicts && summary.conflicts.length > 0) {
    const conflictsList = document.getElementById('conflictsList');
    conflictsList.innerHTML = summary.conflicts
      .map(conflict => `<div class="conflict-item">• ${escapeHtml(conflict)}</div>`)
      .join('');
    document.getElementById('conflicts').style.display = 'block';
  }
}

/**
 * Display metadata bar
 */
function displayMetadata(metadata) {
  if (!metadata) return;
  
  document.getElementById('queryDuration').textContent = `Query: ${metadata.queryDuration}`;
  document.getElementById('sourcesInfo').textContent = 
    `Sources: ${metadata.sourcesSuccessful}/${metadata.sourcesQueried} successful`;
  
  document.getElementById('metadataBar').style.display = 'flex';
}

/**
 * Display intelligence sources (collapsible)
 */
function displaySources(results) {
  if (!results) return;
  
  const sourcesList = document.getElementById('sourcesList');
  sourcesList.innerHTML = '';
  
  // Source display order
  const sourceOrder = [
    'virustotal', 'abuseipdb', 'threatfox', 'urlhaus', 'urlscanio',
    'shodan', 'alienvaultotx', 'ipqualityscore', 'whois'
  ];
  
  sourceOrder.forEach(sourceKey => {
    const result = results[sourceKey];
    if (!result) return;
    
    const sourceDiv = createSourceElement(sourceKey, result);
    sourcesList.appendChild(sourceDiv);
  });
}

/**
 * Create source element (collapsible card)
 */
function createSourceElement(sourceKey, result) {
  const div = document.createElement('div');
  div.className = 'source-item';
  
  // Source header
  const header = document.createElement('div');
  header.className = 'source-header';
  header.onclick = () => toggleSource(sourceKey);
  
  const sourceStatus = result.success ? 
    '<span class="source-status-icon">✓</span>' : 
    '<span class="source-status-icon error">✗</span>';
  
  header.innerHTML = `
    <div class="source-title">
      <span class="source-arrow" id="${sourceKey}-arrow">▸</span>
      <span class="source-name">${formatSourceName(result.source)}</span>
      ${sourceStatus}
    </div>
  `;
  
  // Source content
  const content = document.createElement('div');
  content.className = 'source-content';
  content.id = `${sourceKey}-content`;
  content.style.display = 'none';
  
  if (result.success) {
    content.innerHTML = formatSourceData(sourceKey, result.data);
  } else {
    content.innerHTML = `<div class="source-error">Error: ${escapeHtml(result.error)}</div>`;
  }
  
  div.appendChild(header);
  div.appendChild(content);
  
  return div;
}

/**
 * Format source-specific data for display
 */
function formatSourceData(sourceKey, data) {
  let html = '<div class="source-data">';
  
  switch (sourceKey) {
    case 'virustotal':
      html += `
        <div class="data-row">
          <span class="data-label">Detection:</span>
          <span class="data-value">${data.malicious}/${data.malicious + data.suspicious + data.harmless + data.undetected} malicious</span>
        </div>
        <div class="data-row">
          <span class="data-label">Reputation:</span>
          <span class="data-value">${data.reputation}</span>
        </div>
      `;
      if (data.detectionNames && data.detectionNames.length > 0) {
        html += `
          <div class="data-row">
            <span class="data-label">Detections:</span>
            <span class="data-value">${data.detectionNames.join(', ')}</span>
          </div>
        `;
      }
      if (data.country) html += `<div class="data-row"><span class="data-label">Country:</span><span class="data-value">${data.country}</span></div>`;
      break;
      
    case 'abuseipdb':
      html += `
        <div class="data-row">
          <span class="data-label">Abuse Score:</span>
          <span class="data-value ${data.abuseScore > 50 ? 'value-warning' : ''}">${data.abuseScore}%</span>
        </div>
        <div class="data-row">
          <span class="data-label">Total Reports:</span>
          <span class="data-value">${data.totalReports}</span>
        </div>
      `;
      if (data.isWhitelisted) {
        html += `<div class="data-row"><span class="data-label">Status:</span><span class="data-value value-success">WHITELISTED</span></div>`;
      }
      if (data.isp) html += `<div class="data-row"><span class="data-label">ISP:</span><span class="data-value">${escapeHtml(data.isp)}</span></div>`;
      break;
      
    case 'threatfox':
      html += `
        <div class="data-row">
          <span class="data-label">Found:</span>
          <span class="data-value ${data.found ? 'value-warning' : 'value-success'}">${data.found ? 'YES' : 'NO'}</span>
        </div>
      `;
      if (data.found) {
        html += `
          <div class="data-row">
            <span class="data-label">Malware:</span>
            <span class="data-value">${escapeHtml(data.malwareFamily)}</span>
          </div>
          <div class="data-row">
            <span class="data-label">Confidence:</span>
            <span class="data-value">${data.confidence}%</span>
          </div>
        `;
      }
      break;
      
    case 'urlhaus':
      html += `
        <div class="data-row">
          <span class="data-label">Found:</span>
          <span class="data-value ${data.found ? 'value-warning' : 'value-success'}">${data.found ? 'YES' : 'NO'}</span>
        </div>
      `;
      if (data.found) {
        html += `
          <div class="data-row">
            <span class="data-label">URL Count:</span>
            <span class="data-value">${data.urlCount}</span>
          </div>
        `;
        if (data.malwareFamily && data.malwareFamily.length > 0) {
          html += `
            <div class="data-row">
              <span class="data-label">Malware:</span>
              <span class="data-value">${data.malwareFamily.join(', ')}</span>
            </div>
          `;
        }
      }
      break;
      
    case 'urlscanio':
      html += `
        <div class="data-row">
          <span class="data-label">Scan Count:</span>
          <span class="data-value">${data.scanCount}</span>
        </div>
      `;
      if (data.verdicts) {
        html += `
          <div class="data-row">
            <span class="data-label">Verdicts:</span>
            <span class="data-value">
              <span class="value-error">${data.verdicts.malicious} malicious</span>, 
              <span class="value-warning">${data.verdicts.suspicious} suspicious</span>, 
              <span class="value-success">${data.verdicts.clean} clean</span>
            </span>
          </div>
        `;
      }
      break;
      
    case 'shodan':
      if (data.org) html += `<div class="data-row"><span class="data-label">Organization:</span><span class="data-value">${escapeHtml(data.org)}</span></div>`;
      if (data.isp) html += `<div class="data-row"><span class="data-label">ISP:</span><span class="data-value">${escapeHtml(data.isp)}</span></div>`;
      if (data.openPorts && data.openPorts.length > 0) {
        html += `<div class="data-row"><span class="data-label">Open Ports:</span><span class="data-value">${data.openPorts.join(', ')}</span></div>`;
      }
      if (data.vulnerabilities && data.vulnerabilities.length > 0) {
        html += `<div class="data-row"><span class="data-label">Vulnerabilities:</span><span class="data-value value-error">${data.vulnerabilities.length} found</span></div>`;
      }
      break;
      
    case 'alienvaultotx':
      html += `
        <div class="data-row">
          <span class="data-label">Pulse Count:</span>
          <span class="data-value">${data.pulseCount}</span>
        </div>
      `;
      if (data.topPulses && data.topPulses.length > 0) {
        html += `<div class="data-row"><span class="data-label">Top Pulses:</span><span class="data-value">${data.topPulses.slice(0, 2).map(escapeHtml).join(', ')}</span></div>`;
      }
      break;
      
    case 'ipqualityscore':
      html += `
        <div class="data-row">
          <span class="data-label">Fraud Score:</span>
          <span class="data-value ${data.fraudScore > 75 ? 'value-error' : data.fraudScore > 40 ? 'value-warning' : ''}">${data.fraudScore}/100</span>
        </div>
      `;
      const indicators = [];
      if (data.isProxy) indicators.push('Proxy');
      if (data.isVPN) indicators.push('VPN');
      if (data.isTor) indicators.push('Tor');
      if (data.botStatus) indicators.push('Bot');
      if (indicators.length > 0) {
        html += `<div class="data-row"><span class="data-label">Indicators:</span><span class="data-value value-warning">${indicators.join(', ')}</span></div>`;
      }
      break;
      
    case 'whois':
      if (data.organization) html += `<div class="data-row"><span class="data-label">Organization:</span><span class="data-value">${escapeHtml(data.organization)}</span></div>`;
      if (data.registrar) html += `<div class="data-row"><span class="data-label">Registrar:</span><span class="data-value">${escapeHtml(data.registrar)}</span></div>`;
      if (data.registeredDate) html += `<div class="data-row"><span class="data-label">Registered:</span><span class="data-value">${formatDate(data.registeredDate)}</span></div>`;
      if (data.expirationDate) html += `<div class="data-row"><span class="data-label">Expires:</span><span class="data-value">${formatDate(data.expirationDate)}</span></div>`;
      break;
  }
  
  // Add link
  if (data.link) {
    html += `<div class="data-row"><a href="${data.link}" target="_blank" class="source-link">View on ${formatSourceName(sourceKey)} →</a></div>`;
  }
  
  html += '</div>';
  return html;
}

/**
 * Display geolocation section
 */
function displayGeolocation(geo) {
  const content = document.getElementById('geolocationContent');
  content.innerHTML = `
    <div class="geo-info">
      <div class="geo-row">
        <span class="geo-icon">📍</span>
        <span class="geo-text">${escapeHtml(geo.city)}, ${geo.region || ''} ${geo.country || geo.countryCode}</span>
      </div>
      ${geo.coordinates.latitude ? `
        <div class="geo-row">
          <span class="geo-icon">🌐</span>
          <span class="geo-text">${geo.coordinates.latitude.toFixed(4)}, ${geo.coordinates.longitude.toFixed(4)}</span>
        </div>
      ` : ''}
      ${geo.timezone ? `
        <div class="geo-row">
          <span class="geo-icon">🕐</span>
          <span class="geo-text">${geo.timezone}</span>
        </div>
      ` : ''}
      <div class="geo-sources">Sources: ${geo.sources.join(', ')}</div>
    </div>
  `;
  document.getElementById('geolocationSection').style.display = 'block';
}

/**
 * Display historical data section
 */
function displayHistoricalData(history) {
  const content = document.getElementById('historicalContent');
  content.innerHTML = `
    <div class="history-summary">
      <div class="history-stat">
        <div class="stat-label">Previous Scans</div>
        <div class="stat-value">${history.previousScans}</div>
      </div>
      <div class="history-stat">
        <div class="stat-label">Trend</div>
        <div class="stat-value trend-${history.trendDirection}">${history.trendDirection}</div>
      </div>
    </div>
    ${history.scanHistory && history.scanHistory.length > 0 ? `
      <div class="scan-history">
        ${history.scanHistory.slice(0, 3).map(scan => `
          <div class="scan-item">
            <div class="scan-date">${formatTimestamp(scan.timestamp)}</div>
            <div class="scan-threat">Threat: ${scan.threatLevel}</div>
            ${scan.changes ? `<div class="scan-changes">${escapeHtml(scan.changes)}</div>` : ''}
          </div>
        `).join('')}
      </div>
    ` : ''}
  `;
  document.getElementById('historicalSection').style.display = 'block';
}

/**
 * Load analyst workspace data
 */
function loadAnalystWorkspace(workspace) {
  if (!workspace) return;
  
  document.getElementById('caseRef').value = workspace.caseReference || '';
  document.getElementById('analystNotes').value = workspace.notes || '';
  document.getElementById('analysisTags').value = workspace.tags ? workspace.tags.join(', ') : '';
  document.getElementById('bookmarkIndicator').checked = workspace.bookmarked || false;
  document.getElementById('followUpDate').value = workspace.followUpDate || '';
  document.getElementById('analystName').value = workspace.addedBy || '';
}

/**
 * Save analyst workspace
 */
async function saveWorkspace() {
  if (!currentEnrichmentData) return;
  
  const workspace = {
    notes: document.getElementById('analystNotes').value,
    caseReference: document.getElementById('caseRef').value,
    tags: document.getElementById('analysisTags').value.split(',').map(t => t.trim()).filter(Boolean),
    bookmarked: document.getElementById('bookmarkIndicator').checked,
    followUpDate: document.getElementById('followUpDate').value,
    addedBy: document.getElementById('analystName').value
  };
  
  try {
    await chrome.runtime.sendMessage({
      action: 'saveAnalystWorkspace',
      indicator: currentEnrichmentData.indicator,
      workspace: workspace
    });
    
    showNotification('Workspace saved successfully', 'success');
  } catch (error) {
    showNotification('Failed to save workspace: ' + error.message, 'error');
  }
}

/**
 * Toggle source visibility
 */
function toggleSource(sourceKey) {
  const content = document.getElementById(`${sourceKey}-content`);
  const arrow = document.getElementById(`${sourceKey}-arrow`);
  
  if (content.style.display === 'none') {
    content.style.display = 'block';
    arrow.textContent = '▾';
  } else {
    content.style.display = 'none';
    arrow.textContent = '▸';
  }
}

/**
 * Toggle all sources
 */
function toggleAllSources() {
  allSourcesCollapsed = !allSourcesCollapsed;
  
  const contents = document.querySelectorAll('.source-content');
  const arrows = document.querySelectorAll('.source-arrow');
  
  contents.forEach(content => {
    content.style.display = allSourcesCollapsed ? 'none' : 'block';
  });
  
  arrows.forEach(arrow => {
    arrow.textContent = allSourcesCollapsed ? '▸' : '▾';
  });
  
  document.getElementById('collapseAllBtn').textContent = 
    allSourcesCollapsed ? 'Expand All' : 'Collapse All';
}

/**
 * Toggle workspace visibility
 */
function toggleWorkspace() {
  const content = document.getElementById('workspaceContent');
  const header = content.previousElementSibling;
  const arrow = header.querySelector('span');
  
  if (content.style.display === 'none') {
    content.style.display = 'block';
    arrow.textContent = '▾ Analyst Workspace';
  } else {
    content.style.display = 'none';
    arrow.textContent = '▸ Analyst Workspace';
  }
}

/**
 * Export data in specified format
 */
async function exportData(format) {
  if (!currentEnrichmentData) return;
  
  try {
    const response = await chrome.runtime.sendMessage({
      action: 'exportData',
      data: currentEnrichmentData,
      format: format
    });
    
    if (response.error) {
      throw new Error(response.error);
    }
    
    showNotification(`Exported as ${format.toUpperCase()}`, 'success');
  } catch (error) {
    showNotification('Export failed: ' + error.message, 'error');
  }
}

/**
 * Copy JSON to clipboard
 */
async function copyToClipboard() {
  if (!currentEnrichmentData) return;
  
  try {
    const json = JSON.stringify(currentEnrichmentData, null, 2);
    await navigator.clipboard.writeText(json);
    showNotification('Copied to clipboard', 'success');
  } catch (error) {
    showNotification('Copy failed: ' + error.message, 'error');
  }
}

/**
 * Utility functions
 */
function showLoading() {
  document.getElementById('manualInput').style.display = 'none';
  document.getElementById('resultsContainer').style.display = 'none';
  document.getElementById('loadingState').style.display = 'block';
}

function hideLoading() {
  document.getElementById('loadingState').style.display = 'none';
}

function showError(message) {
  const errorEl = document.getElementById('errorMessage');
  errorEl.textContent = message;
  errorEl.style.display = 'block';
}

function hideError() {
  document.getElementById('errorMessage').style.display = 'none';
}

function showNotification(message, type) {
  // Simple notification (could be enhanced with a toast component)
  const notification = document.createElement('div');
  notification.className = `notification notification-${type}`;
  notification.textContent = message;
  notification.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    padding: 12px 20px;
    background: ${type === 'success' ? '#4CAF50' : '#f44336'};
    color: white;
    border-radius: 4px;
    z-index: 10000;
    animation: slideIn 0.3s ease;
  `;
  
  document.body.appendChild(notification);
  
  setTimeout(() => {
    notification.style.animation = 'slideOut 0.3s ease';
    setTimeout(() => notification.remove(), 300);
  }, 3000);
}

function formatType(type) {
  const types = {
    'ipv4': 'IPv4 Address',
    'ipv6': 'IPv6 Address',
    'domain': 'Domain Name'
  };
  return types[type] || type;
}

function formatSourceName(name) {
  // Remove special characters and format nicely
  const formatted = name.replace(/[^a-zA-Z0-9 ]/g, '');
  return formatted.charAt(0).toUpperCase() + formatted.slice(1);
}

function formatDate(dateString) {
  if (!dateString) return 'N/A';
  const date = new Date(dateString);
  return date.toLocaleDateString();
}

function formatTimestamp(timestamp) {
  const date = new Date(timestamp);
  const now = new Date();
  const diff = now - date;
  
  if (diff < 60000) return 'Just now';
  if (diff < 3600000) return `${Math.floor(diff / 60000)}m ago`;
  if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
  if (diff < 604800000) return `${Math.floor(diff / 86400000)}d ago`;
  return date.toLocaleDateString();
}

function escapeHtml(text) {
  if (!text) return '';
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

/**
 * Show history panel
 */
async function showHistory() {
  const result = await chrome.storage.local.get(['queryHistory']);
  let history = result.queryHistory || {};
  
  // Reset corrupted history (if array instead of object)
  if (Array.isArray(history)) {
    console.warn('History storage corrupted (Array detected), resetting...');
    await chrome.storage.local.set({ queryHistory: {} });
    history = {};
  }

  const indicators = Object.keys(history);
  const historyView = document.getElementById('historyView');
  const historyList = document.getElementById('historyList');
  const manualInput = document.getElementById('manualInput');
  const resultsContainer = document.getElementById('resultsContainer');
  
  // Hide other sections, show history
  manualInput.style.display = 'none';
  resultsContainer.style.display = 'none';
  historyView.style.display = 'block';
  
  // Build history content
  historyList.innerHTML = indicators.length === 0 ? 
    '<div class="history-empty"><p>No scan history yet</p></div>' :
    indicators
      .filter(indicator => {
        const data = history[indicator];
        return data && Array.isArray(data.scans) && data.scans.length > 0;
      })
      .sort((a, b) => {
        const dateA = new Date(history[a].lastSeen || 0);
        const dateB = new Date(history[b].lastSeen || 0);
        return dateB - dateA;
      })
      .map(indicator => {
        const data = history[indicator];
        const lastScan = data.scans[0];
        if (!lastScan) return '';
        
        const threatClass = lastScan.threatLevel ? lastScan.threatLevel.toLowerCase() : 'unknown';
        
        return `
          <div class="history-card">
            <div class="history-card-header">
              <span class="history-indicator">${escapeHtml(indicator)}</span>
              <span class="history-badge threat-${threatClass}">${escapeHtml(lastScan.threatLevel || 'UNKNOWN')}</span>
            </div>
            <div class="history-card-meta">
              <span>${formatTimestamp(lastScan.timestamp)}</span>
              <span>•</span>
              <span>${data.scans.length} scan${data.scans.length > 1 ? 's' : ''}</span>
            </div>
            <div class="history-card-actions">
              <button class="btn-rescan" data-indicator="${escapeHtml(indicator)}">🔄 Rescan</button>
              <button class="btn-view" data-indicator="${escapeHtml(indicator)}">👁 View Last</button>
            </div>
          </div>
        `;
      }).join('');
  
  // Back button
  document.getElementById('backFromHistory').onclick = () => {
    historyView.style.display = 'none';
    manualInput.style.display = 'flex';
    if (currentEnrichmentData) {
      resultsContainer.style.display = 'block';
    }
  };
  
  // Rescan buttons
  historyList.querySelectorAll('.btn-rescan').forEach(btn => {
    btn.addEventListener('click', async () => {
      const indicator = btn.dataset.indicator;
      historyView.style.display = 'none';
      manualInput.style.display = 'flex';
      
      const validated = extractIndicator(indicator);
      if (validated && validated.valid) {
        await performEnrichment(validated.value, validated.type);
      }
    });
  });
  
  // View buttons
  historyList.querySelectorAll('.btn-view').forEach(btn => {
    btn.addEventListener('click', () => {
      const indicator = btn.dataset.indicator;
      const data = history[indicator];
      const lastScan = data.scans[0];
      
      if (lastScan && lastScan.results) {
        historyView.style.display = 'none';
        manualInput.style.display = 'flex';
        currentEnrichmentData = lastScan.results;
        displayResults(lastScan.results);
        document.getElementById('indicatorValue').textContent = indicator;
        document.getElementById('indicatorSection').style.display = 'block';
      }
    });
  });
}


