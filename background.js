/**
 * Background Service Worker (Manifest V3)
 * Handles context menu creation and message passing
 */

// Import all necessary modules
importScripts(
  'utils/validators.js',
  'utils/api-handler.js',
  'utils/threatAnalysis.js',
  'utils/exportFormats.js',
  'storage/history.js'
);

// Context menu ID
const CONTEXT_MENU_ID = 'riphunt-enrich';

/**
 * Initialize extension on install
 */
chrome.runtime.onInstalled.addListener(() => {
  console.log('RipHunt v2.0 extension installed');
  
  // Create context menu
  chrome.contextMenus.create({
    id: CONTEXT_MENU_ID,
    title: 'Enrich IP/Domain with RipHunt',
    contexts: ['selection']
  });

  // Initialize storage with default values
  chrome.storage.local.get(['apiKeys', 'queryHistory', 'analystWorkspace'], (result) => {
    if (!result.apiKeys) {
      chrome.storage.local.set({
        apiKeys: {
          virustotal: '',
          abuseipdb: '',
          shodan: '',
          otx: '',
          ipqualityscore: '',
          urlscan: '',
          threatfox: ''
        }
      });
    }
    
    if (!result.queryHistory) {
      chrome.storage.local.set({ queryHistory: {} });
    }
    
    if (!result.analystWorkspace) {
      chrome.storage.local.set({ analystWorkspace: {} });
    }
  });
});

/**
 * Handle context menu clicks
 */
chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === CONTEXT_MENU_ID) {
    const selectedText = info.selectionText;
    
    // Validate the selected text
    const indicator = extractIndicator(selectedText);
    
    if (!indicator || !indicator.valid) {
      // Show error notification
      chrome.notifications.create({
        type: 'basic',
        iconUrl: 'icons/icon48.png',
        title: 'Invalid Selection',
        message: 'Please select a valid IP address or domain name.'
      });
      return;
    }

    // Store the current query for the popup to access
    chrome.storage.local.set({
      currentQuery: {
        indicator: indicator.value,
        type: indicator.type,
        timestamp: Date.now(),
        tabId: tab.id,
        url: tab.url
      }
    });

    // Add to query history
    addToHistory(indicator.value, indicator.type);

    // Open the popup window or trigger enrichment
    chrome.action.openPopup();
  }
});

/**
 * Add query to history
 */
function addToHistory(indicator, type) {
  chrome.storage.local.get(['queryHistory'], (result) => {
    let history = result.queryHistory || [];
    
    // Add new entry
    history.unshift({
      indicator,
      type,
      timestamp: Date.now()
    });
    
    // Keep only last 50 queries
    if (history.length > 50) {
      history = history.slice(0, 50);
    }
    
    chrome.storage.local.set({ queryHistory: history });
  });
}

/**
 * Handle messages from content scripts and popup
 */
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'validateIndicator') {
    const indicator = extractIndicator(request.text);
    sendResponse({ indicator });
    return true;
  }

  if (request.action === 'enrichIndicator') {
    // Perform full enrichment with threat analysis
    handleEnrichment(request.indicator, request.type)
      .then(result => sendResponse(result))
      .catch(error => sendResponse({ error: error.message }));
    return true;
  }

  if (request.action === 'getHistory') {
    chrome.storage.local.get(['queryHistory'], (result) => {
      sendResponse({ history: result.queryHistory || {} });
    });
    return true;
  }

  if (request.action === 'clearHistory') {
    chrome.storage.local.set({ queryHistory: {} }, () => {
      sendResponse({ success: true });
    });
    return true;
  }
  
  if (request.action === 'getAnalystWorkspace') {
    getAnalystWorkspace(request.indicator)
      .then(workspace => sendResponse({ workspace }))
      .catch(error => sendResponse({ error: error.message }));
    return true;
  }
  
  if (request.action === 'saveAnalystWorkspace') {
    updateAnalystWorkspace(request.indicator, request.workspace)
      .then(() => sendResponse({ success: true }))
      .catch(error => sendResponse({ error: error.message }));
    return true;
  }

  if (request.action === 'exportData') {
    // Handle export requests
    handleExport(request.data, request.format)
      .then(result => sendResponse(result))
      .catch(error => sendResponse({ error: error.message }));
    return true;
  }

  if (request.action === 'sendToWebhook') {
    // Send data to custom endpoint
    sendToCustomEndpoint(request.endpoint, request.data)
      .then(result => sendResponse(result))
      .catch(error => sendResponse({ error: error.message }));
    return true;
  }
});

/**
 * Handle full enrichment with threat analysis
 */
async function handleEnrichment(indicator, type) {
  const startTime = Date.now();
  
  try {
    // Query all threat intelligence sources
    const enrichmentData = await threatIntelAPI.enrichIndicator(indicator, type);
    const endTime = Date.now();
    
    // Transform results array to object keyed by source name
    const resultsObj = {};
    enrichmentData.results.forEach(result => {
      const sourceName = result.source.toLowerCase().replace(/[^a-z0-9]/g, '');
      resultsObj[sourceName] = result;
    });
    
    // Calculate threat summary
    const summary = calculateThreatSummary(resultsObj, indicator, type);
    
    // Generate metadata
    const metadata = generateMetadata(resultsObj, startTime, endTime);
    
    // Consolidate geolocation
    const geolocation = consolidateGeolocation(resultsObj);
    
    // Get historical data
    const historicalData = await getQueryHistory(indicator);
    
    // Get analyst workspace
    const analystWorkspace = await getAnalystWorkspace(indicator);
    
    // Save to history
    console.log('Saving to history:', indicator, summary.overallThreat);
    await saveQueryHistory(indicator, { summary, results: resultsObj }, summary.overallThreat);
    console.log('History saved successfully');
    
    // Return complete enriched data
    return {
      indicator,
      type,
      timestamp: enrichmentData.timestamp,
      summary,
      metadata,
      geolocation,
      historicalData,
      analystWorkspace,
      results: resultsObj
    };
  } catch (error) {
    console.error('Enrichment error:', error);
    throw error;
  }
}

/**
 * Handle export functionality
 */
async function handleExport(data, format) {
  try {
    let content, mimeType, extension;

    switch (format) {
      case 'json':
        content = JSON.stringify(data, null, 2);
        mimeType = 'application/json';
        extension = 'json';
        break;
        
      case 'txt':
        content = generateTXT(data);
        mimeType = 'text/plain';
        extension = 'txt';
        break;
        
      case 'csv':
        content = generateCSV(data);
        mimeType = 'text/csv';
        extension = 'csv';
        break;
        
      case 'xml':
        content = generateXML(data);
        mimeType = 'application/xml';
        extension = 'xml';
        break;

      case 'txt':
        content = formatAsText(data);
        mimeType = 'text/plain';
        extension = 'txt';
        break;

      case 'xml':
        content = formatAsXML(data);
        mimeType = 'application/xml';
        extension = 'xml';
        break;

      default:
        throw new Error('Unsupported format');
    }

    // Create data URL (Manifest V3 service workers don't support URL.createObjectURL)
    const base64Content = btoa(unescape(encodeURIComponent(content)));
    const dataUrl = `data:${mimeType};base64,${base64Content}`;
    const filename = `riphunt-${data.indicator}-${Date.now()}.${extension}`;

    await chrome.downloads.download({
      url: dataUrl,
      filename: filename,
      saveAs: true
    });

    return { success: true, filename };
  } catch (error) {
    return { error: error.message };
  }
}

/**
 * Format data as plain text
 */
function formatAsText(data) {
  let text = `RipHunt Threat Intelligence Report\n`;
  text += `=${'='.repeat(50)}\n\n`;
  text += `Indicator: ${data.indicator}\n`;
  text += `Type: ${data.type}\n`;
  text += `Timestamp: ${data.timestamp}\n`;
  text += `\n${'='.repeat(50)}\n\n`;

  data.results.forEach(result => {
    text += `\n--- ${result.source} ---\n`;
    
    if (result.error) {
      text += `Error: ${result.error}\n`;
    } else if (result.success) {
      text += formatResultAsText(result);
    }
    
    text += `\n`;
  });

  return text;
}

/**
 * Format individual result as text
 */
function formatResultAsText(result) {
  let text = '';
  
  if (result.data) {
    Object.entries(result.data).forEach(([key, value]) => {
      if (key !== 'link') {
        if (Array.isArray(value)) {
          text += `${key}: ${value.join(', ') || 'None'}\n`;
        } else if (typeof value === 'object') {
          text += `${key}: ${JSON.stringify(value)}\n`;
        } else {
          text += `${key}: ${value}\n`;
        }
      }
    });
    
    if (result.data.link) {
      text += `Link: ${result.data.link}\n`;
    }
  }
  
  return text;
}

/**
 * Format data as XML
 */
function formatAsXML(data) {
  let xml = '<?xml version="1.0" encoding="UTF-8"?>\n';
  xml += '<ThreatIntelligenceReport>\n';
  xml += `  <Indicator>${escapeXML(data.indicator)}</Indicator>\n`;
  xml += `  <Type>${escapeXML(data.type)}</Type>\n`;
  xml += `  <Timestamp>${escapeXML(data.timestamp)}</Timestamp>\n`;
  xml += '  <Results>\n';

  data.results.forEach(result => {
    xml += `    <Source name="${escapeXML(result.source)}">\n`;
    
    if (result.error) {
      xml += `      <Error>${escapeXML(result.error)}</Error>\n`;
    } else if (result.success && result.data) {
      Object.entries(result.data).forEach(([key, value]) => {
        if (Array.isArray(value)) {
          xml += `      <${key}>\n`;
          value.forEach(item => {
            xml += `        <Item>${escapeXML(String(item))}</Item>\n`;
          });
          xml += `      </${key}>\n`;
        } else if (typeof value === 'object') {
          xml += `      <${key}>${escapeXML(JSON.stringify(value))}</${key}>\n`;
        } else {
          xml += `      <${key}>${escapeXML(String(value))}</${key}>\n`;
        }
      });
    }
    
    xml += '    </Source>\n';
  });

  xml += '  </Results>\n';
  xml += '</ThreatIntelligenceReport>';

  return xml;
}

/**
 * Escape XML special characters
 */
function escapeXML(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Send data to custom webhook/endpoint
 */
async function sendToCustomEndpoint(endpoint, data) {
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json'
      },
      body: JSON.stringify(data)
    });

    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }

    return { success: true, status: response.status };
  } catch (error) {
    return { error: error.message };
  }
}

/**
 * Handle extension updates
 */
chrome.runtime.onUpdateAvailable.addListener((details) => {
  console.log('Update available:', details);
});

// Keep service worker alive
chrome.runtime.onConnect.addListener((port) => {
  console.log('Port connected:', port.name);
});
