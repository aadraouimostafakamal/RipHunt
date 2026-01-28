/**
 * Storage and History Management Module
 * Handles query history and analyst workspace data persistence
 */

/**
 * Save query results to history
 * @param {string} indicator - The queried indicator
 * @param {Object} results - Complete query results with summary
 * @param {string} threatLevel - The calculated threat level
 */
async function saveQueryHistory(indicator, results, threatLevel) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['queryHistory'], (data) => {
      let history = data.queryHistory || {};
      
      // Get existing history for this indicator or create new
      if (!history[indicator]) {
        history[indicator] = {
          scans: [],
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString()
        };
      }
      
      // Add new scan to history
      const scan = {
        timestamp: new Date().toISOString(),
        threatLevel: threatLevel,
        confidence: results.summary?.confidence || 0,
        changes: detectChanges(history[indicator].scans, results),
        results: results  // Store full results for viewing later
      };
      
      history[indicator].scans.unshift(scan);
      history[indicator].lastSeen = scan.timestamp;
      
      // Keep only last 5 scans per indicator
      if (history[indicator].scans.length > 5) {
        history[indicator].scans = history[indicator].scans.slice(0, 5);
      }
      
      // Limit total history to 100 indicators (FIFO)
      const indicatorKeys = Object.keys(history);
      if (indicatorKeys.length > 100) {
        // Sort by lastSeen and keep most recent 100
        const sorted = indicatorKeys
          .map(key => ({ key, lastSeen: history[key].lastSeen }))
          .sort((a, b) => new Date(b.lastSeen) - new Date(a.lastSeen))
          .slice(0, 100);
        
        const newHistory = {};
        sorted.forEach(item => {
          newHistory[item.key] = history[item.key];
        });
        history = newHistory;
      }
      
      chrome.storage.local.set({ queryHistory: history }, () => {
        resolve(history[indicator]);
      });
    });
  });
}

/**
 * Get query history for a specific indicator
 * @param {string} indicator - The indicator to look up
 * @returns {Promise<Object>} Historical data for the indicator
 */
async function getQueryHistory(indicator) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['queryHistory'], (data) => {
      const history = data.queryHistory || {};
      const indicatorHistory = history[indicator] || {
        scans: [],
        firstSeen: null,
        lastSeen: null
      };
      
      // Calculate trend direction
      if (indicatorHistory.scans.length >= 2) {
        indicatorHistory.trendDirection = calculateTrendDirection(indicatorHistory.scans);
      } else {
        indicatorHistory.trendDirection = 'stable';
      }
      
      indicatorHistory.previousScans = indicatorHistory.scans.length;
      
      resolve(indicatorHistory);
    });
  });
}

/**
 * Detect changes between current and previous scan
 */
function detectChanges(previousScans, currentResults) {
  if (!previousScans || previousScans.length === 0) {
    return 'Initial scan';
  }
  
  const lastScan = previousScans[0];
  const changes = [];
  
  // Compare threat levels
  const currentLevel = currentResults.summary?.overallThreat;
  if (lastScan.threatLevel !== currentLevel) {
    changes.push(`Threat level changed from ${lastScan.threatLevel} to ${currentLevel}`);
  }
  
  // Compare confidence
  const currentConfidence = currentResults.summary?.confidence || 0;
  const confidenceDiff = Math.abs(currentConfidence - lastScan.confidence);
  if (confidenceDiff > 10) {
    changes.push(`Confidence ${currentConfidence > lastScan.confidence ? 'increased' : 'decreased'} by ${confidenceDiff}%`);
  }
  
  // Check for new malicious detections
  if (currentResults.results?.virustotal?.success) {
    const currentMalicious = currentResults.results.virustotal.data.malicious || 0;
    // Would need to store previous malicious count, simplified for now
    if (currentMalicious > 10) {
      changes.push(`VirusTotal: ${currentMalicious} malicious detections`);
    }
  }
  
  // Check fraud score changes (if available from previous data)
  if (currentResults.results?.ipqualityscore?.success) {
    const fraudScore = currentResults.results.ipqualityscore.data.fraudScore || 0;
    if (fraudScore > 75) {
      changes.push(`High fraud score: ${fraudScore}/100`);
    }
  }
  
  return changes.length > 0 ? changes.join(', ') : 'No significant changes';
}

/**
 * Calculate trend direction from scan history
 */
function calculateTrendDirection(scans) {
  if (scans.length < 2) return 'stable';
  
  // Map threat levels to numeric values
  const levelValues = {
    'LOW': 1,
    'MEDIUM': 2,
    'HIGH': 3,
    'CRITICAL': 4
  };
  
  const recent = scans.slice(0, 3); // Look at last 3 scans
  const values = recent.map(scan => levelValues[scan.threatLevel] || 1);
  
  // Calculate simple trend
  if (values[0] > values[values.length - 1]) {
    return 'increasing'; // Getting worse (more recent is higher threat)
  } else if (values[0] < values[values.length - 1]) {
    return 'decreasing'; // Getting better
  }
  
  return 'stable';
}

/**
 * Get analyst workspace data for an indicator
 * @param {string} indicator - The indicator to look up
 * @returns {Promise<Object>} Analyst workspace data
 */
async function getAnalystWorkspace(indicator) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['analystWorkspace'], (data) => {
      const workspaces = data.analystWorkspace || {};
      const workspace = workspaces[indicator] || {
        notes: '',
        caseReference: '',
        tags: [],
        bookmarked: false,
        followUpDate: null,
        addedBy: '',
        lastModified: null
      };
      resolve(workspace);
    });
  });
}

/**
 * Update analyst workspace data for an indicator
 * @param {string} indicator - The indicator
 * @param {Object} workspaceData - Updated workspace data
 * @returns {Promise<void>}
 */
async function updateAnalystWorkspace(indicator, workspaceData) {
  return new Promise((resolve) => {
    chrome.storage.local.get(['analystWorkspace'], (data) => {
      const workspaces = data.analystWorkspace || {};
      
      workspaces[indicator] = {
        ...workspaceData,
        lastModified: new Date().toISOString()
      };
      
      // Limit to 200 workspaces (FIFO by lastModified)
      const indicatorKeys = Object.keys(workspaces);
      if (indicatorKeys.length > 200) {
        const sorted = indicatorKeys
          .map(key => ({ key, lastModified: workspaces[key].lastModified }))
          .sort((a, b) => new Date(b.lastModified) - new Date(a.lastModified))
          .slice(0, 200);
        
        const newWorkspaces = {};
        sorted.forEach(item => {
          newWorkspaces[item.key] = workspaces[item.key];
        });
        
        chrome.storage.local.set({ analystWorkspace: newWorkspaces }, resolve);
      } else {
        chrome.storage.local.set({ analystWorkspace: workspaces }, resolve);
      }
    });
  });
}

/**
 * Get all bookmarked indicators
 * @returns {Promise<Array>} List of bookmarked indicators with workspace data
 */
async function getBookmarkedIndicators() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['analystWorkspace'], (data) => {
      const workspaces = data.analystWorkspace || {};
      const bookmarked = [];
      
      Object.keys(workspaces).forEach(indicator => {
        if (workspaces[indicator].bookmarked) {
          bookmarked.push({
            indicator,
            ...workspaces[indicator]
          });
        }
      });
      
      // Sort by lastModified descending
      bookmarked.sort((a, b) => 
        new Date(b.lastModified) - new Date(a.lastModified)
      );
      
      resolve(bookmarked);
    });
  });
}

/**
 * Clear old history entries (older than 90 days)
 * @returns {Promise<number>} Number of entries removed
 */
async function cleanOldHistory() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['queryHistory'], (data) => {
      const history = data.queryHistory || {};
      const ninetyDaysAgo = new Date();
      ninetyDaysAgo.setDate(ninetyDaysAgo.getDate() - 90);
      
      let removedCount = 0;
      const cleanedHistory = {};
      
      Object.keys(history).forEach(indicator => {
        const lastSeen = new Date(history[indicator].lastSeen);
        if (lastSeen >= ninetyDaysAgo) {
          cleanedHistory[indicator] = history[indicator];
        } else {
          removedCount++;
        }
      });
      
      chrome.storage.local.set({ queryHistory: cleanedHistory }, () => {
        resolve(removedCount);
      });
    });
  });
}

/**
 * Export all analyst workspace data
 * @returns {Promise<Object>} All workspace data
 */
async function exportAllWorkspaces() {
  return new Promise((resolve) => {
    chrome.storage.local.get(['analystWorkspace'], (data) => {
      resolve(data.analystWorkspace || {});
    });
  });
}

/**
 * Import workspace data (for backup/restore)
 * @param {Object} workspaceData - Data to import
 * @returns {Promise<void>}
 */
async function importWorkspaces(workspaceData) {
  return new Promise((resolve) => {
    chrome.storage.local.set({ analystWorkspace: workspaceData }, resolve);
  });
}

/**
 * Get storage statistics
 * @returns {Promise<Object>} Storage usage stats
 */
async function getStorageStats() {
  return new Promise((resolve) => {
    chrome.storage.local.get(null, (data) => {
      const stats = {
        totalIndicators: Object.keys(data.queryHistory || {}).length,
        totalWorkspaces: Object.keys(data.analystWorkspace || {}).length,
        bookmarkedCount: 0,
        bytesUsed: JSON.stringify(data).length
      };
      
      // Count bookmarks
      const workspaces = data.analystWorkspace || {};
      Object.values(workspaces).forEach(ws => {
        if (ws.bookmarked) stats.bookmarkedCount++;
      });
      
      resolve(stats);
    });
  });
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    saveQueryHistory,
    getQueryHistory,
    getAnalystWorkspace,
    updateAnalystWorkspace,
    getBookmarkedIndicators,
    cleanOldHistory,
    exportAllWorkspaces,
    importWorkspaces,
    getStorageStats
  };
}
