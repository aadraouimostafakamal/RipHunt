/**
 * Threat Analysis Module
 * Calculates threat levels, confidence scores, and detects conflicts
 */

/**
 * Calculate comprehensive threat summary from all API results
 * @param {Object} results - All API results
 * @param {string} indicator - The queried indicator
 * @param {string} type - Indicator type (ipv4, ipv6, domain)
 * @returns {Object} Threat summary object
 */
function calculateThreatSummary(results, indicator, type) {
  const summary = {
    overallThreat: 'LOW',
    confidence: 100,
    recommendation: '',
    keyFindings: [],
    conflicts: []
  };

  // Calculate threat level
  summary.overallThreat = calculateThreatLevel(results);
  
  // Extract key findings
  summary.keyFindings = extractKeyFindings(results);
  
  // Detect conflicts
  summary.conflicts = detectConflicts(results);
  
  // Calculate confidence score
  summary.confidence = calculateConfidence(results, summary.conflicts.length);
  
  // Generate recommendation
  summary.recommendation = generateRecommendation(summary.overallThreat, summary.keyFindings, results);
  
  return summary;
}

/**
 * Calculate overall threat level based on multiple sources
 */
function calculateThreatLevel(results) {
  let threatScore = 0;
  
  // VirusTotal scoring
  if (results.virustotal?.success) {
    const malicious = results.virustotal.data.malicious || 0;
    if (malicious > 20) threatScore = Math.max(threatScore, 4); // CRITICAL
    else if (malicious > 5) threatScore = Math.max(threatScore, 3); // HIGH
    else if (malicious > 0) threatScore = Math.max(threatScore, 2); // MEDIUM
  }
  
  // AbuseIPDB scoring
  if (results.abuseipdb?.success) {
    const abuseScore = results.abuseipdb.data.abuseScore || 0;
    if (abuseScore > 90) threatScore = Math.max(threatScore, 4);
    else if (abuseScore > 50) threatScore = Math.max(threatScore, 3);
    else if (abuseScore > 25) threatScore = Math.max(threatScore, 2);
  }
  
  // ThreatFox scoring (malware IOC = critical)
  if (results.threatfox?.success && results.threatfox.data.found) {
    threatScore = Math.max(threatScore, 4);
  }
  
  // URLhaus scoring (malware URL = critical)
  if (results.urlhaus?.success && results.urlhaus.data.found) {
    threatScore = Math.max(threatScore, 4);
  }
  
  // IPQualityScore fraud scoring
  if (results.ipqualityscore?.success) {
    const fraudScore = results.ipqualityscore.data.fraudScore || 0;
    if (fraudScore > 75) threatScore = Math.max(threatScore, 3);
    else if (fraudScore > 40) threatScore = Math.max(threatScore, 2);
  }
  
  // URLScan.io scoring
  if (results.urlscan?.success) {
    const malicious = results.urlscan.data.verdicts?.malicious || 0;
    if (malicious > 5) threatScore = Math.max(threatScore, 3);
    else if (malicious > 0) threatScore = Math.max(threatScore, 2);
  }
  
  // Map score to threat level
  const levels = ['LOW', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
  return levels[Math.min(threatScore, 4)];
}

/**
 * Extract most important findings from all sources
 */
function extractKeyFindings(results) {
  const findings = [];
  
  // Priority 1: ThreatFox matches (malware IOC)
  if (results.threatfox?.success && results.threatfox.data.found) {
    const data = results.threatfox.data;
    findings.push(`Malware IOC detected: ${data.malwareFamily} (ThreatFox)`);
  }
  
  // Priority 2: URLhaus matches
  if (results.urlhaus?.success && results.urlhaus.data.found) {
    const data = results.urlhaus.data;
    findings.push(`${data.urlCount} malicious URLs found: ${data.malwareFamily.join(', ')} (URLhaus)`);
  }
  
  // Priority 3: VirusTotal detections
  if (results.virustotal?.success) {
    const malicious = results.virustotal.data.malicious || 0;
    const total = (results.virustotal.data.malicious || 0) + 
                  (results.virustotal.data.suspicious || 0) + 
                  (results.virustotal.data.harmless || 0) + 
                  (results.virustotal.data.undetected || 0);
    if (malicious > 0) {
      const names = results.virustotal.data.detectionNames?.slice(0, 2).join(', ') || 'malicious';
      findings.push(`${malicious}/${total} security vendors flagged as ${names} (VirusTotal)`);
    }
  }
  
  // Priority 4: AbuseIPDB high scores
  if (results.abuseipdb?.success) {
    const score = results.abuseipdb.data.abuseScore || 0;
    const reports = results.abuseipdb.data.totalReports || 0;
    if (score > 50) {
      findings.push(`Abuse confidence: ${score}% from ${reports} reports (AbuseIPDB)`);
    } else if (results.abuseipdb.data.isWhitelisted && reports > 1000) {
      findings.push(`${reports} abuse reports but whitelisted (AbuseIPDB)`);
    }
  }
  
  // Priority 5: IPQualityScore fraud indicators
  if (results.ipqualityscore?.success) {
    const data = results.ipqualityscore.data;
    const fraudScore = data.fraudScore || 0;
    if (fraudScore > 75) {
      const indicators = [];
      if (data.isProxy) indicators.push('Proxy');
      if (data.isVPN) indicators.push('VPN');
      if (data.isTor) indicators.push('Tor');
      if (data.botStatus) indicators.push('Bot');
      const indicatorText = indicators.length > 0 ? ` (${indicators.join('/')})` : '';
      findings.push(`Fraud score: ${fraudScore}/100${indicatorText} (IPQualityScore)`);
    }
  }
  
  // Priority 6: AlienVault OTX pulse count
  if (results.otx?.success) {
    const pulseCount = results.otx.data.pulseCount || 0;
    if (pulseCount > 20) {
      findings.push(`Associated with ${pulseCount} threat intelligence pulses (AlienVault OTX)`);
    }
  }
  
  // Priority 7: URLScan verdicts
  if (results.urlscan?.success && results.urlscan.data.verdicts?.malicious > 0) {
    findings.push(`${results.urlscan.data.verdicts.malicious} malicious verdicts (URLScan.io)`);
  }
  
  // Priority 8: Shodan vulnerabilities
  if (results.shodan?.success && results.shodan.data.vulnerabilities?.length > 0) {
    const vulnCount = results.shodan.data.vulnerabilities.length;
    findings.push(`${vulnCount} known vulnerabilities detected (Shodan)`);
  }
  
  // Return top 5 findings
  return findings.slice(0, 5);
}

/**
 * Detect conflicts between different data sources
 */
function detectConflicts(results) {
  const conflicts = [];
  
  // Conflict: Whitelisted but high fraud score
  if (results.abuseipdb?.success && results.abuseipdb.data.isWhitelisted) {
    if (results.ipqualityscore?.success && results.ipqualityscore.data.fraudScore > 75) {
      conflicts.push(`AbuseIPDB whitelisted but IPQualityScore fraud score is ${results.ipqualityscore.data.fraudScore}/100`);
    }
  }
  
  // Conflict: Clean reputation but malicious detections
  if (results.virustotal?.success) {
    const malicious = results.virustotal.data.malicious || 0;
    const reputation = results.virustotal.data.reputation || 0;
    if (malicious > 5 && reputation > 0) {
      conflicts.push(`${malicious} malicious detections but positive reputation score (${reputation})`);
    }
  }
  
  // Conflict: AbuseIPDB clean but other sources indicate threat
  if (results.abuseipdb?.success && results.abuseipdb.data.abuseScore === 0) {
    if (results.virustotal?.success && results.virustotal.data.malicious > 10) {
      conflicts.push('AbuseIPDB clean (0% abuse) but VirusTotal shows significant threats');
    }
  }
  
  // Conflict: Different country codes
  const countries = new Set();
  if (results.virustotal?.success && results.virustotal.data.country) {
    countries.add(results.virustotal.data.country);
  }
  if (results.abuseipdb?.success && results.abuseipdb.data.countryCode) {
    countries.add(results.abuseipdb.data.countryCode);
  }
  if (results.ipqualityscore?.success && results.ipqualityscore.data.countryCode) {
    countries.add(results.ipqualityscore.data.countryCode);
  }
  if (results.shodan?.success && results.shodan.data.country) {
    countries.add(results.shodan.data.country);
  }
  if (countries.size > 2) {
    conflicts.push(`Multiple conflicting country codes detected: ${Array.from(countries).join(', ')}`);
  }
  
  // Conflict: Residential classification for data center IP
  if (results.ipqualityscore?.success && results.ipqualityscore.data.connectionType === 'Residential') {
    if (results.abuseipdb?.success && results.abuseipdb.data.usageType?.includes('Data Center')) {
      conflicts.push('Classified as residential by IPQS but data center by AbuseIPDB');
    }
  }
  
  return conflicts;
}

/**
 * Calculate confidence score based on data availability and conflicts
 */
function calculateConfidence(results, conflictCount) {
  let confidence = 100;
  
  // Count successful and failed sources
  const sources = ['virustotal', 'abuseipdb', 'shodan', 'otx', 'ipqualityscore', 
                   'threatfox', 'urlhaus', 'urlscan', 'whois'];
  
  let successCount = 0;
  let failCount = 0;
  
  sources.forEach(source => {
    if (results[source]) {
      if (results[source].success) {
        successCount++;
      } else {
        failCount++;
      }
    }
  });
  
  // Subtract 10 for each failed/unavailable source
  confidence -= (failCount * 10);
  
  // Subtract 15 for each conflict
  confidence -= (conflictCount * 15);
  
  // Subtract 5 if less than 4 sources returned data
  if (successCount < 4) {
    confidence -= 5;
  }
  
  // Ensure confidence is between 0 and 100
  return Math.max(0, Math.min(100, confidence));
}

/**
 * Generate actionable recommendation based on threat analysis
 */
function generateRecommendation(threatLevel, keyFindings, results) {
  const recommendations = {
    'CRITICAL': 'BLOCK IMMEDIATELY - Critical threat detected',
    'HIGH': 'Block - High risk indicator',
    'MEDIUM': 'Investigate - Suspicious activity detected',
    'LOW': 'Monitor - Low or no threat detected'
  };
  
  let rec = recommendations[threatLevel];
  
  // Add context from key findings
  if (keyFindings.length > 0) {
    const mainThreat = keyFindings[0].toLowerCase();
    if (mainThreat.includes('malware')) {
      rec += ' - Malware IOC confirmed';
    } else if (mainThreat.includes('fraud score')) {
      rec += ' - High fraud score and suspicious characteristics';
    } else if (mainThreat.includes('flagged')) {
      rec += ' - Multiple security vendors flagged';
    } else if (mainThreat.includes('abuse')) {
      rec += ' - High abuse confidence score';
    }
  }
  
  // Add whitelisted note if applicable
  if (results.abuseipdb?.success && results.abuseipdb.data.isWhitelisted) {
    rec += ' (Note: Whitelisted by AbuseIPDB)';
  }
  
  return rec;
}

/**
 * Generate metadata about the query
 */
function generateMetadata(results, startTime, endTime) {
  const sources = ['virustotal', 'abuseipdb', 'shodan', 'otx', 'ipqualityscore', 
                   'threatfox', 'urlhaus', 'urlscan', 'whois'];
  
  let successCount = 0;
  let failCount = 0;
  const failedSources = [];
  
  sources.forEach(source => {
    if (results[source]) {
      if (results[source].success) {
        successCount++;
      } else {
        failCount++;
        failedSources.push(source);
      }
    }
  });
  
  const duration = ((endTime - startTime) / 1000).toFixed(3);
  
  return {
    queryDuration: `${duration}s`,
    sourcesQueried: sources.length,
    sourcesSuccessful: successCount,
    sourcesFailed: failCount,
    failedSources: failedSources,
    exportedAt: new Date().toISOString(),
    extensionVersion: '2.0.0',
    queriedBy: ''
  };
}

/**
 * Consolidate geolocation data from multiple sources
 */
function consolidateGeolocation(results) {
  const geolocation = {
    city: null,
    region: null,
    country: null,
    countryCode: null,
    coordinates: {
      latitude: null,
      longitude: null
    },
    timezone: null,
    postalCode: null,
    sources: []
  };
  
  // Collect data from each source
  const geoData = [];
  
  if (results.ipqualityscore?.success) {
    geoData.push({
      source: 'IPQualityScore',
      city: results.ipqualityscore.data.city,
      region: results.ipqualityscore.data.region,
      country: results.ipqualityscore.data.countryCode,
      countryCode: results.ipqualityscore.data.countryCode,
      latitude: results.ipqualityscore.data.latitude,
      longitude: results.ipqualityscore.data.longitude,
      timezone: results.ipqualityscore.data.timezone,
      postalCode: results.ipqualityscore.data.zipCode
    });
  }
  
  if (results.shodan?.success) {
    geoData.push({
      source: 'Shodan',
      city: results.shodan.data.city,
      region: results.shodan.data.region,
      country: results.shodan.data.country,
      countryCode: results.shodan.data.countryCode,
      latitude: results.shodan.data.latitude,
      longitude: results.shodan.data.longitude
    });
  }
  
  if (results.abuseipdb?.success) {
    geoData.push({
      source: 'AbuseIPDB',
      countryCode: results.abuseipdb.data.countryCode
    });
  }
  
  if (results.virustotal?.success) {
    geoData.push({
      source: 'VirusTotal',
      countryCode: results.virustotal.data.country
    });
  }
  
  // Use majority consensus or first available
  if (geoData.length > 0) {
    // Use most complete source (usually IPQualityScore or Shodan)
    const primarySource = geoData.find(d => d.city && d.latitude) || geoData[0];
    
    geolocation.city = primarySource.city;
    geolocation.region = primarySource.region;
    geolocation.countryCode = primarySource.countryCode;
    geolocation.coordinates.latitude = primarySource.latitude;
    geolocation.coordinates.longitude = primarySource.longitude;
    geolocation.timezone = primarySource.timezone;
    geolocation.postalCode = primarySource.postalCode;
    geolocation.sources = geoData.map(d => d.source);
    
    // Get full country name if available
    if (geolocation.countryCode) {
      geolocation.country = getCountryName(geolocation.countryCode);
    }
  }
  
  return geolocation;
}

/**
 * Convert country code to full name
 */
function getCountryName(code) {
  const countries = {
    'US': 'United States', 'GB': 'United Kingdom', 'CA': 'Canada',
    'DE': 'Germany', 'FR': 'France', 'CN': 'China', 'RU': 'Russia',
    'JP': 'Japan', 'IN': 'India', 'BR': 'Brazil', 'AU': 'Australia',
    'NL': 'Netherlands', 'ES': 'Spain', 'IT': 'Italy', 'KR': 'South Korea',
    'SG': 'Singapore', 'HK': 'Hong Kong', 'SE': 'Sweden', 'CH': 'Switzerland',
    'UA': 'Ukraine', 'PL': 'Poland', 'TR': 'Turkey', 'MY': 'Malaysia'
  };
  return countries[code] || code;
}

// Export functions for use in other modules
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    calculateThreatSummary,
    calculateThreatLevel,
    extractKeyFindings,
    detectConflicts,
    calculateConfidence,
    generateRecommendation,
    generateMetadata,
    consolidateGeolocation
  };
}
