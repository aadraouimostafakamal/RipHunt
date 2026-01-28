/**
 * Export Formats Module
 * Handles conversion of threat data to various export formats
 */

/**
 * Generate human-readable TXT format
 */
function generateTXT(data) {
  const lines = [];
  const separator = '=====================================';
  const subseparator = '-------------------------------------';
  
  // Header
  lines.push(separator);
  lines.push('RIPHUNT THREAT INTELLIGENCE REPORT');
  lines.push(separator);
  lines.push('');
  lines.push(`INDICATOR: ${data.indicator}`);
  lines.push(`TYPE: ${formatType(data.type)}`);
  lines.push(`TIMESTAMP: ${formatTimestamp(data.timestamp)}`);
  lines.push('');
  
  // Threat Summary
  if (data.summary) {
    lines.push(subseparator);
    lines.push('THREAT SUMMARY');
    lines.push(subseparator);
    lines.push(`Overall Threat Level: ${data.summary.overallThreat}`);
    lines.push(`Confidence Score: ${data.summary.confidence}%`);
    lines.push(`Recommendation: ${data.summary.recommendation}`);
    lines.push('');
    
    if (data.summary.keyFindings && data.summary.keyFindings.length > 0) {
      lines.push('Key Findings:');
      data.summary.keyFindings.forEach(finding => {
        lines.push(`• ${finding}`);
      });
      lines.push('');
    }
    
    if (data.summary.conflicts && data.summary.conflicts.length > 0) {
      lines.push('Conflicts Detected:');
      data.summary.conflicts.forEach(conflict => {
        lines.push(`⚠ ${conflict}`);
      });
      lines.push('');
    }
  }
  
  // Metadata
  if (data.metadata) {
    lines.push(subseparator);
    lines.push('METADATA');
    lines.push(subseparator);
    lines.push(`Query Duration: ${data.metadata.queryDuration}`);
    lines.push(`Sources Queried: ${data.metadata.sourcesQueried} (${data.metadata.sourcesSuccessful} successful, ${data.metadata.sourcesFailed} failed)`);
    if (data.metadata.failedSources.length > 0) {
      lines.push(`Failed Sources: ${data.metadata.failedSources.join(', ')}`);
    }
    lines.push(`Extension Version: ${data.metadata.extensionVersion}`);
    lines.push('');
  }
  
  // Geolocation
  if (data.geolocation && data.geolocation.city) {
    lines.push(subseparator);
    lines.push('GEOLOCATION');
    lines.push(subseparator);
    lines.push(`Location: ${data.geolocation.city}, ${data.geolocation.region || ''}, ${data.geolocation.country || data.geolocation.countryCode}`);
    if (data.geolocation.coordinates.latitude) {
      lines.push(`Coordinates: ${data.geolocation.coordinates.latitude}, ${data.geolocation.coordinates.longitude}`);
    }
    if (data.geolocation.timezone) {
      lines.push(`Timezone: ${data.geolocation.timezone}`);
    }
    lines.push(`Sources: ${data.geolocation.sources.join(', ')}`);
    lines.push('');
  }
  
  // Intelligence Sources
  lines.push(subseparator);
  lines.push('INTELLIGENCE SOURCES');
  lines.push(subseparator);
  
  const sources = ['virustotal', 'abuseipdb', 'threatfox', 'urlhaus', 'urlscan', 
                   'shodan', 'otx', 'ipqualityscore', 'whois'];
  
  sources.forEach(source => {
    if (data.results && data.results[source]) {
      lines.push('');
      lines.push(`[${source.toUpperCase()}]`);
      if (data.results[source].success) {
        lines.push(...formatSourceData(source, data.results[source].data));
      } else {
        lines.push(`Error: ${data.results[source].error}`);
      }
    }
  });
  
  // Historical Data
  if (data.historicalData && data.historicalData.scanHistory && data.historicalData.scanHistory.length > 0) {
    lines.push('');
    lines.push(subseparator);
    lines.push('SCAN HISTORY');
    lines.push(subseparator);
    lines.push(`First Seen: ${data.historicalData.firstSeen || 'N/A'}`);
    lines.push(`Last Seen: ${data.historicalData.lastSeen || 'N/A'}`);
    lines.push(`Previous Scans: ${data.historicalData.previousScans}`);
    lines.push(`Trend: ${data.historicalData.trendDirection}`);
    lines.push('');
  }
  
  // Analyst Workspace
  if (data.analystWorkspace && (data.analystWorkspace.notes || data.analystWorkspace.caseReference)) {
    lines.push('');
    lines.push(subseparator);
    lines.push('ANALYST NOTES');
    lines.push(subseparator);
    if (data.analystWorkspace.caseReference) {
      lines.push(`Case Reference: ${data.analystWorkspace.caseReference}`);
    }
    if (data.analystWorkspace.tags && data.analystWorkspace.tags.length > 0) {
      lines.push(`Tags: ${data.analystWorkspace.tags.join(', ')}`);
    }
    if (data.analystWorkspace.notes) {
      lines.push(`Notes: ${data.analystWorkspace.notes}`);
    }
    lines.push('');
  }
  
  // Footer
  lines.push(separator);
  lines.push('End of Report');
  lines.push(separator);
  
  return lines.join('\n');
}

/**
 * Format source-specific data for TXT export
 */
function formatSourceData(source, data) {
  const lines = [];
  
  switch (source) {
    case 'virustotal':
      lines.push(`Malicious: ${data.malicious || 0}`);
      lines.push(`Suspicious: ${data.suspicious || 0}`);
      lines.push(`Harmless: ${data.harmless || 0}`);
      lines.push(`Undetected: ${data.undetected || 0}`);
      if (data.reputation !== undefined) lines.push(`Reputation: ${data.reputation}`);
      if (data.detectionNames && data.detectionNames.length > 0) {
        lines.push(`Detections: ${data.detectionNames.join(', ')}`);
      }
      break;
      
    case 'abuseipdb':
      lines.push(`Abuse Score: ${data.abuseScore}%`);
      lines.push(`Total Reports: ${data.totalReports || 0}`);
      if (data.isWhitelisted) lines.push('Status: WHITELISTED');
      if (data.usageType) lines.push(`Usage Type: ${data.usageType}`);
      if (data.isp) lines.push(`ISP: ${data.isp}`);
      break;
      
    case 'threatfox':
      lines.push(`Found: ${data.found ? 'YES' : 'NO'}`);
      if (data.found) {
        lines.push(`Malware Family: ${data.malwareFamily}`);
        lines.push(`Confidence: ${data.confidence}%`);
        lines.push(`Results: ${data.results.length} IOCs`);
      }
      break;
      
    case 'urlhaus':
      lines.push(`Found: ${data.found ? 'YES' : 'NO'}`);
      if (data.found) {
        lines.push(`URL Count: ${data.urlCount}`);
        lines.push(`Malware: ${data.malwareFamily.join(', ')}`);
        lines.push(`Threat Type: ${data.threatType}`);
      }
      break;
      
    case 'urlscan':
      lines.push(`Scan Count: ${data.scanCount || 0}`);
      if (data.verdicts) {
        lines.push(`Malicious: ${data.verdicts.malicious || 0}`);
        lines.push(`Suspicious: ${data.verdicts.suspicious || 0}`);
        lines.push(`Clean: ${data.verdicts.clean || 0}`);
      }
      break;
      
    case 'shodan':
      if (data.org) lines.push(`Organization: ${data.org}`);
      if (data.isp) lines.push(`ISP: ${data.isp}`);
      if (data.asn) lines.push(`ASN: ${data.asn}`);
      if (data.ports && data.ports.length > 0) {
        lines.push(`Open Ports: ${data.ports.join(', ')}`);
      }
      if (data.vulnerabilities && data.vulnerabilities.length > 0) {
        lines.push(`Vulnerabilities: ${data.vulnerabilities.join(', ')}`);
      }
      break;
      
    case 'otx':
      lines.push(`Pulse Count: ${data.pulseCount || 0}`);
      if (data.topPulses && data.topPulses.length > 0) {
        lines.push(`Top Pulses:`);
        data.topPulses.forEach(pulse => lines.push(`  - ${pulse}`));
      }
      if (data.tags && data.tags.length > 0) {
        lines.push(`Tags: ${data.tags.join(', ')}`);
      }
      break;
      
    case 'ipqualityscore':
      lines.push(`Fraud Score: ${data.fraudScore || 0}/100`);
      if (data.isProxy) lines.push('Proxy: YES');
      if (data.isVPN) lines.push('VPN: YES');
      if (data.isTor) lines.push('Tor: YES');
      if (data.botStatus) lines.push('Bot Activity: YES');
      if (data.recentAbuse) lines.push('Recent Abuse: YES');
      break;
      
    case 'whois':
      if (data.registrar) lines.push(`Registrar: ${data.registrar}`);
      if (data.organization) lines.push(`Organization: ${data.organization}`);
      if (data.registeredDate) lines.push(`Registered: ${data.registeredDate}`);
      if (data.expirationDate) lines.push(`Expires: ${data.expirationDate}`);
      break;
  }
  
  if (data.link) lines.push(`Link: ${data.link}`);
  
  return lines;
}

/**
 * Generate CSV format (flattened for spreadsheet)
 */
function generateCSV(data) {
  const rows = [];
  
  // Header row
  const headers = [
    'Indicator', 'Type', 'Timestamp', 'ThreatLevel', 'Confidence', 'Recommendation',
    'VT_Malicious', 'VT_Total', 'VT_Reputation',
    'AbuseIPDB_Score', 'AbuseIPDB_Reports', 'AbuseIPDB_Whitelisted',
    'Shodan_Ports', 'Shodan_Vulns',
    'IPQ_FraudScore', 'IPQ_Proxy', 'IPQ_VPN', 'IPQ_Bot',
    'OTX_Pulses', 'OTX_Tags',
    'ThreatFox_Found', 'ThreatFox_Malware',
    'URLhaus_Found', 'URLhaus_URLs',
    'URLScan_Malicious', 'URLScan_Total',
    'Country', 'City', 'ISP', 'QueryDuration'
  ];
  rows.push(headers.join(','));
  
  // Data row
  const vt = data.results?.virustotal?.data || {};
  const abuse = data.results?.abuseipdb?.data || {};
  const shodan = data.results?.shodan?.data || {};
  const ipq = data.results?.ipqualityscore?.data || {};
  const otx = data.results?.otx?.data || {};
  const tf = data.results?.threatfox?.data || {};
  const uh = data.results?.urlhaus?.data || {};
  const us = data.results?.urlscan?.data || {};
  
  const vtTotal = (vt.malicious || 0) + (vt.suspicious || 0) + (vt.harmless || 0) + (vt.undetected || 0);
  const usTotal = (us.verdicts?.malicious || 0) + (us.verdicts?.suspicious || 0) + (us.verdicts?.clean || 0);
  
  const values = [
    csvEscape(data.indicator),
    data.type,
    data.timestamp,
    data.summary?.overallThreat || '',
    data.summary?.confidence || '',
    csvEscape(data.summary?.recommendation || ''),
    vt.malicious || 0,
    vtTotal,
    vt.reputation || 0,
    abuse.abuseScore || 0,
    abuse.totalReports || 0,
    abuse.isWhitelisted ? 'Yes' : 'No',
    shodan.ports ? csvEscape(shodan.ports.join(';')) : '',
    shodan.vulnerabilities ? csvEscape(shodan.vulnerabilities.join(';')) : '',
    ipq.fraudScore || 0,
    ipq.isProxy ? 'Yes' : 'No',
    ipq.isVPN ? 'Yes' : 'No',
    ipq.botStatus ? 'Yes' : 'No',
    otx.pulseCount || 0,
    otx.tags ? csvEscape(otx.tags.join(';')) : '',
    tf.found ? 'Yes' : 'No',
    csvEscape(tf.malwareFamily || ''),
    uh.found ? 'Yes' : 'No',
    uh.urlCount || 0,
    us.verdicts?.malicious || 0,
    usTotal,
    data.geolocation?.countryCode || '',
    csvEscape(data.geolocation?.city || ''),
    csvEscape(abuse.isp || ipq.isp || ''),
    data.metadata?.queryDuration || ''
  ];
  
  rows.push(values.join(','));
  
  return rows.join('\n');
}

/**
 * Escape CSV values
 */
function csvEscape(value) {
  if (value === null || value === undefined) return '';
  const str = String(value);
  if (str.includes(',') || str.includes('"') || str.includes('\n')) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

/**
 * Generate XML format
 */
function generateXML(data) {
  const lines = [];
  lines.push('<?xml version="1.0" encoding="UTF-8"?>');
  lines.push('<threatIntelligence>');
  
  // Basic info
  lines.push(`  <indicator>${xmlEscape(data.indicator)}</indicator>`);
  lines.push(`  <type>${data.type}</type>`);
  lines.push(`  <timestamp>${data.timestamp}</timestamp>`);
  
  // Summary
  if (data.summary) {
    lines.push('  <summary>');
    lines.push(`    <overallThreat>${data.summary.overallThreat}</overallThreat>`);
    lines.push(`    <confidence>${data.summary.confidence}</confidence>`);
    lines.push(`    <recommendation>${xmlEscape(data.summary.recommendation)}</recommendation>`);
    
    if (data.summary.keyFindings && data.summary.keyFindings.length > 0) {
      lines.push('    <keyFindings>');
      data.summary.keyFindings.forEach(finding => {
        lines.push(`      <finding>${xmlEscape(finding)}</finding>`);
      });
      lines.push('    </keyFindings>');
    }
    
    if (data.summary.conflicts && data.summary.conflicts.length > 0) {
      lines.push('    <conflicts>');
      data.summary.conflicts.forEach(conflict => {
        lines.push(`      <conflict>${xmlEscape(conflict)}</conflict>`);
      });
      lines.push('    </conflicts>');
    }
    
    lines.push('  </summary>');
  }
  
  // Metadata
  if (data.metadata) {
    lines.push('  <metadata>');
    lines.push(`    <queryDuration>${data.metadata.queryDuration}</queryDuration>`);
    lines.push(`    <sourcesQueried>${data.metadata.sourcesQueried}</sourcesQueried>`);
    lines.push(`    <sourcesSuccessful>${data.metadata.sourcesSuccessful}</sourcesSuccessful>`);
    lines.push(`    <sourcesFailed>${data.metadata.sourcesFailed}</sourcesFailed>`);
    lines.push(`    <extensionVersion>${data.metadata.extensionVersion}</extensionVersion>`);
    lines.push('  </metadata>');
  }
  
  // Geolocation
  if (data.geolocation && data.geolocation.city) {
    lines.push('  <geolocation>');
    lines.push(`    <city>${xmlEscape(data.geolocation.city)}</city>`);
    if (data.geolocation.region) lines.push(`    <region>${xmlEscape(data.geolocation.region)}</region>`);
    if (data.geolocation.country) lines.push(`    <country>${xmlEscape(data.geolocation.country)}</country>`);
    lines.push(`    <countryCode>${data.geolocation.countryCode}</countryCode>`);
    if (data.geolocation.coordinates.latitude) {
      lines.push(`    <latitude>${data.geolocation.coordinates.latitude}</latitude>`);
      lines.push(`    <longitude>${data.geolocation.coordinates.longitude}</longitude>`);
    }
    lines.push('  </geolocation>');
  }
  
  // Results
  if (data.results) {
    lines.push('  <results>');
    
    Object.keys(data.results).forEach(source => {
      const result = data.results[source];
      lines.push(`    <${source}>`);
      lines.push(`      <success>${result.success}</success>`);
      
      if (result.success && result.data) {
        lines.push('      <data>');
        lines.push(...xmlFormatData(result.data, '        '));
        lines.push('      </data>');
      } else if (result.error) {
        lines.push(`      <error>${xmlEscape(result.error)}</error>`);
      }
      
      lines.push(`    </${source}>`);
    });
    
    lines.push('  </results>');
  }
  
  lines.push('</threatIntelligence>');
  
  return lines.join('\n');
}

/**
 * Format data object as XML
 */
function xmlFormatData(obj, indent) {
  const lines = [];
  
  Object.keys(obj).forEach(key => {
    const value = obj[key];
    
    if (value === null || value === undefined) return;
    
    if (Array.isArray(value)) {
      if (value.length > 0) {
        lines.push(`${indent}<${key}>`);
        value.forEach(item => {
          if (typeof item === 'object') {
            lines.push(`${indent}  <item>`);
            lines.push(...xmlFormatData(item, indent + '    '));
            lines.push(`${indent}  </item>`);
          } else {
            lines.push(`${indent}  <item>${xmlEscape(String(item))}</item>`);
          }
        });
        lines.push(`${indent}</${key}>`);
      }
    } else if (typeof value === 'object') {
      lines.push(`${indent}<${key}>`);
      lines.push(...xmlFormatData(value, indent + '  '));
      lines.push(`${indent}</${key}>`);
    } else {
      lines.push(`${indent}<${key}>${xmlEscape(String(value))}</${key}>`);
    }
  });
  
  return lines;
}

/**
 * Escape XML special characters
 */
function xmlEscape(str) {
  if (!str) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Format type for display
 */
function formatType(type) {
  const types = {
    'ipv4': 'IPv4 Address',
    'ipv6': 'IPv6 Address',
    'domain': 'Domain Name',
    'url': 'URL'
  };
  return types[type] || type;
}

/**
 * Format timestamp for display
 */
function formatTimestamp(timestamp) {
  const date = new Date(timestamp);
  return date.toUTCString();
}

// Export functions
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    generateTXT,
    generateCSV,
    generateXML
  };
}
