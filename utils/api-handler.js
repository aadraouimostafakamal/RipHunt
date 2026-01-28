/**
 * API Handler for Threat Intelligence Sources
 * Manages all API calls to various threat intelligence platforms
 */

class ThreatIntelAPI {
  constructor() {
    this.apiKeys = {};
    this.cache = new Map();
    this.cacheTimeout = 5 * 60 * 1000; // 5 minutes cache
  }

  /**
   * Initialize API keys from Chrome storage
   */
  async initializeKeys() {
    return new Promise((resolve) => {
      chrome.storage.local.get(['apiKeys'], (result) => {
        this.apiKeys = result.apiKeys || {};
        resolve();
      });
    });
  }

  /**
   * Check cache for recent results
   */
  getCached(indicator) {
    const cached = this.cache.get(indicator);
    if (cached && Date.now() - cached.timestamp < this.cacheTimeout) {
      return cached.data;
    }
    return null;
  }

  /**
   * Store results in cache
   */
  setCached(indicator, data) {
    this.cache.set(indicator, {
      data,
      timestamp: Date.now()
    });
  }

  /**
   * VirusTotal API - Get IP/domain/URL report
   */
  async queryVirusTotal(indicator, type) {
    if (!this.apiKeys.virustotal) {
      return { error: 'API key not configured', source: 'VirusTotal' };
    }

    try {
      let endpoint;
      if (type === 'domain') {
        endpoint = `https://www.virustotal.com/api/v3/domains/${indicator}`;
      } else if (type === 'ipv4' || type === 'ipv6') {
        endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${indicator}`;
      }

      const response = await fetch(endpoint, {
        headers: {
          'x-apikey': this.apiKeys.virustotal
        }
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      
      // Extract detection names
      const detectionNames = [];
      if (data.data.attributes.last_analysis_results) {
        const results = data.data.attributes.last_analysis_results;
        Object.keys(results).forEach(engine => {
          if (results[engine].category === 'malicious' && results[engine].result) {
            detectionNames.push(results[engine].result);
          }
        });
      }
      
      return {
        source: 'VirusTotal',
        success: true,
        data: {
          malicious: data.data.attributes.last_analysis_stats.malicious,
          suspicious: data.data.attributes.last_analysis_stats.suspicious,
          harmless: data.data.attributes.last_analysis_stats.harmless,
          undetected: data.data.attributes.last_analysis_stats.undetected,
          reputation: data.data.attributes.reputation || 0,
          lastAnalysisDate: data.data.attributes.last_analysis_date ? 
            new Date(data.data.attributes.last_analysis_date * 1000).toISOString() : null,
          asn: data.data.attributes.asn || null,
          asOwner: data.data.attributes.as_owner || null,
          country: data.data.attributes.country || null,
          network: data.data.attributes.network || null,
          regionalInternetRegistry: data.data.attributes.regional_internet_registry || null,
          detectionNames: detectionNames.slice(0, 3), // Top 3 detection names
          link: `https://www.virustotal.com/gui/${type === 'domain' ? 'domain' : 'ip-address'}/${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'VirusTotal' };
    }
  }

  /**
   * AbuseIPDB API - Check IP reputation
   */
  async queryAbuseIPDB(indicator, type) {
    if (!this.apiKeys.abuseipdb) {
      return { error: 'API key not configured', source: 'AbuseIPDB' };
    }

    if (type === 'domain') {
      return { error: 'Domain lookup not supported', source: 'AbuseIPDB' };
    }

    try {
      const params = new URLSearchParams({
        ipAddress: indicator,
        maxAgeInDays: '90',
        verbose: ''
      });

      const response = await fetch(`https://api.abuseipdb.com/api/v2/check?${params}`, {
        headers: {
          'Key': this.apiKeys.abuseipdb,
          'Accept': 'application/json'
        }
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      return {
        source: 'AbuseIPDB',
        success: true,
        data: {
          abuseScore: data.data.abuseConfidenceScore,
          totalReports: data.data.totalReports,
          lastReportedAt: data.data.lastReportedAt,
          distinctReporters: data.data.numDistinctUsers,
          countryCode: data.data.countryCode,
          usageType: data.data.usageType,
          isp: data.data.isp,
          domain: data.data.domain,
          isWhitelisted: data.data.isWhitelisted || false,
          categories: data.data.reports ? 
            [...new Set(data.data.reports.flatMap(r => r.categories))] : [],
          link: `https://www.abuseipdb.com/check/${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'AbuseIPDB' };
    }
  }

  /**
   * Shodan API - Get host information
   */
  async queryShodan(indicator, type) {
    if (!this.apiKeys.shodan) {
      return { error: 'API key not configured', source: 'Shodan' };
    }

    if (type === 'domain') {
      return { error: 'Use IP address for Shodan lookup', source: 'Shodan' };
    }

    try {
      const response = await fetch(
        `https://api.shodan.io/shodan/host/${indicator}?key=${this.apiKeys.shodan}`
      );

      if (!response.ok) {
        if (response.status === 403) {
          throw new Error('Invalid API key or quota exceeded');
        }
        if (response.status === 401) {
          throw new Error('Invalid API key');
        }
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      return {
        source: 'Shodan',
        success: true,
        data: {
          org: data.org || 'N/A',
          asn: data.asn || 'N/A',
          isp: data.isp || 'N/A',
          country: data.country_name || 'N/A',
          countryCode: data.country_code || null,
          city: data.city || 'N/A',
          region: data.region_code || null,
          latitude: data.latitude || null,
          longitude: data.longitude || null,
          openPorts: data.ports || [],
          services: data.data ? data.data.map(s => s.product || s._shodan?.module).filter(Boolean) : [],
          hostnames: data.hostnames || [],
          vulnerabilities: data.vulns ? Object.keys(data.vulns) : [],
          tags: data.tags || [],
          lastUpdate: data.last_update || null,
          link: `https://www.shodan.io/host/${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'Shodan' };
    }
  }

  /**
   * AlienVault OTX API - Get pulse information
   */
  async queryOTX(indicator, type) {
    if (!this.apiKeys.otx) {
      return { error: 'API key not configured', source: 'AlienVault OTX' };
    }

    try {
      const endpoint = type === 'domain' 
        ? `https://otx.alienvault.com/api/v1/indicators/domain/${indicator}/general`
        : `https://otx.alienvault.com/api/v1/indicators/IPv4/${indicator}/general`;

      const response = await fetch(endpoint, {
        headers: {
          'X-OTX-API-KEY': this.apiKeys.otx
        }
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      const pulses = data.pulse_info?.pulses || [];
      const allTags = pulses.flatMap(p => p.tags || []);
      const uniqueTags = [...new Set(allTags)];
      
      return {
        source: 'AlienVault OTX',
        success: true,
        data: {
          pulseCount: data.pulse_info?.count || 0,
          topPulses: pulses.slice(0, 3).map(p => p.name),
          tags: uniqueTags.slice(0, 10),
          reputation: data.reputation || 0,
          indicatorTypes: data.type_title ? [data.type_title] : [],
          firstSeen: pulses.length > 0 ? pulses[pulses.length - 1].created : null,
          lastSeen: pulses.length > 0 ? pulses[0].modified : null,
          link: `https://otx.alienvault.com/indicator/${type === 'domain' ? 'domain' : 'ip'}/${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'AlienVault OTX' };
    }
  }

  /**
   * IPQualityScore API - Fraud and proxy detection
   */
  async queryIPQS(indicator, type) {
    if (!this.apiKeys.ipqualityscore) {
      return { error: 'API key not configured', source: 'IPQualityScore' };
    }

    try {
      const endpoint = type === 'domain'
        ? `https://ipqualityscore.com/api/json/url/${this.apiKeys.ipqualityscore}/${encodeURIComponent(indicator)}`
        : `https://ipqualityscore.com/api/json/ip/${this.apiKeys.ipqualityscore}/${indicator}`;

      const response = await fetch(endpoint);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      return {
        source: 'IPQualityScore',
        success: true,
        data: {
          fraudScore: data.fraud_score || 0,
          isProxy: data.proxy || false,
          isVPN: data.vpn || false,
          isTor: data.tor || false,
          recentAbuse: data.recent_abuse || false,
          botStatus: data.bot_status || false,
          connectionType: data.connection_type || 'N/A',
          abuseVelocity: data.abuse_velocity || 'none',
          operatingSystem: data.operating_system || 'N/A',
          countryCode: data.country_code || 'N/A',
          city: data.city || 'N/A',
          region: data.region || null,
          isp: data.ISP || 'N/A',
          organization: data.organization || 'N/A',
          latitude: data.latitude || null,
          longitude: data.longitude || null,
          timezone: data.timezone || null,
          zipCode: data.zip_code || null
        }
      };
    } catch (error) {
      return { error: error.message, source: 'IPQualityScore' };
    }
  }

  /**
   * ThreatFox API - Malware IOC lookup
   */
  async queryThreatFox(indicator) {
    if (!this.apiKeys.threatfox) {
      return { error: 'Auth-Key not configured', source: 'ThreatFox' };
    }

    try {
      const response = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
        method: 'POST',
        headers: {
          'Auth-Key': this.apiKeys.threatfox,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({
          query: 'search_ioc',
          search_term: indicator
        })
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      return {
        source: 'ThreatFox',
        success: true,
        data: {
          found: data.query_status === 'ok',
          results: data.data || [],
          malwareFamily: data.data?.[0]?.malware || 'N/A',
          confidence: data.data?.[0]?.confidence_level || 0,
          link: `https://threatfox.abuse.ch/browse.php?search=ioc%3A${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'ThreatFox' };
    }
  }

  /**
   * URLhaus API - Malicious URL database
   */
  async queryURLhaus(indicator, type) {
    if (type !== 'domain') {
      return { error: 'Domain lookup only', source: 'URLhaus' };
    }

    try {
      const formData = new FormData();
      formData.append('host', indicator);

      const response = await fetch('https://urlhaus-api.abuse.ch/v1/host/', {
        method: 'POST',
        body: formData
      });

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      
      // Extract malware families and dates from URLs
      const malwareFamilies = data.urls ? 
        [...new Set(data.urls.map(u => u.threat).filter(Boolean))] : [];
      const dates = data.urls ? data.urls.map(u => u.date_added).filter(Boolean) : [];
      
      return {
        source: 'URLhaus',
        success: true,
        data: {
          found: data.query_status === 'ok',
          urlCount: data.url_count || 0,
          malwareFamily: malwareFamilies.slice(0, 5),
          threatType: data.urls?.[0]?.threat_type || 'N/A',
          firstSeen: dates.length > 0 ? dates[dates.length - 1] : null,
          lastSeen: dates.length > 0 ? dates[0] : null,
          blacklists: data.blacklists || {},
          link: `https://urlhaus.abuse.ch/host/${indicator}/`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'URLhaus' };
    }
  }

  /**
   * URLScan.io API - Website scanner
   */
  async queryURLScan(indicator, type) {
    if (!this.apiKeys.urlscan) {
      return { error: 'API key not configured', source: 'URLScan.io' };
    }

    if (type !== 'domain') {
      return { error: 'Domain lookup only', source: 'URLScan.io' };
    }

    try {
      const response = await fetch(
        `https://urlscan.io/api/v1/search/?q=domain:${indicator}`,
        {
          headers: {
            'API-Key': this.apiKeys.urlscan
          }
        }
      );

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      
      // Count verdicts from results
      const results = data.results || [];
      const verdicts = {
        malicious: 0,
        suspicious: 0,
        clean: 0
      };
      const categories = new Set();
      
      results.forEach(result => {
        if (result.verdicts) {
          if (result.verdicts.malicious) verdicts.malicious++;
          if (result.verdicts.suspicious) verdicts.suspicious++;
          if (!result.verdicts.malicious && !result.verdicts.suspicious) verdicts.clean++;
        }
        if (result.page?.tags) {
          result.page.tags.forEach(tag => categories.add(tag));
        }
      });
      
      return {
        source: 'URLScan.io',
        success: true,
        data: {
          scanCount: data.total || 0,
          lastScan: results.length > 0 ? results[0].task?.time : null,
          verdicts: verdicts,
          categories: Array.from(categories).slice(0, 10),
          screenshotUrl: results.length > 0 ? results[0].screenshot : null,
          link: `https://urlscan.io/search/#domain:${indicator}`
        }
      };
    } catch (error) {
      return { error: error.message, source: 'URLScan.io' };
    }
  }

  /**
   * WHOIS/RDAP API - Domain registration info
   */
  async queryWHOIS(indicator, type) {
    try {
      let endpoint;
      if (type === 'domain') {
        endpoint = `https://rdap.org/domain/${indicator}`;
      } else if (type === 'ipv4' || type === 'ipv6') {
        endpoint = `https://rdap.org/ip/${indicator}`;
      } else {
        return { error: 'Unsupported type for WHOIS', source: 'WHOIS' };
      }

      const response = await fetch(endpoint);

      if (!response.ok) {
        throw new Error(`HTTP ${response.status}`);
      }

      const data = await response.json();
      
      // Extract relevant information
      const entities = data.entities || [];
      const registrarEntity = entities.find(e => e.roles?.includes('registrar'));
      const adminEntity = entities.find(e => e.roles?.includes('administrative'));
      
      return {
        source: 'WHOIS',
        success: true,
        data: {
          registrar: registrarEntity?.vcardArray?.[1]?.find(v => v[0] === 'fn')?.[3] || 'N/A',
          organization: data.name || adminEntity?.vcardArray?.[1]?.find(v => v[0] === 'org')?.[3] || 'N/A',
          registeredDate: data.events?.find(e => e.eventAction === 'registration')?.eventDate || null,
          expirationDate: data.events?.find(e => e.eventAction === 'expiration')?.eventDate || null,
          lastUpdated: data.events?.find(e => e.eventAction === 'last changed')?.eventDate || null,
          nameservers: data.nameservers?.map(ns => ns.ldhName || ns.unicodeName).filter(Boolean) || [],
          adminEmail: adminEntity?.vcardArray?.[1]?.find(v => v[0] === 'email')?.[3] || 'N/A',
          dnssec: data.secureDNS?.delegationSigned || false,
          status: data.status || []
        }
      };
    } catch (error) {
      return { error: error.message, source: 'WHOIS' };
    }
  }

  /**
   * Query all sources for an indicator
   */
  async enrichIndicator(indicator, type) {
    // Check cache first
    const cached = this.getCached(indicator);
    if (cached) {
      return cached;
    }

    await this.initializeKeys();

    // Query all applicable sources in parallel
    const queries = [
      this.queryVirusTotal(indicator, type),
      this.queryThreatFox(indicator)
    ];

    // Add IP-specific queries
    if (type === 'ipv4' || type === 'ipv6') {
      queries.push(
        this.queryAbuseIPDB(indicator, type),
        this.queryShodan(indicator, type),
        this.queryOTX(indicator, type),
        this.queryIPQS(indicator, type),
        this.queryWHOIS(indicator, type)
      );
    }

    // Add domain-specific queries
    if (type === 'domain') {
      queries.push(
        this.queryOTX(indicator, type),
        this.queryIPQS(indicator, type),
        this.queryURLhaus(indicator, type),
        this.queryURLScan(indicator, type),
        this.queryWHOIS(indicator, type)
      );
    }

    const results = await Promise.all(queries);

    const enrichmentData = {
      indicator,
      type,
      timestamp: new Date().toISOString(),
      results
    };

    // Cache the results
    this.setCached(indicator, enrichmentData);

    return enrichmentData;
  }
}

// Create singleton instance
const threatIntelAPI = new ThreatIntelAPI();

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
  module.exports = ThreatIntelAPI;
}
