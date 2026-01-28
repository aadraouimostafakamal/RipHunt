# 🎯 RipHunt v2.0 - Threat Intelligence Extension

```
██████╗ ██╗██████╗ ██╗  ██╗██╗   ██╗███╗   ██╗████████╗
██╔══██╗██║██╔══██╗██║  ██║██║   ██║████╗  ██║╚══██╔══╝
██████╔╝██║██████╔╝███████║██║   ██║██╔██╗ ██║   ██║   
██╔══██╗██║██╔═══╝ ██╔══██║██║   ██║██║╚██╗██║   ██║   
██║  ██║██║██║     ██║  ██║╚██████╔╝██║ ╚████║   ██║   
╚═╝  ╚═╝╚═╝╚═╝     ╚═╝  ╚═╝ ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   
```

**Chrome Extension for rapid threat intelligence enrichment**  
Analyze IPs and domains instantly with 9 threat intelligence sources.

---

## ✨ Features v2.0

### 🔍 **Intelligent Threat Analysis**
- **Automated Threat Scoring**: 4-level classification (LOW/MEDIUM/HIGH/CRITICAL)
- **Confidence Scoring**: 0-100% reliability score with penalty calculations
- **Smart Recommendations**: Actionable guidance (Block, Monitor, Allow, Investigate)
- **Key Findings Extraction**: Top 5 most critical threats automatically identified
- **Conflict Detection**: Identifies contradictions between sources (e.g., whitelisted but high fraud score)

### 🌐 **9 Threat Intelligence Sources**
1. **VirusTotal** - 90+ security vendors analysis
2. **AbuseIPDB** - Community abuse reports
3. **Shodan** - Internet-wide port scanning data
4. **AlienVault OTX** - Open Threat Exchange pulses
5. **IPQualityScore** - Fraud & proxy detection
6. **ThreatFox** (abuse.ch) - IOC database
7. **URLhaus** (abuse.ch) - Malware distribution URLs
8. **URLScan.io** - Website security scanning
9. **WHOIS/RDAP** - Domain/IP registration data

### 📊 **Enhanced Data Enrichment**
- **50+ New Data Fields** across all sources
- **Geolocation Consolidation** from multiple sources
- **Historical Tracking** - Last 5 scans per indicator
- **Trend Analysis** - Threat level evolution over time
- **Scan History View** - Browse all previous scans

### 📝 **Analyst Workspace**
- **Investigation Notes** - Editable notes per indicator
- **Case Management** - Link to case/ticket numbers
- **Custom Tagging** - Organize with custom tags
- **Bookmarking** - Mark important indicators
- **Follow-up Dates** - Schedule re-analysis
- **Analyst Attribution** - Track who analyzed what

### 💾 **Multi-Format Exports**
1. **JSON** - Full structured data export
2. **TXT** - Human-readable report format
3. **CSV** - Spreadsheet-compatible (30+ columns)
4. **XML** - Hierarchical structured format

### 🎨 **Minimalist Brutalist UI**
- **Summary-First Design** - Critical info always visible
- **Color-Coded Threat Levels** - Instant visual feedback
- **Collapsible Sources** - Expand only what you need
- **520px Width** - Optimized for content display
- **Clean Typography** - Monospace for technical data

---

## 🚀 Quick Start

### 1. Install Extension
```bash
1. Open Chrome: chrome://extensions/
2. Enable "Developer mode" (top-right toggle)
3. Click "Load unpacked"
4. Select the RipHunt folder
```

### 2. Configure API Keys
Get your FREE API keys (5 minutes):

| Service | Required | Get Key | Notes |
|---------|----------|---------|-------|
| **VirusTotal** | ⚠️ Recommended | [Get Key](https://www.virustotal.com/gui/my-apikey) | 500 requests/day free |
| **AbuseIPDB** | ⚠️ Recommended | [Get Key](https://www.abuseipdb.com/account/api) | 1000 requests/day free |
| **IPQualityScore** | ⚠️ Recommended | [Get Key](https://www.ipqualityscore.com/create-account) | 5000 requests/month free |
| **Shodan** | Optional | [Get Key](https://account.shodan.io/) | 100 results/month free |
| **AlienVault OTX** | Optional | [Get Key](https://otx.alienvault.com/api) | Unlimited free |
| **ThreatFox** | Optional | [Get Key](https://threatfox.abuse.ch/api/) | Requires Auth-Key |
| **URLScan.io** | Optional | [Get Key](https://urlscan.io/user/profile/) | 10,000 requests/month free |
| **URLhaus** | ✅ Free | No key needed | Public API |
| **WHOIS/RDAP** | ✅ Free | No key needed | Public service |

**Add keys to extension:**
1. Click RipHunt icon in Chrome toolbar
2. Click Settings ⚙ button
3. Paste API keys
4. Click "Save API Keys"

### 3. Test It!
```
1. Open test-page.html in Chrome
2. Select "8.8.8.8" or any IP/domain
3. Right-click → "Enrich IP/Domain with RipHunt"
4. View comprehensive threat intelligence! 🎉
```

---

## 📖 Usage Guide

### Context Menu Enrichment
1. **Select** any IP address or domain on a webpage
2. **Right-click** → "Enrich IP/Domain with RipHunt"
3. **View** instant threat intelligence results

### Manual Enrichment
1. Click the **RipHunt icon** in toolbar
2. Enter IP or domain in the input field
3. Click **"Analyze"**
4. Review comprehensive results

### Reading Results

#### Threat Summary (Always Visible)
- **Threat Level Dot**: 
  - 🟢 GREEN = LOW
  - 🟡 YELLOW = MEDIUM
  - 🟠 ORANGE = HIGH
  - 🔴 RED = CRITICAL (with pulse animation)
- **Confidence Score**: Reliability percentage
- **Recommendation**: Actionable guidance
- **Key Findings**: Top 5 critical discoveries
- **Conflicts**: Contradictions detected between sources

#### Intelligence Sources (Collapsible)
- Click on any source to **expand/collapse**
- Each source shows:
  - ✅ Success status or ❌ Error
  - Detailed data specific to that source
  - Links to external analysis pages

#### Geolocation
- Consolidated location data from multiple sources
- City, region, country, coordinates
- Timezone and postal code

#### Analyst Workspace
- Add investigation notes
- Tag indicators (e.g., "phishing", "malware")
- Bookmark important findings
- Set follow-up dates
- Link to case numbers

### Exporting Results

**4 Export Formats Available:**
1. **JSON** - Full data structure
2. **TXT** - Readable report with sections
3. **CSV** - Excel/spreadsheet compatible
4. **XML** - Hierarchical structure

**Quick Copy:**
- Click **📋 Copy** to copy JSON to clipboard

---

## 🏗️ Technical Architecture

### File Structure
```
RipHunt/
├── manifest.json              # Extension configuration
├── background.js              # Service worker (orchestrates all operations)
├── popup.html                 # Main UI structure
├── options.html               # Settings page
├── scripts/
│   ├── popup.js              # UI logic & event handlers
│   └── options.js            # Settings management
├── utils/
│   ├── validators.js         # IP/domain validation
│   ├── api-handler.js        # 9 API integrations (577 lines)
│   ├── threatAnalysis.js     # Threat scoring engine (370 lines)
│   └── exportFormats.js      # Export generators (650 lines)
├── storage/
│   └── history.js            # History & workspace persistence (346 lines)
└── styles/
    ├── popup.css             # Main UI styles (788 lines)
    └── options.css           # Settings styles
```

### Core Modules

**threatAnalysis.js**
- `calculateThreatSummary()` - Main threat scoring
- `calculateThreatLevel()` - 4-level classification logic
- `extractKeyFindings()` - Top 5 threat prioritization
- `detectConflicts()` - Source contradiction detection
- `calculateConfidence()` - Reliability scoring
- `consolidateGeolocation()` - Multi-source location data

**exportFormats.js**
- `generateJSON()` - Full data export
- `generateTXT()` - Human-readable report with ASCII separators
- `generateCSV()` - Flattened 30+ column spreadsheet
- `generateXML()` - Recursive hierarchical structure

**api-handler.js**
- Individual query functions for each of 9 sources
- `enrichIndicator()` - Parallel query orchestration
- Error handling and rate limiting
- Response normalization

**storage/history.js**
- `saveQueryHistory()` - Store last 5 scans (max 100 indicators FIFO)
- `getQueryHistory()` - Retrieve with trend calculation
- `updateAnalystWorkspace()` - Persist notes/tags/bookmarks
- `cleanOldHistory()` - 90-day retention policy

### Threat Level Calculation Logic

```javascript
CRITICAL: 
  - VirusTotal malicious > 20 
  - AbuseIPDB score > 90
  - ThreatFox/URLhaus match found

HIGH:
  - VirusTotal malicious > 5
  - AbuseIPDB score > 50
  - IPQualityScore fraud > 75

MEDIUM:
  - VirusTotal malicious > 0
  - AbuseIPDB score > 25
  - IPQualityScore fraud > 40

LOW:
  - Clean across all sources
```

### Confidence Scoring
```
Base: 100%
- Subtract 10 for each failed/unavailable source
- Subtract 15 for each detected conflict
- Subtract 5 if < 4 sources returned data
Minimum: 0%
```

---

## 🔧 Development

### Prerequisites
- Chrome/Edge/Brave browser
- No build tools required (pure JavaScript)

### Local Testing
```bash
# Load extension
1. chrome://extensions/
2. Developer mode ON
3. Load unpacked → select RipHunt folder

# Test with sample data
Open test-page.html in browser
```

### Debugging
```javascript
// Background script logs
chrome://extensions/ → RipHunt → Service Worker → Inspect

// Popup logs
Right-click extension icon → Inspect popup

// View storage
chrome://extensions/ → RipHunt → Inspect → Application → Storage → Local
```

### Adding New API Sources
1. Add API handler in `utils/api-handler.js`
2. Add to `enrichIndicator()` query array
3. Update `threatAnalysis.js` scoring logic
4. Add UI formatter in `popup.js` `formatSourceData()`
5. Update `exportFormats.js` for exports

---

## 🐛 Troubleshooting

### Extension won't load
- ✅ Check manifest.json is valid JSON
- ✅ Ensure all file paths are correct
- ✅ Look for errors in chrome://extensions/

### API returns errors
- ✅ Verify API key is correct (no extra spaces)
- ✅ Check API rate limits (see provider docs)
- ✅ Test API key directly in browser/Postman
- ✅ Review errors in Service Worker console

### History shows "No scans"
- ✅ Perform at least one scan first
- ✅ Check chrome://extensions/ → RipHunt → Storage → queryHistory
- ✅ Clear storage and re-scan if corrupted

### Export not working
- ✅ Check download permissions in manifest.json
- ✅ Look for errors in popup console (F12)
- ✅ Verify data exists (currentEnrichmentData not null)

### Slow performance
- ✅ Disable unused API sources (remove keys)
- ✅ Check network connection
- ✅ Some APIs have rate limiting delays

---

## 📊 Data Privacy

- ✅ **All data stored locally** - Chrome local storage only
- ✅ **No telemetry** - Zero data sent to external servers (except API queries)
- ✅ **API keys encrypted** - Stored in Chrome's secure storage
- ✅ **History retention** - 90 days max, 100 indicators max (FIFO)
- ✅ **No tracking** - No analytics, no cookies, no external scripts

---

## 📝 Version History

### v2.0.0 (January 2026)
- ✨ Added intelligent threat analysis engine
- ✨ Added 3 new APIs (ThreatFox, URLhaus, URLScan, WHOIS)
- ✨ Enhanced all 6 original APIs with 50+ new fields
- ✨ Added analyst workspace with notes/tags/bookmarks
- ✨ Added 4 export formats (JSON, TXT, CSV, XML)
- ✨ Added scan history with trend analysis
- ✨ Redesigned UI to summary-first minimalist brutalist design
- ✨ Added geolocation consolidation
- ✨ Added conflict detection between sources
- 🔧 Increased popup width from 420px to 520px
- 🔧 Improved error handling across all modules

### v1.0.0 (December 2025)
- 🎉 Initial release
- ✅ 6 threat intelligence sources
- ✅ Context menu integration
- ✅ JSON export
- ✅ Basic minimalist UI

---

## 🤝 Contributing

This is a personal SOC tool. For feature requests or bug reports, please document your findings.

---

## 📜 License

Personal use only. Not for commercial distribution.

---

## 🎓 Credits

**Developed for SOC/Incident Response workflows**  
Built with ❤️ for security analysts who need fast, reliable threat intelligence.

---

## 🔗 Quick Links

- [VirusTotal](https://www.virustotal.com/)
- [AbuseIPDB](https://www.abuseipdb.com/)
- [Shodan](https://www.shodan.io/)
- [AlienVault OTX](https://otx.alienvault.com/)
- [IPQualityScore](https://www.ipqualityscore.com/)
- [ThreatFox](https://threatfox.abuse.ch/)
- [URLhaus](https://urlhaus.abuse.ch/)
- [URLScan.io](https://urlscan.io/)

---

**RipHunt v2.0** - Fast. Comprehensive. Reliable. 🎯
