/**
 * Validation utilities for IP addresses and domain names
 */

/**
 * Validates if a string is a valid IPv4 address
 * @param {string} text - The text to validate
 * @returns {boolean} True if valid IPv4
 */
function isValidIPv4(text) {
  const ipv4Regex = /^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
  return ipv4Regex.test(text.trim());
}

/**
 * Validates if a string is a valid IPv6 address
 * @param {string} text - The text to validate
 * @returns {boolean} True if valid IPv6
 */
function isValidIPv6(text) {
  const ipv6Regex = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])|([0-9a-fA-F]{1,4}:){1,4}:((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
  return ipv6Regex.test(text.trim());
}

/**
 * Validates if a string is a valid domain name
 * @param {string} text - The text to validate
 * @returns {boolean} True if valid domain
 */
function isValidDomain(text) {
  // Domain regex that allows for subdomains, internationalized domains, and various TLDs
  const domainRegex = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;
  const trimmed = text.trim();
  
  // Additional checks
  if (trimmed.length > 253) return false;
  if (trimmed.startsWith('.') || trimmed.endsWith('.')) return false;
  
  return domainRegex.test(trimmed);
}

/**
 * Determines the type of indicator (IP or domain)
 * @param {string} text - The text to check
 * @returns {Object} Object with type and validity
 */
function getIndicatorType(text) {
  const cleaned = text.trim();
  
  if (isValidIPv4(cleaned)) {
    return { type: 'ipv4', value: cleaned, valid: true };
  }
  
  if (isValidIPv6(cleaned)) {
    return { type: 'ipv6', value: cleaned, valid: true };
  }
  
  if (isValidDomain(cleaned)) {
    return { type: 'domain', value: cleaned, valid: true };
  }
  
  return { type: 'unknown', value: cleaned, valid: false };
}

/**
 * Extracts potential IOCs from selected text
 * Handles cases where user selects text with surrounding characters
 * @param {string} text - The selected text
 * @returns {Object|null} Cleaned indicator info or null if invalid
 */
function extractIndicator(text) {
  if (!text || typeof text !== 'string') return null;
  
  // Try the text as-is first
  let result = getIndicatorType(text);
  if (result.valid) return result;
  
  // Try removing common surrounding characters
  const cleaned = text.trim().replace(/^[^\w\d]+|[^\w\d]+$/g, '');
  result = getIndicatorType(cleaned);
  if (result.valid) return result;
  
  // Try extracting IP addresses with regex
  const ipv4Match = text.match(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/);
  if (ipv4Match) {
    return { type: 'ipv4', value: ipv4Match[0], valid: true };
  }
  
  // Try extracting domain
  const domainMatch = text.match(/\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b/);
  if (domainMatch && isValidDomain(domainMatch[0])) {
    return { type: 'domain', value: domainMatch[0], valid: true };
  }
  
  return null;
}

// Export for use in other modules
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    isValidIPv4,
    isValidIPv6,
    isValidDomain,
    getIndicatorType,
    extractIndicator
  };
}
