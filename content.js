/**
 * Content Script
 * Runs on all web pages to enable text selection detection
 * Minimal footprint - only activates on user action
 */

// Listen for messages from the background script
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'getSelection') {
    const selectedText = window.getSelection().toString();
    sendResponse({ text: selectedText });
  }
  return true;
});

// Optional: Add visual feedback when text is selected
// This is intentionally minimal to avoid interfering with page content
let lastSelection = '';
let selectionTimeout = null;

document.addEventListener('mouseup', () => {
  clearTimeout(selectionTimeout);
  
  selectionTimeout = setTimeout(() => {
    const selection = window.getSelection().toString().trim();
    
    if (selection && selection !== lastSelection) {
      lastSelection = selection;
      
      // Validate if it's an IP or domain
      chrome.runtime.sendMessage(
        { action: 'validateIndicator', text: selection },
        (response) => {
          if (response && response.indicator && response.indicator.valid) {
            // Could add a subtle visual indicator here if needed
            // For now, we keep it minimal and let the context menu do the work
          }
        }
      );
    }
  }, 100);
});

// Clean up on page unload
window.addEventListener('beforeunload', () => {
  clearTimeout(selectionTimeout);
});

// Inject a minimal CSS for any future UI elements (currently unused)
const style = document.createElement('style');
style.textContent = `
  .riphunt-indicator {
    position: fixed;
    background: #000;
    color: #fff;
    padding: 2px 6px;
    font-size: 11px;
    border-radius: 2px;
    z-index: 999999;
    pointer-events: none;
    opacity: 0;
    transition: opacity 0.2s;
  }
  
  .riphunt-indicator.show {
    opacity: 0.8;
  }
`;
document.head.appendChild(style);

console.log('RipHunt content script loaded');
