#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';

const rawUrl = process.argv[2];
const useBrowser = process.argv.includes('--browser');

if (!rawUrl) {
  console.error(JSON.stringify({ error: 'Missing target URL. Usage: node scripts/audit.mjs <url> [--browser]' }));
  process.exit(1);
}

const targetUrl = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;

const USER_AGENT =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

// Helper: safe fetch with timeout
async function safeFetch(url, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'text/html,application/javascript,*/*' },
      redirect: 'follow',
      signal: controller.signal
    });
    const text = await res.text();
    return { ok: res.ok, status: res.status, finalUrl: res.url, text };
  } catch (err) {
    return { ok: false, status: 0, error: err.message, text: '' };
  } finally {
    clearTimeout(timer);
  }
}

// Extract signals from HTML + external TMS JS bundles
async function runStaticAndBundleAudit(url) {
  const result = {
    mode: 'static_and_bundle_inspection',
    targetUrl: url,
    httpStatus: null,
    finalUrl: null,
    botBlocked: false,
    detectedScripts: {
      adobeLaunch: [],
      gtm: [],
      tealium: [],
      segment: [],
      oneTrust: [],
      otherMarTech: []
    },
    extractedConfig: {
      reportSuiteIds: [],
      datastreamIds: [],
      trackingServers: [],
      launchProperty: null,
      launchEnvironment: null,
      launchBuildDate: null,
      detectedAnalyticsStack: [],
      detectedDataLayers: [],
      sampleVariablesOrXdm: []
    },
    errors: []
  };

  const pageRes = await safeFetch(url);
  result.httpStatus = pageRes.status;
  result.finalUrl = pageRes.finalUrl || url;

  if (!pageRes.ok || !pageRes.text) {
    result.botBlocked = pageRes.status === 403 || pageRes.status === 429 || pageRes.status === 503;
    result.errors.push(`Initial fetch failed: status=${pageRes.status} ${pageRes.error || ''}`.trim());
    return result;
  }

  const html = pageRes.text;

  // Check for common WAF / CAPTCHA interstitials
  if (/cf-browser-verification|akamai|perimeterx|px-captcha|Access Denied/i.test(html) && html.length < 15000) {
    result.botBlocked = true;
  }

  // Extract all <script src="..."> URLs
  const scriptSrcMatches = [...html.matchAll(/<script[^>]+src=["']([^"']+)["']/gi)].map((m) => {
    try {
      return new URL(m[1], result.finalUrl).href;
    } catch {
      return m[1];
    }
  });

  // Classify scripts
  for (const src of scriptSrcMatches) {
    if (/assets\.adobedtm\.com|launch-[a-z0-9]+/i.test(src)) result.detectedScripts.adobeLaunch.push(src);
    else if (/googletagmanager\.com\/gtm\.js|googletagmanager\.com\/gtag\/js/i.test(src)) result.detectedScripts.gtm.push(src);
    else if (/tags\.tiqcdn\.com|utag\.js/i.test(src)) result.detectedScripts.tealium.push(src);
    else if (/cdn\.segment\.com|analytics\.min\.js/i.test(src)) result.detectedScripts.segment.push(src);
    else if (/onetrust|otSDKStub|cookielaw\.org/i.test(src)) result.detectedScripts.oneTrust.push(src);
    else if (/contentsquare|quantummetric|fullstory|hotjar|heap|amplitude|mixpanel|adobedc|demdex|omtrdc/i.test(src)) {
      result.detectedScripts.otherMarTech.push(src);
    }
  }

  // Inline HTML checks for Data Layers & SDKs
  if (/window\.adobeDataLayer|adobeDataLayer\s*=/i.test(html)) result.extractedConfig.detectedDataLayers.push('Adobe Client Data Layer (adobeDataLayer)');
  if (/window\.digitalData|digitalData\s*=/i.test(html)) result.extractedConfig.detectedDataLayers.push('W3C digitalData');
  if (/window\.dataLayer|dataLayer\s*=/i.test(html)) result.extractedConfig.detectedDataLayers.push('GTM/Google dataLayer');
  if (/utag_data/i.test(html)) result.extractedConfig.detectedDataLayers.push('Tealium utag_data');
  if (/alloy\s*\(/i.test(html)) result.extractedConfig.detectedAnalyticsStack.push('AEP Web SDK (inline alloy call)');

  // Download & inspect Adobe Launch / Tags bundle if found
  const bundlesToInspect = [
    ...result.detectedScripts.adobeLaunch.slice(0, 2),
    ...result.detectedScripts.gtm.slice(0, 2),
    ...result.detectedScripts.tealium.slice(0, 1)
  ];

  const rsidSet = new Set();
  const datastreamSet = new Set();
  const trackingServerSet = new Set();
  const varsSet = new Set();

  for (const bundleUrl of bundlesToInspect) {
    const jsRes = await safeFetch(bundleUrl, 20000);
    if (!jsRes.ok || !jsRes.text) continue;
    const js = jsRes.text;

    // Adobe Launch metadata
    if (/assets\.adobedtm\.com|launch-/i.test(bundleUrl)) {
      const propMatch = js.match(/property:\s*\{\s*name:\s*["']([^"']+)["']/);
      const envMatch = js.match(/environment:\s*\{\s*stage:\s*["']([^"']+)["']/);
      const buildMatch = js.match(/buildDate:\s*["']([^"']+)["']/);
      if (propMatch) result.extractedConfig.launchProperty = propMatch[1];
      if (envMatch) result.extractedConfig.launchEnvironment = envMatch[1];
      if (buildMatch) result.extractedConfig.launchBuildDate = buildMatch[1];
    }

    // Detect AppMeasurement vs AEP Web SDK vs GA4 inside compiled TMS bundle
    if (/AppMeasurement|s_gi\(|s\.tl\(|s\.t\(/i.test(js)) {
      result.extractedConfig.detectedAnalyticsStack.push('Adobe Analytics (AppMeasurement)');
    }
    if (/alloy\.js|@adobe\/alloy|datastreamId|edgeConfigId|\/ee\/v[12]\//i.test(js)) {
      result.extractedConfig.detectedAnalyticsStack.push('AEP Web SDK (alloy.js)');
    }
    if (/G-[A-Z0-9]{6,12}/g.test(js)) {
      const ga4Ids = js.match(/G-[A-Z0-9]{6,12}/g) || [];
      result.extractedConfig.detectedAnalyticsStack.push(`Google Analytics 4 (${[...new Set(ga4Ids)].slice(0, 5).join(', ')})`);
    }

    // Extract Report Suite IDs (common Launch/AppMeasurement patterns)
    for (const m of js.matchAll(/(?:rsids|account|reportSuites)\s*[:=]\s*["']([a-zA-Z0-9_.,-]+)["']/g)) {
      if (m[1] && m[1].length < 80 && !m[1].includes(' ')) rsidSet.add(m[1]);
    }

    // Extract AEP Datastream / Edge Config IDs (UUID format)
    for (const m of js.matchAll(/(?:datastreamId|edgeConfigId)\s*[:=]\s*["']([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})["']/gi)) {
      datastreamSet.add(m[1]);
    }

    // Extract Tracking Servers (omtrdc.net, adobedc.net, or first-party smetrics/metrics CNAMEs)
    for (const m of js.matchAll(/["']([a-z0-9.-]+\.(?:omtrdc\.net|2o7\.net|adobedc\.net)|(?:smetrics|metrics|data|edge)\.[a-z0-9.-]+\.[a-z]{2,})["']/gi)) {
      trackingServerSet.add(m[1]);
    }

    // Extract sample eVars, props, events, or XDM paths
    for (const m of js.matchAll(/\b(eVar\d{1,3}|prop\d{1,2}|event\d{1,3}|web\.webPageDetails\.[a-zA-Z0-9_]+|commerce\.[a-zA-Z0-9_]+)\b/g)) {
      if (varsSet.size < 40) varsSet.add(m[1]);
    }
  }

  result.extractedConfig.detectedAnalyticsStack = [...new Set(result.extractedConfig.detectedAnalyticsStack)];
  result.extractedConfig.detectedDataLayers = [...new Set(result.extractedConfig.detectedDataLayers)];
  result.extractedConfig.reportSuiteIds = [...rsidSet];
  result.extractedConfig.datastreamIds = [...datastreamSet];
  result.extractedConfig.trackingServers = [...trackingServerSet];
  result.extractedConfig.sampleVariablesOrXdm = [...varsSet];

  return result;
}

// Optional live headless browser inspection (tries Chrome, then Firefox)
async function runLiveBrowserAudit(url) {
  let puppeteer;
  try {
    puppeteer = (await import('puppeteer')).default;
  } catch {
    return { available: false, reason: 'puppeteer package not installed in container' };
  }

  let browser = null;
  let browserUsed = null;

  // Attempt 1: Chrome/Chromium with container sandbox disabled
  try {
    browser = await puppeteer.launch({
      headless: true,
      args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage']
    });
    browserUsed = 'chrome';
  } catch {
    // Attempt 2: Try installing/launching Firefox (bypasses Chromium sandbox/lib issues)
    try {
      execSync('npx puppeteer browsers install firefox', { stdio: 'ignore', timeout: 60000 });
      browser = await puppeteer.launch({ browser: 'firefox', headless: true });
      browserUsed = 'firefox';
    } catch (err) {
      return { available: false, reason: `Browser launch blocked by container OS: ${err.message}` };
    }
  }

  try {
    const page = await browser.newPage();
    await page.setViewport({ width: 1440, height: 900 });
    await page.setUserAgent(USER_AGENT);

    const networkBeacons = [];
    page.on('request', (req) => {
      const reqUrl = req.url();
      if (/\/b\/ss\/|\/ee\/v[12]\/|adobedtm\.com|omtrdc\.net|adobedc\.net|google-analytics\.com\/g\/collect|googletagmanager|tiqcdn\.com|onetrust/i.test(reqUrl)) {
        networkBeacons.push({
          url: reqUrl.slice(0, 500),
          method: req.method(),
          postDataSample: req.postData() ? req.postData().slice(0, 1000) : null
        });
      }
    });

    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await new Promise((r) => setTimeout(r, 4000));

    const runtimeGlobals = await page.evaluate(() => ({
      pageTitle: document.title,
      satelliteBuildInfo: window._satellite?.buildInfo || null,
      satelliteProperty: window._satellite?.property?.name || null,
      appMeasurement: window.s ? { version: window.s.version || null, account: window.s.account || null } : null,
      hasAlloy: typeof window.alloy === 'function',
      adobeDataLayerState:
        typeof window.adobeDataLayer?.getState === 'function'
          ? window.adobeDataLayer.getState()
          : Array.isArray(window.adobeDataLayer)
            ? window.adobeDataLayer.slice(0, 5)
            : null,
      digitalDataKeys: window.digitalData && typeof window.digitalData === 'object' ? Object.keys(window.digitalData) : null,
      hasGtmDataLayer: Array.isArray(window.dataLayer),
      hasOneTrust: typeof window.OneTrust !== 'undefined' || typeof window.OptanonWrapper !== 'undefined'
    }));

    return {
      available: true,
      browserUsed,
      runtimeGlobals,
      networkBeacons: networkBeacons.slice(0, 30)
    };
  } catch (err) {
    return { available: false, reason: `Navigation error: ${err.message}` };
  } finally {
    if (browser) await browser.close();
  }
}

// Main execution
(async () => {
  const staticAudit = await runStaticAndBundleAudit(targetUrl);
  const liveBrowser = useBrowser ? await runLiveBrowserAudit(targetUrl) : { available: false, reason: 'Skipped (--browser not passed)' };

  const finalReport = {
    auditedAt: new Date().toISOString(),
    staticAndBundleAudit: staticAudit,
    liveBrowserAudit: liveBrowser
  };

  const outPath = path.resolve(process.cwd(), 'audit_output.json');
  fs.writeFileSync(outPath, JSON.stringify(finalReport, null, 2));
  console.log(JSON.stringify(finalReport, null, 2));
})();
