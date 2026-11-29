import crypto from 'node:crypto';
import type {
  PrivacyLensReport,
  ThreatFinding,
  ThreatRadarReport,
} from '../../shared/types/index.ts';
import {
  BLOCKED_EXECUTABLE_EXTENSIONS,
  getLowercaseExtension,
} from '../../shared/validation/transferPolicy.ts';

const TRACKER_SIGNATURES: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /googletagmanager\.com|google-analytics\.com|gtag\(/i, label: 'Google Analytics / GTM' },
  { pattern: /doubleclick\.net|googlesyndication\.com/i, label: 'Google DoubleClick / AdSense' },
  { pattern: /connect\.facebook\.net|fbevents\.js|facebook\.com\/tr/i, label: 'Meta Pixel' },
  { pattern: /hotjar\.com/i, label: 'Hotjar Session Replay' },
  { pattern: /mixpanel\.com/i, label: 'Mixpanel Telemetry' },
  { pattern: /segment\.io|segment\.com\/analytics/i, label: 'Segment Analytics' },
  { pattern: /amplitude\.com/i, label: 'Amplitude Telemetry' },
  { pattern: /tiktok\.com\/i18n\/pixel|analytics\.tiktok\.com/i, label: 'TikTok Pixel' },
  { pattern: /clarity\.ms/i, label: 'Microsoft Clarity' },
  { pattern: /sentry\.io/i, label: 'Sentry Telemetry' },
  { pattern: /scorecardresearch\.com/i, label: 'Comscore Beacon' },
  { pattern: /criteo\.com|taboola\.com|outbrain\.com/i, label: 'Ad Retargeting Network' },
];

const FINGERPRINTING_SIGNATURES: Array<{ pattern: RegExp; api: string }> = [
  { pattern: /\.toDataURL\s*\(|getImageData\s*\(/i, api: 'Canvas 2D Fingerprinting' },
  { pattern: /AudioContext|OfflineAudioContext|createOscillator/i, api: 'WebAudio Fingerprinting' },
  { pattern: /WEBGL_debug_renderer_info|getParameter\s*\(/i, api: 'WebGL Renderer Probe' },
  { pattern: /RTCPeerConnection|webkitRTCPeerConnection/i, api: 'WebRTC IP/ICE Probe' },
  { pattern: /navigator\.plugins|navigator\.hardwareConcurrency|navigator\.deviceMemory/i, api: 'Navigator Hardware Surface' },
];

const TRACKING_QUERY_PARAMS = new Set([
  'utm_source',
  'utm_medium',
  'utm_campaign',
  'utm_term',
  'utm_content',
  'fbclid',
  'gclid',
  'msclkid',
  'mc_cid',
  'mc_eid',
  '_hsenc',
  '_hsmi',
  'igshid',
  'si',
  'yclid',
  'spm',
]);

const SUSPICIOUS_TLDS = new Set(['.zip', '.mov', '.tk', '.ml', '.cf', '.gq', '.ga', '.top', '.xyz', '.click']);
const BRAND_SPOOF_KEYWORDS = ['login', 'verify', 'signin', 'wallet', 'paypal', 'microsoft', 'apple', 'bank', 'account', 'rooh'];

export function sanitizePrivacyUrl(rawUrl: string): { url: string; strippedParams: number } {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { url: rawUrl, strippedParams: 0 };
    }
    let stripped = 0;
    for (const key of Array.from(parsed.searchParams.keys())) {
      if (TRACKING_QUERY_PARAMS.has(key.toLowerCase())) {
        parsed.searchParams.delete(key);
        stripped += 1;
      }
    }
    return { url: parsed.toString(), strippedParams: stripped };
  } catch {
    return { url: rawUrl, strippedParams: 0 };
  }
}

export function analyzePrivacyLens(
  html: string,
  finalUrl: string,
  hasSetCookie = false
): PrivacyLensReport {
  let pageHost = '';
  try {
    pageHost = new URL(finalUrl).hostname.toLowerCase();
  } catch {
    pageHost = '';
  }

  const trackersSet = new Set<string>();
  for (const sig of TRACKER_SIGNATURES) {
    if (sig.pattern.test(html)) {
      trackersSet.add(sig.label);
    }
  }

  const thirdPartySet = new Set<string>();
  let trackerScriptsCount = 0;
  const scriptSrcRe = /<script\b[^>]*\bsrc=["']([^"']+)["']/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptSrcRe.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], finalUrl);
      const host = resolved.hostname.toLowerCase();
      if (pageHost && host !== pageHost && !host.endsWith(`.${pageHost}`)) {
        thirdPartySet.add(host);
        trackerScriptsCount += 1;
      }
    } catch {
      // Ignore malformed script URL
    }
  }

  let thirdPartyFramesCount = 0;
  const frameRe = /<iframe\b[^>]*\bsrc=["']([^"']+)["']/gi;
  while ((m = frameRe.exec(html)) !== null) {
    try {
      const resolved = new URL(m[1], finalUrl);
      const host = resolved.hostname.toLowerCase();
      if (pageHost && host !== pageHost && !host.endsWith(`.${pageHost}`)) {
        thirdPartySet.add(host);
        thirdPartyFramesCount += 1;
      }
    } catch {
      // Ignore invalid frame src
    }
  }

  // Tracking pixel beacons (1x1 or explicit pixel/beacon path)
  const pixelMatches = html.match(/<img\b[^>]*(?:width=["']?1["']?[^>]*height=["']?1["']?|\/pixel|\/beacon|tr\?id=)[^>]*>/gi);
  const trackingPixelsCount = pixelMatches ? pixelMatches.length : 0;

  const fingerprintingApis: string[] = [];
  for (const fp of FINGERPRINTING_SIGNATURES) {
    if (fp.pattern.test(html)) {
      fingerprintingApis.push(fp.api);
    }
  }

  const penalty =
    trackersSet.size * 15 +
    Math.min(trackerScriptsCount, 8) * 5 +
    trackingPixelsCount * 8 +
    fingerprintingApis.length * 10 +
    (hasSetCookie ? 5 : 0);

  let grade: PrivacyLensReport['grade'] = 'A';
  if (penalty >= 75) grade = 'F';
  else if (penalty >= 55) grade = 'D';
  else if (penalty >= 35) grade = 'C';
  else if (penalty >= 15) grade = 'B';

  return {
    grade,
    trackersDetected: Array.from(trackersSet),
    trackerScriptsCount,
    thirdPartyDomains: Array.from(thirdPartySet).slice(0, 16),
    trackingPixelsCount,
    fingerprintingApis,
    thirdPartyFramesCount,
    cookiesHeaderDetected: hasSetCookie,
    analyzedAt: new Date().toISOString(),
  };
}

export function analyzeThreatRadar(
  rawUrl: string,
  html: string,
  contentType = 'text/html'
): ThreatRadarReport {
  const findings: ThreatFinding[] = [];
  let score = 0;

  let parsed: URL | null = null;
  try {
    parsed = new URL(rawUrl);
  } catch {
    parsed = null;
  }

  if (parsed) {
    const host = parsed.hostname.toLowerCase();

    // Punycode / IDN homoglyph risk
    if (host.includes('xn--') || /[^\x00-\x7F]/.test(host)) {
      score += 35;
      findings.push({
        severity: 'high',
        category: 'IDN Homoglyph',
        message: `Hostname "${host}" uses Punycode or non-ASCII characters; verify domain identity carefully.`,
      });
    }

    // Suspicious TLD combined with credential lure terms
    const matchedTld = Array.from(SUSPICIOUS_TLDS).find((tld) => host.endsWith(tld));
    const lowerUrl = rawUrl.toLowerCase();
    const matchedBrandKeyword = BRAND_SPOOF_KEYWORDS.find((kw) => lowerUrl.includes(kw));
    if (matchedTld && matchedBrandKeyword) {
      score += 40;
      findings.push({
        severity: 'high',
        category: 'Phishing Lure Pattern',
        message: `High-risk TLD (${matchedTld}) combined with credential/brand keyword "${matchedBrandKeyword}".`,
      });
    } else if (matchedTld) {
      score += 15;
      findings.push({
        severity: 'warn',
        category: 'Uncommon TLD',
        message: `Domain ends with elevated-abuse TLD (${matchedTld}).`,
      });
    }

    // Insecure HTTP password submission
    if (parsed.protocol === 'http:' && /<input\b[^>]*type=["']?password["']?/i.test(html)) {
      score += 55;
      findings.push({
        severity: 'critical',
        category: 'Insecure Credential Form',
        message: 'Page serves a password field over unencrypted HTTP.',
      });
    }

    // Cross-origin form posting
    const formActionRe = /<form\b[^>]*action=["']([^"']+)["']/gi;
    let fm: RegExpExecArray | null;
    while ((fm = formActionRe.exec(html)) !== null) {
      try {
        const actionUrl = new URL(fm[1], parsed.toString());
        if (actionUrl.hostname.toLowerCase() !== host) {
          score += 25;
          findings.push({
            severity: 'warn',
            category: 'Cross-Origin Form Action',
            message: `Form submits data externally to "${actionUrl.hostname}".`,
          });
          break;
        }
      } catch {
        // Ignore malformed form action
      }
    }
  }

  // Obfuscated inline JS payload heuristic
  if (/eval\s*\(\s*(?:atob|unescape|decodeURIComponent)\s*\(/i.test(html)) {
    score += 30;
    findings.push({
      severity: 'high',
      category: 'Obfuscated Script Pattern',
      message: 'Page contains obfuscated eval(atob(...)) loader pattern (blocked by gateway script stripping).',
    });
  }

  // Direct links to blocked executables
  const hrefRe = /href=["']([^"']+)["']/gi;
  let hm: RegExpExecArray | null;
  let exeLinkFound = false;
  while ((hm = hrefRe.exec(html)) !== null) {
    const ext = getLowercaseExtension(hm[1].split(/[?#]/)[0]);
    if (BLOCKED_EXECUTABLE_EXTENSIONS.has(ext)) {
      exeLinkFound = true;
      break;
    }
  }
  if (exeLinkFound) {
    score += 20;
    findings.push({
      severity: 'warn',
      category: 'Executable Payload Link',
      message: 'Page links to binary/script executables; Download Vault will block or quarantine executables.',
    });
  }

  if (contentType.includes('application/x-msdownload') || contentType.includes('application/x-executable')) {
    score += 65;
    findings.push({
      severity: 'critical',
      category: 'Executable MIME',
      message: `Upstream returned executable MIME type (${contentType}).`,
    });
  }

  const clampedScore = Math.min(100, score);
  let riskLevel: ThreatRadarReport['riskLevel'] = 'low';
  if (clampedScore >= 70) riskLevel = 'critical';
  else if (clampedScore >= 45) riskLevel = 'high';
  else if (clampedScore >= 20) riskLevel = 'medium';

  if (findings.length === 0) {
    findings.push({
      severity: 'info',
      category: 'Clean Scan',
      message: 'No phishing homoglyphs, insecure credential forms, or obfuscated payloads detected.',
    });
  }

  return {
    riskLevel,
    score: clampedScore,
    findings,
    blockedRecommended: clampedScore >= 70,
    analyzedAt: new Date().toISOString(),
  };
}

export function inspectDownloadBuffer(params: {
  filename: string;
  declaredMime: string;
  bytes: Uint8Array;
}): {
  detectedMime: string;
  sha256: string;
  riskLevel: 'safe' | 'suspicious' | 'malicious';
  riskReasons: string[];
} {
  const sha256 = crypto.createHash('sha256').update(params.bytes).digest('hex');
  const reasons: string[] = [];
  let detectedMime = params.declaredMime || 'application/octet-stream';
  let riskLevel: 'safe' | 'suspicious' | 'malicious' = 'safe';

  const ext = getLowercaseExtension(params.filename);
  const b = params.bytes;

  // Check magic bytes
  if (b.length >= 2 && b[0] === 0x4d && b[1] === 0x5a) {
    detectedMime = 'application/x-dosexec';
    riskLevel = 'malicious';
    reasons.push('Windows PE/MZ executable magic header detected.');
  } else if (b.length >= 4 && b[0] === 0x7f && b[1] === 0x45 && b[2] === 0x4c && b[3] === 0x46) {
    detectedMime = 'application/x-executable';
    riskLevel = 'malicious';
    reasons.push('Linux ELF binary executable header detected.');
  } else if (
    b.length >= 4 &&
    ((b[0] === 0xfe && b[1] === 0xed && b[2] === 0xfa && (b[3] === 0xce || b[3] === 0xcf)) ||
      (b[0] === 0xcf && b[1] === 0xfa && b[2] === 0xed && b[3] === 0xfe))
  ) {
    detectedMime = 'application/x-mach-binary';
    riskLevel = 'malicious';
    reasons.push('macOS Mach-O binary header detected.');
  } else if (b.length >= 2 && b[0] === 0x23 && b[1] === 0x21) {
    detectedMime = 'application/x-shellscript';
    riskLevel = 'malicious';
    reasons.push('Executable shebang (#!) script detected.');
  } else if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) {
    detectedMime = 'application/pdf';
  } else if (b.length >= 4 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) {
    detectedMime = 'image/png';
  } else if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) {
    detectedMime = 'image/jpeg';
  } else if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 0x03 && b[3] === 0x04) {
    detectedMime = 'application/zip';
    if (['.docm', '.xlsm', '.pptm', '.jar', '.apk'].includes(ext)) {
      riskLevel = 'malicious';
      reasons.push(`Macro/package ZIP archive (${ext}) blocked.`);
    }
  }

  // HTML smuggling check inside text/unknown files
  const headText = Buffer.from(b.subarray(0, Math.min(2048, b.length))).toString('utf8');
  if (/<script[\s>]/i.test(headText) && !['.html', '.htm'].includes(ext)) {
    if (riskLevel !== 'malicious') riskLevel = 'suspicious';
    reasons.push('Embedded <script> tag detected inside non-HTML payload (HTML smuggling risk).');
  }

  if (BLOCKED_EXECUTABLE_EXTENSIONS.has(ext)) {
    riskLevel = 'malicious';
    reasons.push(`Executable/macro file extension (${ext}) prohibited by Download Vault policy.`);
  }

  if (
    riskLevel === 'safe' &&
    params.declaredMime &&
    detectedMime !== 'application/octet-stream' &&
    params.declaredMime !== 'application/octet-stream' &&
    params.declaredMime.split('/')[0] !== detectedMime.split('/')[0]
  ) {
    riskLevel = 'suspicious';
    reasons.push(`Declared MIME (${params.declaredMime}) differs from magic-byte signature (${detectedMime}).`);
  }

  return {
    detectedMime,
    sha256,
    riskLevel,
    riskReasons: reasons,
  };
}
