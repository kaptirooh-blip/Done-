import crypto from 'node:crypto';
import type {
  DeepSearchOperators,
  SearchCategory,
  SearchResponsePayload,
  SearchResultItem,
  SearchSafeMode,
} from '../../shared/types/index.ts';
import { BROWSER_USER_AGENT } from '../media/mediaResolver.ts';

export function parseDeepSearchQuery(rawQuery: string): {
  cleanQuery: string;
  operators: DeepSearchOperators;
} {
  const operators: DeepSearchOperators = {
    exactPhrases: [],
    excludedTerms: [],
    keywords: [],
  };

  let working = rawQuery.trim();

  // Extract quoted exact phrases first
  working = working.replace(/"([^"]+)"/g, (_m, phrase: string) => {
    const clean = phrase.trim();
    if (clean) operators.exactPhrases.push(clean);
    return ' ';
  });

  const tokens = working.split(/\s+/).filter(Boolean);
  const residualKeywords: string[] = [];

  for (const tok of tokens) {
    const lower = tok.toLowerCase();
    if (lower.startsWith('site:') && tok.length > 5) {
      operators.site = tok.slice(5).replace(/^www\./i, '').toLowerCase();
    } else if (lower.startsWith('filetype:') && tok.length > 9) {
      operators.filetype = tok.slice(9).replace(/^\./, '').toLowerCase();
    } else if (lower.startsWith('intitle:') && tok.length > 8) {
      operators.intitle = tok.slice(8).toLowerCase();
    } else if (tok.startsWith('-') && tok.length > 1) {
      operators.excludedTerms.push(tok.slice(1).toLowerCase());
    } else {
      operators.keywords.push(tok);
      residualKeywords.push(tok);
    }
  }

  const cleanParts = [...residualKeywords, ...operators.exactPhrases.map((p) => `"${p}"`)];
  const cleanQuery = cleanParts.join(' ').trim() || rawQuery.trim();
  return { cleanQuery, operators };
}

export function filterSearchResultsByOperators(
  items: SearchResultItem[],
  operators: DeepSearchOperators
): SearchResultItem[] {
  return items.filter((item) => {
    const haystack = `${item.title} ${item.snippet} ${item.url}`.toLowerCase();
    const domain = item.displayDomain.toLowerCase();

    if (operators.site && domain !== operators.site && !domain.endsWith(`.${operators.site}`)) {
      return false;
    }

    if (operators.intitle && !item.title.toLowerCase().includes(operators.intitle)) {
      return false;
    }

    if (operators.filetype) {
      const ft = `.${operators.filetype}`;
      if (!item.url.toLowerCase().includes(ft) && !haystack.includes(operators.filetype)) {
        return false;
      }
    }

    for (const phrase of operators.exactPhrases) {
      if (!haystack.includes(phrase.toLowerCase())) {
        return false;
      }
    }

    for (const ex of operators.excludedTerms) {
      if (haystack.includes(ex.toLowerCase())) {
        return false;
      }
    }

    return true;
  });
}

const CATEGORY_TERMS: Record<SearchCategory, string> = {
  general: '',
  images: '',
  news: '',
  science: '',
  technology: '',
  research: '',
  privacy: 'privacy cryptography security',
};

const REFERENCE_PRIVACY_INDEX: SearchResultItem[] = [
  {
    id: 'ref-eff',
    title: 'Electronic Frontier Foundation — Surveillance Self-Defense',
    url: 'https://ssd.eff.org/',
    displayDomain: 'ssd.eff.org',
    snippet:
      'Independent guides, threat modeling fundamentals, and tools for defending online communications from tracking.',
    category: 'privacy',
    engineSource: 'ROOH Reference Index',
  },
  {
    id: 'ref-tor',
    title: 'The Tor Project — Anonymity & Onion Services Architecture',
    url: 'https://www.torproject.org/',
    displayDomain: 'torproject.org',
    snippet:
      'Open-source onion routing protocol specifications, relay transparency metrics, and network design documentation.',
    category: 'privacy',
    engineSource: 'ROOH Reference Index',
  },
  {
    id: 'ref-mozilla',
    title: 'MDN Web Docs — Open Web Reference',
    url: 'https://developer.mozilla.org/',
    displayDomain: 'developer.mozilla.org',
    snippet:
      'Comprehensive technical documentation for HTML, CSS, JavaScript, WebAuthn, and modern browser security APIs.',
    category: 'technology',
    engineSource: 'ROOH Reference Index',
  },
  {
    id: 'ref-brave',
    title: 'Brave Search — Independent Privacy Search Engine',
    url: 'https://search.brave.com/',
    displayDomain: 'search.brave.com',
    snippet:
      'Independent search index built for speed and zero user profiling.',
    category: 'general',
    engineSource: 'ROOH Reference Index',
  },
];

function extractDomain(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.replace(/^www\./, '');
  } catch {
    return 'web';
  }
}

function decodeHtmlText(input: string): string {
  return input
    .replace(/<[^>]+>/g, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function unwrapDuckDuckGoUrl(rawHref: string): string {
  const decoded = rawHref.replace(/&amp;/gi, '&').trim();
  if (decoded.startsWith('//')) {
    return unwrapDuckDuckGoUrl(`https:${decoded}`);
  }
  try {
    const parsed = new URL(decoded, 'https://html.duckduckgo.com');
    const uddg = parsed.searchParams.get('uddg');
    if (uddg && (uddg.startsWith('http://') || uddg.startsWith('https://'))) {
      return uddg;
    }
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      if (!parsed.hostname.endsWith('duckduckgo.com')) {
        return parsed.toString();
      }
    }
  } catch {
    // Ignore malformed URLs
  }
  return '';
}

export function parseDuckDuckGoHtmlResults(html: string, category: SearchCategory): SearchResultItem[] {
  const items: SearchResultItem[] = [];
  const seen = new Set<string>();

  // DuckDuckGo HTML (<a ... class="result__a" ... href="...">Title</a> ... class="result__snippet">...</a>)
  const anchorRe = /<a\b([^>]*class=["'][^"']*result__a[^"']*["'][^>]*)>([\s\S]*?)<\/a>([\s\S]{0,1200}?)(?=<a\b[^>]*class=["'][^"']*result__a|$)/gi;
  let m: RegExpExecArray | null;
  while ((m = anchorRe.exec(html)) !== null && items.length < 15) {
    const hrefMatch = m[1].match(/\bhref=["']([^"']+)["']/i);
    if (!hrefMatch) continue;
    const url = unwrapDuckDuckGoUrl(hrefMatch[1]);
    const title = decodeHtmlText(m[2]);
    if (!url || !title || seen.has(url)) continue;
    seen.add(url);

    const snippetMatch = m[3].match(/class=["'][^"']*result__snippet[^"']*["'][^>]*>([\s\S]*?)<\/(?:a|div|span)>/i);
    const snippet = snippetMatch ? decodeHtmlText(snippetMatch[1]) : 'Organic web search result.';

    items.push({
      id: `ddgw_${crypto.randomBytes(5).toString('hex')}`,
      title: title.slice(0, 140),
      url,
      displayDomain: extractDomain(url),
      snippet: snippet.slice(0, 280),
      category,
      engineSource: 'DuckDuckGo Web',
    });
  }

  // Fallback for DuckDuckGo Lite (<a rel="nofollow" href="..." class='result-link'>)
  if (items.length === 0) {
    const liteRe = /<a\b([^>]*class=["'][^"']*result-link[^"']*["'][^>]*)>([\s\S]*?)<\/a>/gi;
    while ((m = liteRe.exec(html)) !== null && items.length < 15) {
      const hrefMatch = m[1].match(/\bhref=["']([^"']+)["']/i);
      if (!hrefMatch) continue;
      const url = unwrapDuckDuckGoUrl(hrefMatch[1]);
      const title = decodeHtmlText(m[2]);
      if (!url || !title || seen.has(url)) continue;
      seen.add(url);
      items.push({
        id: `ddgl_${crypto.randomBytes(5).toString('hex')}`,
        title: title.slice(0, 140),
        url,
        displayDomain: extractDomain(url),
        snippet: 'Organic web search result.',
        category,
        engineSource: 'DuckDuckGo Lite',
      });
    }
  }

  return items;
}

export function parseBingHtmlResults(html: string, category: SearchCategory): SearchResultItem[] {
  const items: SearchResultItem[] = [];
  const seen = new Set<string>();
  const algoRe = /<li[^>]+class=["'][^"']*b_algo[^"']*["'][^>]*>([\s\S]*?)<\/li>/gi;
  let m: RegExpExecArray | null;
  while ((m = algoRe.exec(html)) !== null && items.length < 12) {
    const block = m[1];
    const linkMatch = block.match(/<h2[^>]*>[\s\S]*?<a[^>]+href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/i);
    if (!linkMatch) continue;
    const url = linkMatch[1].replace(/&amp;/gi, '&').trim();
    const title = decodeHtmlText(linkMatch[2]);
    if (!url.startsWith('http') || !title || seen.has(url)) continue;
    seen.add(url);

    const snipMatch = block.match(/<p[^>]*>([\s\S]*?)<\/p>/i);
    const snippet = snipMatch ? decodeHtmlText(snipMatch[1]) : 'Web search index result.';

    items.push({
      id: `bing_${crypto.randomBytes(5).toString('hex')}`,
      title: title.slice(0, 140),
      url,
      displayDomain: extractDomain(url),
      snippet: snippet.slice(0, 280),
      category,
      engineSource: 'Bing Web Index',
    });
  }
  return items;
}

export class SearchService {
  async suggest(rawQuery: string): Promise<string[]> {
    const clean = rawQuery.trim().slice(0, 120);
    if (clean.length < 2) return [];
    try {
      const url = new URL('https://ac.duckduckgo.com/ac/');
      url.searchParams.set('q', clean);
      url.searchParams.set('type', 'list');

      const res = await fetch(url.toString(), {
        signal: AbortSignal.timeout(2000),
        headers: {
          'User-Agent': 'ROOH-Search-Gateway/1.0',
          Accept: 'application/json',
        },
      });
      if (!res.ok) return [];
      const data = (await res.json()) as [string, string[]];
      if (Array.isArray(data) && Array.isArray(data[1])) {
        return data[1].slice(0, 7).map((s) => String(s));
      }
      return [];
    } catch {
      return [];
    }
  }

  async search(params: {
    query: string;
    category?: SearchCategory;
    safeMode?: SearchSafeMode;
  }): Promise<SearchResponsePayload> {
    const rawInput = params.query.trim().slice(0, 240);
    let category: SearchCategory = params.category || 'general';
    const safeMode: SearchSafeMode = params.safeMode === 'moderate' ? 'moderate' : 'off';
    let cleanQuery = rawInput;
    let forcedSource: 'wiki' | 'github' | 'hn' | null = null;

    // Strip !bang shortcuts prior to parsing ROOH DEEP SEARCH operators
    if (/^!w\s+/i.test(rawInput)) {
      forcedSource = 'wiki';
      cleanQuery = rawInput.replace(/^!w\s+/i, '').trim();
    } else if (/^!gh\s+/i.test(rawInput)) {
      forcedSource = 'github';
      category = 'technology';
      cleanQuery = rawInput.replace(/^!gh\s+/i, '').trim();
    } else if (/^!hn\s+/i.test(rawInput)) {
      forcedSource = 'hn';
      category = 'news';
      cleanQuery = rawInput.replace(/^!hn\s+/i, '').trim();
    }

    const { cleanQuery: keywordQuery, operators } = parseDeepSearchQuery(cleanQuery);
    const hasStrictOperators = Boolean(
      operators.site ||
        operators.filetype ||
        operators.intitle ||
        operators.exactPhrases.length ||
        operators.excludedTerms.length
    );

    const privacyNotice =
      'ROOH SEARCH sends zero client IP headers and never logs queries to history or user profiles.';

    if (!cleanQuery) {
      return {
        query: '',
        category,
        safeMode,
        backendEngine: process.env.SEARXNG_URL ? 'searxng' : 'multi-web',
        privacyNotice,
        parsedOperators: operators,
        results: [],
      };
    }

    const effectiveSearchString = rawInput.replace(/^!(w|gh|hn)\s+/i, '').trim() || keywordQuery;

    const searxUrl = process.env.SEARXNG_URL?.trim();
    if (searxUrl) {
      try {
        const endpoint = new URL('/search', searxUrl);
        endpoint.searchParams.set('q', cleanQuery);
        endpoint.searchParams.set('format', 'json');
        endpoint.searchParams.set('categories', category === 'privacy' ? 'it' : category);

        const res = await fetch(endpoint.toString(), {
          signal: AbortSignal.timeout(4500),
          headers: { Accept: 'application/json' },
        });

        if (res.ok) {
          const data = (await res.json()) as {
            results?: Array<{ title?: string; url?: string; content?: string; engine?: string }>;
          };
          const mapped = (data.results || [])
            .filter((r) => r.url && r.title)
            .slice(0, 15)
            .map((r) => ({
              id: `sx_${crypto.randomBytes(6).toString('hex')}`,
              title: String(r.title),
              url: String(r.url),
              displayDomain: extractDomain(String(r.url)),
              snippet: String(r.content || 'Result fetched from configured SearXNG instance.'),
              category,
              engineSource: r.engine ? `SearXNG (${r.engine})` : 'SearXNG',
            }));

          const filtered = hasStrictOperators ? filterSearchResultsByOperators(mapped, operators) : mapped;

          return {
            query: rawInput,
            category,
            safeMode,
            backendEngine: 'searxng',
            privacyNotice,
            parsedOperators: operators,
            results: filtered,
          };
        }
      } catch {
        // Fall through to multi-source web gateway
      }
    }

    const results: SearchResultItem[] = [];
    const seenUrls = new Set<string>();
    const addUnique = (item: SearchResultItem) => {
      if (seenUrls.has(item.url)) return;
      seenUrls.add(item.url);
      results.push(item);
    };

    const qLowerClean = cleanQuery.toLowerCase().trim();

    // Direct Web Portal Matcher (instant real web destination for popular services & domains)
    const KNOWN_PORTALS: Record<string, { title: string; url: string; domain: string; snippet: string }> = {
      xvideos: {
        title: 'Xvideos — Free Adult Video Streaming & HD Clips',
        url: 'https://www.xvideos.com/',
        domain: 'xvideos.com',
        snippet: 'Official Xvideos online portal. Watch free streaming video clips with complete zero-IP privacy isolation.',
      },
      youtube: {
        title: 'YouTube — Watch, Stream and Discover Videos',
        url: 'https://www.youtube.com/',
        domain: 'youtube.com',
        snippet: 'Enjoy millions of videos, music, documentaries, and live streams inside the isolated remote container.',
      },
      instagram: {
        title: 'Instagram — Photos, Reels and Creator Community',
        url: 'https://www.instagram.com/',
        domain: 'instagram.com',
        snippet: 'Discover creators, view photo feeds, and browse verified user profiles without persistent local cookies.',
      },
      facebook: {
        title: 'Facebook — Connect and Share with Friends & Pages',
        url: 'https://www.facebook.com/',
        domain: 'facebook.com',
        snippet: 'Official Facebook social portal. Browse pages, updates, and community groups under isolated browser protection.',
      },
      reddit: {
        title: 'Reddit — Dive into Anything & Community Discussions',
        url: 'https://www.reddit.com/',
        domain: 'reddit.com',
        snippet: 'Reddit is a network of communities where people can dive into their interests, hobbies, and passions.',
      },
      pornhub: {
        title: 'Pornhub — Free Streaming Adult Videos & HD Movies',
        url: 'https://www.pornhub.com/',
        domain: 'pornhub.com',
        snippet: 'Watch free adult streaming videos securely inside the isolated remote browser or Universal Player.',
      },
      xhamster: {
        title: 'xHamster — Free HD Streaming Videos',
        url: 'https://xhamster.com/',
        domain: 'xhamster.com',
        snippet: 'Open xHamster video portal directly in ROOH Remote Browser or paste any video URL into Universal Player.',
      },
      xnxx: {
        title: 'XNXX — Free Adult Video Portal',
        url: 'https://www.xnxx.com/',
        domain: 'xnxx.com',
        snippet: 'Watch free XNXX video clips cleanly with isolated proxy streaming.',
      },
      redtube: {
        title: 'RedTube — Streaming Video Portal',
        url: 'https://www.redtube.com/',
        domain: 'redtube.com',
        snippet: 'Watch RedTube streams inline with zero local history or IP leakage.',
      },
      eporner: {
        title: 'EPorner — HD & 4K Streaming Portal',
        url: 'https://www.eporner.com/',
        domain: 'eporner.com',
        snippet: 'Stream high-bitrate videos inline inside Universal Player or Remote Browser.',
      },
      spankbang: {
        title: 'SpankBang — Free Video Streaming Portal',
        url: 'https://spankbang.com/',
        domain: 'spankbang.com',
        snippet: 'Open SpankBang streams cleanly inside the isolated gateway.',
      },
      vimeo: {
        title: 'Vimeo — High-Quality Video Hosting & Creators',
        url: 'https://vimeo.com/',
        domain: 'vimeo.com',
        snippet: 'Watch ad-free creator films and showcases inline.',
      },
      dailymotion: {
        title: 'Dailymotion — Global Video Streaming Portal',
        url: 'https://www.dailymotion.com/',
        domain: 'dailymotion.com',
        snippet: 'Discover news, music, and creator video streams inline.',
      },
      netflix: {
        title: 'Netflix — Watch TV Shows Online, Watch Movies Online',
        url: 'https://www.netflix.com/',
        domain: 'netflix.com',
        snippet: 'Stream movies, television series, and originals directly through your secure cloud browser workspace.',
      },
      twitter: {
        title: 'X / Twitter — Real-time News, Trends & Conversations',
        url: 'https://x.com/',
        domain: 'x.com',
        snippet: 'Stay informed with live global headlines, trending discussions, and updates from creators worldwide.',
      },
      google: {
        title: 'Google — Global Web Search & Information Portal',
        url: 'https://www.google.com/',
        domain: 'google.com',
        snippet: 'Search the world information, including webpages, images, videos and more.',
      },
    };

    const directKey = Object.keys(KNOWN_PORTALS).find((k) => qLowerClean === k || qLowerClean.startsWith(`${k}.com`) || qLowerClean.startsWith(`www.${k}`));
    if (directKey) {
      const p = KNOWN_PORTALS[directKey];
      addUnique({
        id: `portal_${directKey}`,
        title: p.title,
        url: p.url,
        displayDomain: p.domain,
        snippet: p.snippet,
        category,
        engineSource: 'Direct Web Portal',
      });
    } else if (qLowerClean.includes('.') && !qLowerClean.includes(' ')) {
      const formattedUrl = qLowerClean.startsWith('http://') || qLowerClean.startsWith('https://') ? qLowerClean : `https://${qLowerClean}`;
      const domain = extractDomain(formattedUrl);
      addUnique({
        id: `direct_${crypto.randomBytes(4).toString('hex')}`,
        title: `${domain} — Direct Website Portal`,
        url: formattedUrl,
        displayDomain: domain,
        snippet: `Direct navigation destination for ${domain}. Open securely inside the isolated remote container.`,
        category,
        engineSource: 'Direct Web Result',
      });
    }

    const effectiveQuery = CATEGORY_TERMS[category]
      ? `${effectiveSearchString} ${CATEGORY_TERMS[category]}`
      : effectiveSearchString;

    const uaHeaders = {
      Accept: 'application/json',
      'User-Agent': BROWSER_USER_AGENT,
    };

    // Build parallel multi-engine fan-out (Brave API, DuckDuckGo Web, Bing Web, Wikipedia, GitHub, HN)
    const tasks: Array<Promise<void>> = [];
    let usedEngine: SearchResponsePayload['backendEngine'] = 'multi-web';

    // 0A. Brave Search API (when BRAVE_SEARCH_API_KEY is provided)
    const braveApiKey = process.env.BRAVE_SEARCH_API_KEY?.trim();
    if (!forcedSource && braveApiKey) {
      tasks.push(
        (async () => {
          const braveUrl = new URL('https://api.search.brave.com/res/v1/web/search');
          braveUrl.searchParams.set('q', effectiveQuery);
          braveUrl.searchParams.set('count', '12');
          braveUrl.searchParams.set('safesearch', safeMode);
          const res = await fetch(braveUrl.toString(), {
            signal: AbortSignal.timeout(4000),
            headers: {
              Accept: 'application/json',
              'X-Subscription-Token': braveApiKey,
            },
          });
          if (!res.ok) return;
          const json = (await res.json()) as {
            web?: { results?: Array<{ title?: string; url?: string; description?: string }> };
          };
          if ((json.web?.results || []).length > 0) usedEngine = 'brave-api';
          for (const r of json.web?.results || []) {
            if (!r.url || !r.title) continue;
            addUnique({
              id: `brave_${crypto.randomBytes(5).toString('hex')}`,
              title: r.title,
              url: r.url,
              displayDomain: extractDomain(r.url),
              snippet: (r.description || 'Brave Search result.').replace(/<[^>]+>/g, ''),
              category,
              engineSource: 'Brave Search',
            });
          }
        })().catch(() => undefined)
      );
    }

    // 0B. Live DuckDuckGo Web Search (HTML + Lite fallback; kp=-2 unrestricted or kp=1 moderate)
    if (!forcedSource) {
      tasks.push(
        (async () => {
          const kp = safeMode === 'moderate' ? '1' : '-2';
          const ddgHtmlUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(effectiveQuery)}&kp=${kp}`;
          const res = await fetch(ddgHtmlUrl, {
            signal: AbortSignal.timeout(4500),
            headers: {
              'User-Agent': BROWSER_USER_AGENT,
              Accept: 'text/html,application/xhtml+xml',
              'Accept-Language': 'en-US,en;q=0.9',
            },
          });
          if (res.ok) {
            const html = await res.text();
            const parsed = parseDuckDuckGoHtmlResults(html, category);
            for (const item of parsed) addUnique(item);
            if (parsed.length > 0) return;
          }
          const liteRes = await fetch(`https://lite.duckduckgo.com/lite/?q=${encodeURIComponent(effectiveQuery)}&kp=${kp}`, {
            signal: AbortSignal.timeout(4000),
            headers: {
              'User-Agent': BROWSER_USER_AGENT,
              Accept: 'text/html',
            },
          });
          if (liteRes.ok) {
            const liteHtml = await liteRes.text();
            for (const item of parseDuckDuckGoHtmlResults(liteHtml, category)) addUnique(item);
          }
        })().catch(() => undefined)
      );

      // 0C. Live Bing Web Search Index (unrestricted adlt=off when safeMode=off)
      tasks.push(
        (async () => {
          const adlt = safeMode === 'moderate' ? 'moderate' : 'off';
          const bingUrl = `https://www.bing.com/search?q=${encodeURIComponent(effectiveQuery)}&adlt=${adlt}&count=10`;
          const res = await fetch(bingUrl, {
            signal: AbortSignal.timeout(4000),
            headers: {
              'User-Agent': BROWSER_USER_AGENT,
              Accept: 'text/html,application/xhtml+xml',
              'Accept-Language': 'en-US,en;q=0.9',
            },
          });
          if (!res.ok) return;
          const html = await res.text();
          for (const item of parseBingHtmlResults(html, category)) addUnique(item);
        })().catch(() => undefined)
      );
    }

    if (!forcedSource || forcedSource === 'wiki') {
      // 1. DuckDuckGo Instant Answer + Related Topics
      tasks.push(
        (async () => {
          const ddgUrl = new URL('https://api.duckduckgo.com/');
          ddgUrl.searchParams.set('q', effectiveQuery);
          ddgUrl.searchParams.set('format', 'json');
          ddgUrl.searchParams.set('no_html', '1');
          ddgUrl.searchParams.set('skip_disambig', '1');
          const res = await fetch(ddgUrl.toString(), { signal: AbortSignal.timeout(3500), headers: uaHeaders });
          if (!res.ok) return;
          const json = (await res.json()) as {
            Heading?: string;
            AbstractText?: string;
            AbstractURL?: string;
            RelatedTopics?: Array<{
              Text?: string;
              FirstURL?: string;
              Topics?: Array<{ Text?: string; FirstURL?: string }>;
            }>;
          };
          if (json.AbstractURL && json.AbstractText) {
            addUnique({
              id: `ddg_${crypto.randomBytes(5).toString('hex')}`,
              title: json.Heading || cleanQuery,
              url: json.AbstractURL,
              displayDomain: extractDomain(json.AbstractURL),
              snippet: json.AbstractText,
              category,
              engineSource: 'DuckDuckGo Instant',
            });
          }
          for (const item of json.RelatedTopics || []) {
            if (item.FirstURL && item.Text) {
              addUnique({
                id: `ddg_${crypto.randomBytes(5).toString('hex')}`,
                title: item.Text.split(' - ')[0].slice(0, 90),
                url: item.FirstURL,
                displayDomain: extractDomain(item.FirstURL),
                snippet: item.Text,
                category,
                engineSource: 'DuckDuckGo Topic',
              });
            } else if (Array.isArray(item.Topics)) {
              for (const sub of item.Topics) {
                if (sub.FirstURL && sub.Text) {
                  addUnique({
                    id: `ddg_${crypto.randomBytes(5).toString('hex')}`,
                    title: sub.Text.split(' - ')[0].slice(0, 90),
                    url: sub.FirstURL,
                    displayDomain: extractDomain(sub.FirstURL),
                    snippet: sub.Text,
                    category,
                    engineSource: 'DuckDuckGo Topic',
                  });
                }
              }
            }
            if (results.length >= 4) break;
          }
        })().catch(() => undefined)
      );

      // 2. Wikipedia MediaWiki Search
      tasks.push(
        (async () => {
          const wikiUrl = new URL('https://en.wikipedia.org/w/api.php');
          wikiUrl.searchParams.set('action', 'query');
          wikiUrl.searchParams.set('prop', 'extracts|info');
          wikiUrl.searchParams.set('inprop', 'url');
          wikiUrl.searchParams.set('exintro', '1');
          wikiUrl.searchParams.set('explaintext', '1');
          wikiUrl.searchParams.set('generator', 'search');
          wikiUrl.searchParams.set('gsrsearch', cleanQuery);
          wikiUrl.searchParams.set('gsrlimit', '5');
          wikiUrl.searchParams.set('format', 'json');
          const res = await fetch(wikiUrl.toString(), { signal: AbortSignal.timeout(3500), headers: uaHeaders });
          if (!res.ok) return;
          const wikiJson = (await res.json()) as {
            query?: {
              pages?: Record<
                string,
                { title?: string; fullurl?: string; extract?: string; index?: number }
              >;
            };
          };
          const pages = Object.values(wikiJson.query?.pages || {}).sort(
            (a, b) => (a.index ?? 99) - (b.index ?? 99)
          );
          for (const page of pages) {
            if (page.title && page.fullurl) {
              addUnique({
                id: `wiki_${crypto.randomBytes(5).toString('hex')}`,
                title: page.title,
                url: page.fullurl,
                displayDomain: extractDomain(page.fullurl),
                snippet: (page.extract || 'Wikipedia encyclopedia article.').slice(0, 280),
                category,
                engineSource: 'Wikipedia Web',
              });
            }
          }
        })().catch(() => undefined)
      );

      // 3. Wikidata Entity Index (acronyms, universities, brands, orgs)
      tasks.push(
        (async () => {
          const wdUrl = new URL('https://www.wikidata.org/w/api.php');
          wdUrl.searchParams.set('action', 'wbsearchentities');
          wdUrl.searchParams.set('search', cleanQuery);
          wdUrl.searchParams.set('language', 'en');
          wdUrl.searchParams.set('limit', '3');
          wdUrl.searchParams.set('format', 'json');
          const res = await fetch(wdUrl.toString(), { signal: AbortSignal.timeout(3000), headers: uaHeaders });
          if (!res.ok) return;
          const wdJson = (await res.json()) as {
            search?: Array<{ label?: string; description?: string; concepturi?: string; url?: string }>;
          };
          for (const ent of wdJson.search || []) {
            if (!ent.label) continue;
            const target = ent.concepturi || (ent.url ? `https:${ent.url}` : '');
            if (!target) continue;
            addUnique({
              id: `wd_${crypto.randomBytes(5).toString('hex')}`,
              title: ent.label,
              url: target,
              displayDomain: extractDomain(target),
              snippet: ent.description || 'Structured Wikidata entity entry.',
              category,
              engineSource: 'Wikidata Graph',
            });
          }
        })().catch(() => undefined)
      );
    }

    // 4. Hacker News / Web Articles Search (broad tech, news & web URLs)
    if (!forcedSource || forcedSource === 'hn' || category === 'news' || category === 'general' || category === 'technology') {
      tasks.push(
        (async () => {
          const hnUrl = new URL('https://hn.algolia.com/api/v1/search');
          hnUrl.searchParams.set('query', cleanQuery);
          hnUrl.searchParams.set('hitsPerPage', forcedSource === 'hn' ? '8' : '4');
          const res = await fetch(hnUrl.toString(), { signal: AbortSignal.timeout(3000), headers: uaHeaders });
          if (!res.ok) return;
          const hnJson = (await res.json()) as {
            hits?: Array<{ objectID?: string; title?: string; url?: string; story_text?: string; num_comments?: number }>;
          };
          for (const hit of hnJson.hits || []) {
            const target = hit.url || (hit.objectID ? `https://news.ycombinator.com/item?id=${hit.objectID}` : '');
            if (!hit.title || !target) continue;
            addUnique({
              id: `hn_${crypto.randomBytes(5).toString('hex')}`,
              title: hit.title,
              url: target,
              displayDomain: extractDomain(target),
              snippet: (hit.story_text || `Live web article (${hit.num_comments || 0} community comments).`)
                .replace(/<[^>]+>/g, ' ')
                .slice(0, 220),
              category: category === 'general' ? 'news' : category,
              engineSource: 'Web Index (HN)',
            });
          }
        })().catch(() => undefined)
      );
    }

    // 5. GitHub Repositories (open source, developer tools, browser/cloud software)
    if (!forcedSource || forcedSource === 'github' || category === 'technology' || category === 'privacy') {
      tasks.push(
        (async () => {
          const ghUrl = new URL('https://api.github.com/search/repositories');
          ghUrl.searchParams.set('q', cleanQuery);
          ghUrl.searchParams.set('per_page', forcedSource === 'github' ? '6' : '3');
          const res = await fetch(ghUrl.toString(), { signal: AbortSignal.timeout(3000), headers: uaHeaders });
          if (!res.ok) return;
          const ghJson = (await res.json()) as {
            items?: Array<{ full_name?: string; html_url?: string; description?: string; stargazers_count?: number }>;
          };
          for (const repo of ghJson.items || []) {
            if (!repo.full_name || !repo.html_url) continue;
            addUnique({
              id: `gh_${crypto.randomBytes(5).toString('hex')}`,
              title: `${repo.full_name} (GitHub)`,
              url: repo.html_url,
              displayDomain: 'github.com',
              snippet: `${repo.description || 'Open-source repository'} · ${repo.stargazers_count ?? 0} stars`,
              category: 'technology',
              engineSource: 'GitHub Index',
            });
          }
        })().catch(() => undefined)
      );
    }

    // 6. Crossref Research & Science Papers
    if (category === 'science' || category === 'research') {
      tasks.push(
        (async () => {
          const crUrl = new URL('https://api.crossref.org/works');
          crUrl.searchParams.set('query', cleanQuery);
          crUrl.searchParams.set('rows', '5');
          const res = await fetch(crUrl.toString(), { signal: AbortSignal.timeout(3500), headers: uaHeaders });
          if (!res.ok) return;
          const crJson = (await res.json()) as {
            message?: { items?: Array<{ title?: string[]; URL?: string; publisher?: string; 'container-title'?: string[] }> };
          };
          for (const work of crJson.message?.items || []) {
            const title = work.title?.[0];
            if (!title || !work.URL) continue;
            addUnique({
              id: `cr_${crypto.randomBytes(5).toString('hex')}`,
              title,
              url: work.URL,
              displayDomain: extractDomain(work.URL),
              snippet: `${work['container-title']?.[0] || work.publisher || 'Academic publication'}`,
              category,
              engineSource: 'Crossref Academic',
            });
          }
        })().catch(() => undefined)
      );
    }

    // 7. Wikimedia Commons Media Search for Images tab
    if (category === 'images') {
      tasks.push(
        (async () => {
          const cmUrl = new URL('https://commons.wikimedia.org/w/api.php');
          cmUrl.searchParams.set('action', 'query');
          cmUrl.searchParams.set('list', 'search');
          cmUrl.searchParams.set('srsearch', cleanQuery);
          cmUrl.searchParams.set('srnamespace', '6');
          cmUrl.searchParams.set('srlimit', '6');
          cmUrl.searchParams.set('format', 'json');
          const res = await fetch(cmUrl.toString(), { signal: AbortSignal.timeout(3500), headers: uaHeaders });
          if (!res.ok) return;
          const cmJson = (await res.json()) as {
            query?: { search?: Array<{ title?: string; snippet?: string }> };
          };
          for (const item of cmJson.query?.search || []) {
            if (!item.title) continue;
            const slug = encodeURIComponent(item.title.replace(/ /g, '_'));
            addUnique({
              id: `img_${crypto.randomBytes(5).toString('hex')}`,
              title: item.title.replace(/^File:/, ''),
              url: `https://commons.wikimedia.org/wiki/${slug}`,
              displayDomain: 'commons.wikimedia.org',
              snippet: (item.snippet || 'Public Wikimedia Commons media asset.').replace(/<[^>]+>/g, ''),
              category: 'images',
              engineSource: 'Wikimedia Commons',
            });
          }
        })().catch(() => undefined)
      );
    }

    await Promise.all(tasks);

    const qLower = keywordQuery.toLowerCase();
    for (const ref of REFERENCE_PRIVACY_INDEX) {
      if (
        ref.title.toLowerCase().includes(qLower) ||
        ref.snippet.toLowerCase().includes(qLower) ||
        (!hasStrictOperators && results.length === 0 && ref.category === category)
      ) {
        addUnique(ref);
      }
    }

    const finalResults = hasStrictOperators
      ? filterSearchResultsByOperators(results, operators)
      : results;

    if (!hasStrictOperators && finalResults.length === 0) {
      for (const ref of REFERENCE_PRIVACY_INDEX.slice(0, 3)) {
        finalResults.push(ref);
      }
    }

    return {
      query: rawInput,
      category,
      safeMode,
      backendEngine: usedEngine,
      privacyNotice,
      parsedOperators: operators,
      results: finalResults.slice(0, 18),
    };
  }
}
