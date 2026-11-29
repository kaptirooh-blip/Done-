import { GoogleGenAI, ThinkingLevel, Type } from '@google/genai';
import type { CommandInterpretation } from '../../shared/types/index.ts';
import type { AuditService } from '../audit/auditService.ts';

function normalizeUrlInput(raw: string): string {
  const clean = raw.trim();
  if (/^https?:\/\//i.test(clean) || clean.startsWith('rooh://')) return clean;
  if (/^[^\s]+\.[^\s]{2,}$/.test(clean)) return `https://${clean}`;
  return clean;
}

export class CommandService {
  constructor(private readonly audit: AuditService) {}

  async interpretCommand(params: {
    userId: string;
    command: string;
    hasExplicitAiConsent?: boolean;
  }): Promise<CommandInterpretation> {
    const raw = params.command.trim().slice(0, 300);
    if (!raw) {
      throw new Error('Command input cannot be empty.');
    }
    const lower = raw.toLowerCase();

    let result: CommandInterpretation | null = null;

    if (/\b(panic|emergency wipe|kill all|wipe everything|self destruct)\b/i.test(lower)) {
      result = {
        rawCommand: raw,
        intent: 'panic',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: 'Terminates all active sessions, revokes Drops/Bridge tickets, clears cookies, and revokes devices/tokens.',
        summary: 'Execute ROOH PANIC emergency reset',
        params: {},
      };
    } else if (/^(?:decoy|inspect suspicious)\s+(.+)$/i.test(raw)) {
      const target = raw.replace(/^(?:decoy|inspect suspicious)\s+/i, '').trim();
      const url = normalizeUrlInput(target);
      result = {
        rawCommand: raw,
        intent: 'decoy_inspect',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: 'Launches an isolated, disposable ROOH DECOY container with zero cookies, blocked downloads, and max 15m TTL.',
        summary: `Inspect "${url}" inside disposable ROOH DECOY session`,
        params: { url },
      };
    } else if (/^(?:atlas|domain|whois|dns|tls)\s+(.+)$/i.test(raw)) {
      const target = raw.replace(/^(?:atlas|domain|whois|dns|tls)\s+/i, '').trim();
      const url = normalizeUrlInput(target);
      result = {
        rawCommand: raw,
        intent: 'open_atlas',
        confidence: 'deterministic',
        requiresConfirmation: false,
        riskNote: null,
        summary: `Inspect public DNS, TLS & outbound domain relationships for "${url}" in ROOH ATLAS`,
        params: { url },
      };
    } else if (/^(?:world|switch world)\s+(.+)$/i.test(raw)) {
      const worldName = raw.replace(/^(?:world|switch world)\s+/i, '').trim();
      result = {
        rawCommand: raw,
        intent: 'switch_world',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: 'Switches active workspace isolation context to a dedicated ROOH WORLD cookie & permission boundary.',
        summary: `Launch session in ROOH WORLD "${worldName}"`,
        params: { worldName },
      };
    } else if (/^(?:archive|save archive|snapshot page)\b/i.test(lower)) {
      result = {
        rawCommand: raw,
        intent: 'save_archive',
        confidence: 'deterministic',
        requiresConfirmation: false,
        riskNote: null,
        summary: 'Save current webpage into annotated ROOH ARCHIVE',
        params: {},
      };
    } else if (/^(?:launch|start)\s+(privacy|direct|ghost|clean room|decoy)\b/i.test(lower)) {
      const m = lower.match(/^(?:launch|start)\s+(privacy|direct|ghost|clean room|decoy)\b/);
      const mode = m ? m[1] : 'privacy';
      result = {
        rawCommand: raw,
        intent: 'launch_session',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: `Provisions a new isolated ${mode.toUpperCase()} remote browser container.`,
        summary: `Launch ${mode.toUpperCase()} remote browser session`,
        params: { mode },
      };
    } else if (/^(?:open|go to|visit|browse|navigate)\s+(.+)$/i.test(raw)) {
      const target = raw.replace(/^(?:open|go to|visit|browse|navigate)\s+/i, '').trim();
      const url = normalizeUrlInput(target);
      result = {
        rawCommand: raw,
        intent: 'navigate',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: `Navigates remote container to external destination "${url}". Confirm before fetching remote content.`,
        summary: `Navigate remote browser to "${url}"`,
        params: { url },
      };
    } else if (/^(?:search|find|lookup|deep search)\s+(.+)$/i.test(raw)) {
      const query = raw.replace(/^(?:search|find|lookup|deep search)\s+/i, '').trim();
      result = {
        rawCommand: raw,
        intent: 'search',
        confidence: 'deterministic',
        requiresConfirmation: false,
        riskNote: null,
        summary: `Run zero-IP ROOH SEARCH for "${query}"`,
        params: { query },
      };
    } else if (raw.startsWith('http://') || raw.startsWith('https://') || /^[^\s]+\.[^\s]{2,}$/.test(raw)) {
      const url = normalizeUrlInput(raw);
      result = {
        rawCommand: raw,
        intent: 'navigate',
        confidence: 'deterministic',
        requiresConfirmation: true,
        riskNote: `Navigates remote container to "${url}". Confirm before fetching remote content.`,
        summary: `Open "${url}" in Remote Browser`,
        params: { url },
      };
    }

    // Optional opt-in Gemini planner ONLY if deterministic parser didn't match and user opted in
    if (!result && params.hasExplicitAiConsent && process.env.GEMINI_API_KEY?.trim()) {
      try {
        const ai = new GoogleGenAI({
          apiKey: process.env.GEMINI_API_KEY.trim(),
          httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
        });
        const response = await ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: `Map this user browser command into a structured action:\n"${raw}"`,
          config: {
            systemInstruction:
              'Classify the browser command into one intent: navigate, search, decoy_inspect, launch_session, switch_world, save_archive, open_atlas, panic, or help. Always set requiresConfirmation=true for navigate, decoy_inspect, launch_session, switch_world, or panic.',
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            responseMimeType: 'application/json',
            responseSchema: {
              type: Type.OBJECT,
              properties: {
                intent: { type: Type.STRING },
                requiresConfirmation: { type: Type.BOOLEAN },
                riskNote: { type: Type.STRING },
                summary: { type: Type.STRING },
                targetParam: { type: Type.STRING },
              },
            },
          },
        });
        const parsed = JSON.parse((response.text || '{}').trim()) as {
          intent?: CommandInterpretation['intent'];
          requiresConfirmation?: boolean;
          riskNote?: string;
          summary?: string;
          targetParam?: string;
        };
        const validIntents = new Set<CommandInterpretation['intent']>([
          'navigate',
          'search',
          'open_tab',
          'launch_session',
          'decoy_inspect',
          'switch_world',
          'save_archive',
          'open_atlas',
          'panic',
          'help',
        ]);
        const intent = parsed.intent && validIntents.has(parsed.intent) ? parsed.intent : 'search';
        const sensitive = ['panic', 'decoy_inspect', 'navigate', 'launch_session', 'switch_world'].includes(intent);
        result = {
          rawCommand: raw,
          intent,
          confidence: 'ai-assisted',
          requiresConfirmation: sensitive || Boolean(parsed.requiresConfirmation),
          riskNote: sensitive ? parsed.riskNote || 'Sensitive browser action requires explicit user confirmation.' : null,
          summary: parsed.summary || `Execute ${intent}`,
          params: parsed.targetParam
            ? intent === 'search'
              ? { query: parsed.targetParam }
              : { url: normalizeUrlInput(parsed.targetParam) }
            : {},
        };
      } catch {
        // Fall back to deterministic search
      }
    }

    if (!result) {
      result = {
        rawCommand: raw,
        intent: 'search',
        confidence: 'deterministic',
        requiresConfirmation: false,
        riskNote: null,
        summary: `Search "${raw}" via ROOH SEARCH`,
        params: { query: raw },
      };
    }

    this.audit.recordEvent({
      userId: params.userId,
      eventType: 'command.interpreted',
      outcome: 'success',
      detail: `ROOH COMMAND parsed intent "${result.intent}" (${result.confidence}, confirm=${result.requiresConfirmation}).`,
    });

    return result;
  }
}
