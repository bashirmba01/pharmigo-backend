/**
 * MBA SoftHub Unified Cloud SaaS AI Copilot Router
 * Powers School, Pharmigo, Restaurant/Hotel, Shopigo, and Humraz Rice web portals on api.mbasofthub.com.
 * Features:
 *  - Per-tenant API key vault (Gemini, Groq, OpenAI, OpenRouter, Anthropic, Tavily, GNews) — masked on read
 *  - Live News & Research RSS aggregator (Pakistan, World, Business, Urdu, Tech + topic search)
 *  - Multi-provider Cloud LLM Copilot with Portal Telemetry + Emotion/Tone metadata
 */

const MEM_SETTINGS_FALLBACK = new Map();

const DEFAULT_MODELS = {
  gemini: 'gemini-3.5-flash-lite',
  groq: 'llama-3.3-70b-versatile',
  openai: 'gpt-4o-mini',
  openrouter: 'openrouter/free',
  anthropic: 'claude-3-5-sonnet-latest',
};

const RSS_FEEDS = {
  pakistan: [
    { name: 'Google News PK', url: 'https://news.google.com/rss?hl=en-PK&gl=PK&ceid=PK:en' },
    { name: 'Dawn News', url: 'https://www.dawn.com/feeds/home' },
  ],
  world: [
    { name: 'BBC World', url: 'https://feeds.bbci.co.uk/news/world/rss.xml' },
    { name: 'Google News World', url: 'https://news.google.com/rss/headlines/section/topic/WORLD?hl=en-US&gl=US&ceid=US:en' },
  ],
  business: [
    { name: 'Google News Business', url: 'https://news.google.com/rss/headlines/section/topic/BUSINESS?hl=en-PK&gl=PK&ceid=PK:en' },
    { name: 'Dawn Business', url: 'https://www.dawn.com/feeds/business' },
  ],
  urdu: [
    { name: 'BBC Urdu', url: 'https://feeds.bbci.co.uk/urdu/rss.xml' },
    { name: 'Google News Urdu PK', url: 'https://news.google.com/rss?hl=ur&gl=PK&ceid=PK:ur' },
  ],
  tech: [
    { name: 'Google News Tech', url: 'https://news.google.com/rss/headlines/section/topic/TECHNOLOGY?hl=en-PK&gl=PK&ceid=PK:en' },
    { name: 'Simon Willison', url: 'https://simonwillison.net/atom/everything/' },
  ],
};

function maskSecret(val) {
  const s = String(val || '').trim();
  if (!s) return '';
  if (s.length <= 6) return '***';
  return `...${s.slice(-4)}`;
}

function isMaskedOrEmpty(val) {
  if (val === undefined || val === null) return true;
  const s = String(val).trim();
  return !s || s.startsWith('...') || /^\*+$/.test(s);
}

function decodeXmlEntities(str) {
  return String(str || '')
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseRssItems(xml, sourceName, maxItems = 10) {
  const out = [];
  if (!xml || typeof xml !== 'string') return out;
  const itemMatches = xml.match(/<(item|entry)\b[\s\S]*?<\/\1>/gi) || [];
  for (const block of itemMatches.slice(0, maxItems)) {
    const pick = (tag) => {
      const m = block.match(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i'));
      return m ? decodeXmlEntities(m[1]) : '';
    };
    const title = pick('title');
    let link = pick('link');
    if (!link) {
      const attrM = block.match(/<link\b[^>]*href=["']([^"']+)["']/i);
      if (attrM) link = attrM[1].trim();
    }
    const pubDate = pick('pubDate') || pick('updated') || pick('published');
    const summary = (pick('description') || pick('summary')).slice(0, 220);
    if (title) {
      out.push({ source: sourceName || 'News', title, link, pubDate, summary });
    }
  }
  return out;
}

async function fetchTextWithTimeout(url, timeoutMs = 5000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      signal: ctrl.signal,
      headers: { 'User-Agent': 'MBA-SoftHub-Copilot/2.0' },
    });
    if (!resp.ok) return '';
    return await resp.text();
  } catch {
    return '';
  } finally {
    clearTimeout(t);
  }
}

export async function fetchLiveNews({ domain = 'pakistan', queryText = '', region = 'PK', limit = 8, integrations = {} } = {}) {
  const items = [];
  const lim = Math.max(1, Math.min(Number(limit) || 8, 15));
  const cleanQ = String(queryText || '').trim();
  const cleanDomain = String(domain || 'pakistan').trim().toLowerCase();

  if (cleanQ && integrations.tavily_api_key) {
    try {
      const r = await fetch('https://api.tavily.com/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          api_key: integrations.tavily_api_key,
          query: cleanQ,
          max_results: 5,
        }),
      });
      if (r.ok) {
        const d = await r.json();
        for (const it of d.results || []) {
          items.push({
            source: 'Tavily Web',
            title: String(it.title || '').trim(),
            link: String(it.url || '').trim(),
            pubDate: '',
            summary: String(it.content || '').slice(0, 220),
          });
        }
      }
    } catch {
      /* fallback to RSS */
    }
  }

  if (cleanQ) {
    const reg = ['PK', 'US', 'GB', 'AE', 'SA', 'IN'].includes(String(region).toUpperCase())
      ? String(region).toUpperCase()
      : 'PK';
    const isUrdu = /[\u0600-\u06FF]/.test(cleanQ);
    const hl = isUrdu ? 'ur' : `en-${reg}`;
    const ceid = `${reg}:${isUrdu ? 'ur' : 'en'}`;
    const rssUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(cleanQ)}&hl=${hl}&gl=${reg}&ceid=${ceid}`;
    const xml = await fetchTextWithTimeout(rssUrl, 5500);
    items.push(...parseRssItems(xml, `Google News (${reg})`, lim));
  } else {
    const feeds = RSS_FEEDS[cleanDomain] || RSS_FEEDS.pakistan;
    const fetched = await Promise.all(
      feeds.map(async (f) => {
        const xml = await fetchTextWithTimeout(f.url, 5000);
        return parseRssItems(xml, f.name, 8);
      })
    );
    for (const chunk of fetched) items.push(...chunk);
  }

  // Deduplicate by normalized title
  const seen = new Set();
  const unique = [];
  for (const it of items) {
    const key = String(it.title || '').toLowerCase().replace(/[^a-z0-9\u0600-\u06ff]+/g, '').slice(0, 60);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    unique.push(it);
    if (unique.length >= lim) break;
  }

  // Fallback to domain headlines RSS if narrow topic search returned empty
  if (unique.length === 0 && cleanQ) {
    return await fetchLiveNews({ domain: cleanDomain, queryText: '', region, limit: lim, integrations });
  }
  return unique;
}

function detectNewsIntent(prompt) {
  const low = String(prompt || '').toLowerCase();
  const isNews = /(?:news|khabar|khabrain|headline|headlines|aaj\s+k[ai]|aj\s+k[ai]|taza|today rate|gold rate|dollar rate|petrol price|weather|mausam|match score|cricket|research|psx|stock market|breaking)/.test(low)
    || /(خبریں|تازہ خبر|آج کا ریٹ|ڈالر|سونا|موسم)/.test(prompt || '');
  if (!isNews) return null;

  let domain = 'pakistan';
  if (/[\u0600-\u06FF]/.test(prompt || '') && /(خبریں|تازہ|دنیا)/.test(prompt || '')) domain = 'urdu';
  else if (/\b(?:world|international|global|middle east|gaza|ukraine|usa|uk)\b/.test(low)) domain = 'world';
  else if (/\b(?:business|market|stock|psx|dollar|gold|petrol|economy|bank|rupee)\b/.test(low)) domain = 'business';
  else if (/\b(?:tech|technology|software|coding|chatgpt|gemini|openai|ai)\b/.test(low)) domain = 'tech';

  // Only treat as keyword search when user asks a crisp rate/topic without broad headlines markers
  const isHeadlines = /(news|khabar|khabrain|headline|headlines|خبریں)/.test(low);
  const isTopicSearch = !isHeadlines && /(gold rate|dollar rate|petrol price|weather|mausam|cricket match|psx today|share price)/.test(low);
  return { domain, queryText: isTopicSearch ? prompt : '' };
}

const STYLE_CUE_MAP = {
  romantic: 'soft, affectionate, warm, gentle and expressive with tender warmth',
  delighted: 'warm, delighted, smiling and conversational',
  excited: 'bright, warm, joyful and energetic',
  warm: 'warm, caring, human and conversational',
  soft: 'soft, gentle, soothing and reassuring',
  clear: 'crisp, warm, poised news anchor clarity',
  urgent: 'firm, clear and urgent',
};

const ROMAN_URDU_HINT_RX = /(?:^|[\s,\-])(?:assalam|salam|aj|aaj|kesy|kese|kaise|kya|kia|hai|hain|hoon|hu|ho|horha|raha|rahi|karo|kar|kr|kardo|krdo|kro|khud|skty|skte|sakte|saktay|aap|ap|main|mai|acha|theek|batao|bata|sunao|khabar|khabrain|dekho|shukriya|madad|kitna|kitni|dakhla|fees|sabaq|chalan|challan|khol|kholo|koi|ye|yeh|wo|abi|abhi|tak|nai|nahi|han|haan|ji)(?:$|[\s,\-.!?])/i;

function normalizeLangMode(mode, prompt = '', history = []) {
  const m = String(mode || '').trim().toLowerCase();
  if (m === 'en' || m === 'english') return 'en';
  if (m === 'roman' || m === 'roman_urdu' || m === 'hinglish') return 'roman_urdu';
  if (m === 'ur' || m === 'urdu' || m === 'ur_script') return 'urdu';
  const s = String(prompt || '').trim();
  if (/[\u0600-\u06FF]/.test(s)) return 'urdu';
  if (ROMAN_URDU_HINT_RX.test(s)) return 'roman_urdu';
  if (Array.isArray(history) && history.length > 0) {
    const recentUser = [...history].reverse().filter((h) => h && h.role === 'user').slice(0, 3);
    for (const h of recentUser) {
      const hs = String(h.text || h.content || '');
      if (/[\u0600-\u06FF]/.test(hs)) return 'urdu';
      if (ROMAN_URDU_HINT_RX.test(hs)) return 'roman_urdu';
    }
  }
  return 'auto';
}

function extractSpeechSection(rawText) {
  let working = String(rawText || '');

  // 1. Extract & strip structured <action>{...}</action> (supports unclosed trailing tag too)
  let action = null;
  const actionMatch = working.match(/<action>([\s\S]*?)(?:<\/action>|$)/i);
  if (actionMatch && actionMatch[1]) {
    const jsonRaw = actionMatch[1].replace(/```(?:json)?|```/gi, '').trim();
    const jsonSlice = jsonRaw.match(/\{[\s\S]*\}/);
    if (jsonSlice) {
      try {
        const parsed = JSON.parse(jsonSlice[0]);
        if (parsed && typeof parsed === 'object' && parsed.type) {
          action = parsed;
        }
      } catch {
        /* ignore malformed action json */
      }
    }
  }
  working = working.replace(/<action>[\s\S]*?(?:<\/action>|$)/gi, '').replace(/<\/?action>/gi, '').trim();

  // 2. Extract & strip <speech>...</speech> (closed OR truncated/unclosed at end, or [speech]...)
  const speechMatches = [...working.matchAll(/<speech>([\s\S]*?)(?:<\/speech>|$)/gi)];
  let explicitSpeech = speechMatches.map((m) => m[1].trim()).filter(Boolean).join(' ').trim();
  working = working
    .replace(/<speech>[\s\S]*?(?:<\/speech>|$)/gi, '')
    .replace(/\[speech\][\s\S]*?(?:\[\/speech\]|$)/gi, '')
    .replace(/<\/?speech>/gi, '')
    .trim();

  // 3. Deduplicate trailing spoken/echoed paragraph if model repeated the summary outside <speech>
  const paras = working.split(/\n{2,}/).map((p) => p.trim()).filter(Boolean);
  if (paras.length >= 2) {
    const norm = (str) => str.toLowerCase().replace(/[^a-z0-9\u0600-\u06ff]+/g, '');
    const lastNorm = norm(paras[paras.length - 1]);
    const speechNorm = explicitSpeech ? norm(explicitSpeech) : '';
    const prevNorm = norm(paras[paras.length - 2]);
    const isDuplicateSpeech = speechNorm && lastNorm && (lastNorm === speechNorm || speechNorm.includes(lastNorm) || lastNorm.includes(speechNorm));
    const isDuplicatePara = lastNorm && prevNorm && lastNorm === prevNorm;
    if (isDuplicateSpeech || isDuplicatePara) {
      if (!explicitSpeech) explicitSpeech = paras[paras.length - 1];
      paras.pop();
      working = paras.join('\n\n').trim();
    }
  }

  return {
    displayRaw: working || String(rawText || '').replace(/<\/?(?:speech|action)>/gi, '').trim(),
    explicitSpeech,
    action,
  };
}

function stripActingBracketsOnly(text) {
  return String(text || '')
    .replace(/<think>[\s\S]*?(?:<\/think>|$)/gi, '')
    .replace(/<action>[\s\S]*?(?:<\/action>|$)/gi, '')
    .replace(/<speech>[\s\S]*?(?:<\/speech>|$)/gi, '')
    .replace(/<\/?(?:speech|speak|action|think)\b[^>]*>/gi, '')
    .replace(/^\s*(?:\[[^\]]{1,60}\]\s*)+/g, '')
    .replace(/\[[^\]]{1,60}\]\s*/g, ' ')
    .replace(/<[a-z\- ]{2,20}>\s*/g, ' ')
    .replace(/[ \t]+/g, ' ')
    .trim();
}

function stripStageTags(text) {
  return stripActingBracketsOnly(text)
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/[*#_~>]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function inferMoodAndTone(replyText, explicitEmotion = '') {
  const em = String(explicitEmotion || '').trim().toLowerCase();
  if (em && STYLE_CUE_MAP[em]) {
    return { mood: em === 'romantic' ? 'warm' : em, emotionHint: em, styleCue: STYLE_CUE_MAP[em] };
  }
  const raw = String(replyText || '');
  const brackets = [...raw.matchAll(/\[([^\]]{1,50})\]/g)].map((m) => m[1].toLowerCase());
  const bracketStr = brackets.join(' ');

  if (/(romantic|tender|affection|loving)/.test(bracketStr)) return { mood: 'warm', emotionHint: 'romantic', styleCue: STYLE_CUE_MAP.romantic };
  if (/(excited|bright|cheer)/.test(bracketStr)) return { mood: 'excited', emotionHint: 'excited', styleCue: STYLE_CUE_MAP.excited };
  if (/(delighted|warm|laugh|chuckle|smiling)/.test(bracketStr)) return { mood: 'happy', emotionHint: 'delighted', styleCue: STYLE_CUE_MAP.delighted };
  if (/(soft|sigh|whisper|gentle|sad)/.test(bracketStr)) return { mood: 'careful', emotionHint: 'soft', styleCue: STYLE_CUE_MAP.soft };
  if (/(urgent|firm|warning)/.test(bracketStr)) return { mood: 'careful', emotionHint: 'urgent', styleCue: STYLE_CUE_MAP.urgent };

  const low = stripStageTags(raw).toLowerCase();
  if (/(warning|alert|error|expired|shortage|due|arrears|low stock|urgent|خبردار|ختم)/.test(low)) {
    return { mood: 'careful', emotionHint: 'soft', styleCue: STYLE_CUE_MAP.soft };
  }
  if (/(congrat|success|added|updated|saved|great|excellent|kamyab|مبارک|محفوظ)/.test(low)) {
    return { mood: 'happy', emotionHint: 'delighted', styleCue: STYLE_CUE_MAP.delighted };
  }
  if (/(headline|breaking|live|news|taza|khabrain|خبریں)/.test(low)) {
    return { mood: 'curious', emotionHint: 'clear', styleCue: STYLE_CUE_MAP.clear };
  }
  return { mood: 'warm', emotionHint: 'warm', styleCue: STYLE_CUE_MAP.warm };
}

function detectSpeechScript(text) {
  const s = stripActingBracketsOnly(text).trim();
  if (!s) return 'english';
  if (/[\u067c\u0681\u0685\u0689\u0693\u0696\u069a\u06ab\u06bc\u06cd\u06d0]/.test(s)) return 'pashto';
  if (/[\u0600-\u06FF]/.test(s)) return 'urdu_script';
  if (/(?:^|[\s,\-])(?:assalam|salam|wa\s*alaikum|aj|aaj|kya|kia|hai|hain|hoon|hu|karo|kar|aap|ap|main|mai|acha|theek|kesy|kese|kaise|batao|sunao|khabar|khabrain|dekho|shukriya|huzoor|madad)(?:$|[\s,\-.!?])/i.test(s)) {
    return 'roman_urdu';
  }
  return 'english';
}

function pcm16ToWavBuffer(pcmBuffer, sampleRate = 24000, channels = 1) {
  const dataSize = pcmBuffer.length;
  const header = Buffer.alloc(44);
  header.write('RIFF', 0);
  header.writeUInt32LE(36 + dataSize, 4);
  header.write('WAVE', 8);
  header.write('fmt ', 12);
  header.writeUInt32LE(16, 16);
  header.writeUInt16LE(1, 20);
  header.writeUInt16LE(channels, 22);
  header.writeUInt32LE(sampleRate, 24);
  header.writeUInt32LE(sampleRate * channels * 2, 28);
  header.writeUInt16LE(channels * 2, 32);
  header.writeUInt16LE(16, 34);
  header.write('data', 36);
  header.writeUInt32LE(dataSize, 40);
  return Buffer.concat([header, pcmBuffer]);
}

function isMalePersona(persona) {
  const p = String(persona || 'female').trim().toLowerCase();
  return p === 'male' || p === 'apex' || p === 'jarvis' || p === 'male_apex';
}

const VALID_GEMINI_VOICES = new Set(['Aoede', 'Leda', 'Kore', 'Zephyr', 'Charon', 'Orus', 'Fenrir', 'Puck']);

function resolveGeminiVoiceName(persona = 'female', voiceProfile = '', emotionHint = 'warm') {
  const vp = String(voiceProfile || '').trim();
  if (vp && VALID_GEMINI_VOICES.has(vp)) return vp;
  if (isMalePersona(persona)) {
    return emotionHint === 'romantic' || emotionHint === 'soft' ? 'Orus' : 'Charon';
  }
  return emotionHint === 'romantic' || emotionHint === 'soft' ? 'Leda' : 'Aoede';
}

function cleanForFlowingSpeech(text, { preserveSoundCues = false, maxLen = 850 } = {}) {
  let t = String(text || '');
  t = t
    .replace(/<think>[\s\S]*?(?:<\/think>|$)/gi, ' ')
    .replace(/<action>[\s\S]*?(?:<\/action>|$)/gi, ' ')
    .replace(/<\/?(?:speech|speak|action|think)\b[^>]*>/gi, ' ');
  if (preserveSoundCues) {
    t = t.replace(/\[([^\]]{1,40})\]/g, (_, inner) => {
      const low = inner.toLowerCase().trim();
      if (/(laugh|chuckle|sigh|gasp|short pause|soft)/.test(low) && !low.includes(' ')) return `<${low}>`;
      if (low === 'short pause') return '<short pause>';
      return ' ';
    });
  } else {
    t = t.replace(/\[[^\]]{1,60}\]\s*/g, ' ').replace(/<[a-z\- ]{2,20}>\s*/gi, ' ');
  }
  t = t
    .replace(/```[\s\S]*?```/g, ' ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/https?:\/\/\S+/g, ' ')
    .replace(/[\u{1F300}-\u{1F9FF}\u{2600}-\u{27BF}]/gu, ' ')
    // Strip RSS/HTTP date timestamps and parenthetical metadata so TTS never reads digits one by one
    .replace(/\((?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)[^)]*\)/gi, ' ')
    .replace(/\((?:Verified Sources?|Live [^)]*|GMT|UTC[^)]*)\)/gi, ' ')
    .replace(/(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),?\s+\d{1,2}\s+[A-Za-z]{3,9}\s+\d{2,4}(?:\s+\d{1,2}:\d{2}(?::\d{2})?)?(?:\s*(?:GMT|UTC|PKT|[+-]\d{4}))?/gi, ' ')
    .replace(/\b\d{4}-\d{2}-\d{2}(?:[T\s]\d{2}:\d{2}(?::\d{2})?Z?)?\b/g, ' ')
    // Strip markdown headings, bold/italic markers, bullet symbols, and list prefixes ("1. ", "2) ")
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(/(?:^|\s)_([^_]+)_(?=\s|$|[.,!])/g, ' $1 ')
    .replace(/(?:^|\n)\s*\d+[.)]\s+/g, '\n')
    .replace(/(?:^|\n)\s*[-•*+]+\s+/g, '\n')
    .replace(/(?:^|\n)\s*(?:ماخذ|Source|Sources|Makhaz)\s*:\s*/gi, ' ')
    .replace(/(?:Admission No|Roll No|ID|SKU|INV)\s*[:\-]\s*[A-Z0-9\-]+/gi, ' ')
    .replace(/[*#_~`>•◆✓▶|]+/g, ' ')
    .replace(/\s*[—–]+\s*/g, ', ')
    .replace(/[:;]+/g, ', ')
    .replace(/\u061f/g, '?')
    .replace(/؟/g, '?')
    .replace(/\u06d4/g, '.')
    .replace(/۔/g, '.')
    .replace(/\n+/g, '. ')
    // Collapse any double dots/commas so TTS never speaks "dot dot" or "comma"
    .replace(/([.,!?])\s*(?:[.,!?\-–—]+\s*)+/g, '$1 ')
    .replace(/\s+([.,!?])/g, '$1')
    .replace(/^\s*[.,!?;:\-–—]+\s*/g, '')
    .replace(/[,;:\s]+$/g, '')
    .replace(/\s+/g, ' ')
    .trim();

  if (t.length > maxLen) {
    const sub = t.slice(0, maxLen);
    const cut = Math.max(sub.lastIndexOf('. '), sub.lastIndexOf('? '), sub.lastIndexOf('! '));
    t = cut > 120 ? sub.slice(0, cut + 1).trim() : sub.replace(/\s+\S*$/, '').trim();
  }
  return t;
}

let geminiTtsCooldownUntil = 0;

async function synthesizeGeminiAudio({ text, apiKey, persona = 'female', voiceProfile = '', emotionHint = 'warm', styleCue = STYLE_CUE_MAP.warm }) {
  const key = String(apiKey || '').trim();
  if (!key || Date.now() < geminiTtsCooldownUntil) return null;
  const voiceName = resolveGeminiVoiceName(persona, voiceProfile, emotionHint);
  const rawSpoken = cleanForFlowingSpeech(text, { preserveSoundCues: true, maxLen: 850 });
  if (!rawSpoken || rawSpoken.length > 260) return null; // Longer scripts route straight to ultra-fast Edge Neural TTS without timing out

  // Single fast Gemini 3.8 Expressive TTS attempt (~1.7–4s latency); never stack 21s of retries
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 4500);
  try {
    const url = 'https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash-lite-tts:generateContent';
    const resp = await fetch(url, {
      method: 'POST',
      signal: ctrl.signal,
      headers: { 'x-goog-api-key': key, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{
          role: 'user',
          parts: [{
            text: rawSpoken,
            speechMetadata: { style: styleCue || STYLE_CUE_MAP.warm },
          }],
        }],
        generationConfig: {
          responseModalities: ['AUDIO'],
          speechConfig: {
            voiceConfig: { prebuiltVoiceConfig: { voiceName } },
          },
        },
      }),
    });
    if (resp.status === 429 || resp.status === 403 || resp.status === 404) {
      geminiTtsCooldownUntil = Date.now() + 60000;
      return null;
    }
    if (resp.ok) {
      const data = await resp.json();
      const parts = data?.candidates?.[0]?.content?.parts || [];
      for (const p of parts) {
        const b64 = p?.inlineData?.data;
        if (b64 && b64.length > 100) {
          const raw = Buffer.from(b64, 'base64');
          const isWav = raw.length > 12 && raw.toString('ascii', 0, 4) === 'RIFF';
          const wavBuf = isWav ? raw : pcm16ToWavBuffer(raw, 24000, 1);
          return { ok: true, provider: 'gemini-3.8-flash-lite-tts', voice: voiceName, style: styleCue, format: 'audio/wav', audio: wavBuf.toString('base64') };
        }
      }
    }
  } catch {
    geminiTtsCooldownUntil = Date.now() + 30000;
  } finally {
    clearTimeout(timer);
  }
  return null;
}

async function runEdgeVoiceWithTimeout(vc, clean, opts, timeoutMs = 4500) {
  const { MsEdgeTTS, OUTPUT_FORMAT } = await import('msedge-tts');
  const tts = new MsEdgeTTS();
  let timer = null;
  try {
    const work = (async () => {
      await tts.setMetadata(vc, OUTPUT_FORMAT.AUDIO_24KHZ_48KBITRATE_MONO_MP3);
      const { audioStream } = tts.toStream(clean, opts);
      const chunks = [];
      for await (const ch of audioStream) chunks.push(ch);
      const buf = Buffer.concat(chunks);
      if (buf.length > 200) {
        return { ok: true, provider: 'edge-neural', voice: vc, format: 'audio/mp3', audio: buf.toString('base64') };
      }
      return null;
    })();
    const timeout = new Promise((resolve) => {
      timer = setTimeout(() => resolve(null), timeoutMs);
    });
    return await Promise.race([work, timeout]);
  } catch {
    return null;
  } finally {
    if (timer) clearTimeout(timer);
    try { if (typeof tts.close === 'function') tts.close(); } catch {}
  }
}

async function synthesizeEdgeNeuralAudio({ text, persona = 'female', emotionHint = 'warm' }) {
  const { ProsodyOptions } = await import('msedge-tts');
  const script = detectSpeechScript(text);
  const clean = cleanForFlowingSpeech(text, { preserveSoundCues: false, maxLen: 850 });
  if (!clean) return null;

  const isMale = isMalePersona(persona);
  const voicePool =
    script === 'urdu_script'
      ? isMale
        ? ['ur-PK-AsadNeural', 'ur-IN-SalmanNeural']
        : ['ur-PK-UzmaNeural', 'ur-IN-GulNeural']
      : script === 'roman_urdu'
        ? isMale
          ? ['en-IN-PrabhatNeural', 'hi-IN-MadhurNeural', 'en-US-GuyNeural', 'en-US-AndrewMultilingualNeural']
          : ['en-IN-NeerjaNeural', 'hi-IN-SwaraNeural', 'en-US-JennyNeural', 'en-US-AvaMultilingualNeural']
        : isMale
          ? ['en-US-GuyNeural', 'en-US-AndrewMultilingualNeural', 'en-IN-PrabhatNeural']
          : ['en-US-JennyNeural', 'en-US-AvaMultilingualNeural', 'en-IN-NeerjaNeural'];

  const opts = new ProsodyOptions();
  if (emotionHint === 'romantic' || emotionHint === 'soft' || emotionHint === 'careful') {
    opts.rate = 0.94;
    opts.pitch = emotionHint === 'romantic' ? '+1Hz' : '-1Hz';
  } else if (emotionHint === 'excited' || emotionHint === 'delighted') {
    opts.rate = 1.04;
    opts.pitch = '+2Hz';
  } else {
    opts.rate = 1.0;
  }

  for (const vc of voicePool) {
    const out = await runEdgeVoiceWithTimeout(vc, clean, opts, 4500);
    if (out) return out;
  }
  return null;
}

export async function synthesizeSaasSpeech({ text, persona = 'female', voiceProfile = '', emotionHint = 'warm', styleCue = STYLE_CUE_MAP.warm, geminiKey = '', openaiKey = '', preferEngine = '' }) {
  // 1. Expressive Gemini 3.8 Neural TTS first (true emotional/romantic voice in Urdu/Roman Urdu/English for crisp short turns)
  if (geminiKey && preferEngine !== 'edge') {
    const gemOut = await synthesizeGeminiAudio({ text, apiKey: geminiKey, persona, voiceProfile, emotionHint, styleCue });
    if (gemOut) return gemOut;
  }
  // 2. Fast Free Microsoft Edge Neural Voices (bounded 4.5s per-voice socket race; never falls back to opposite gender)
  try {
    const edgeOut = await synthesizeEdgeNeuralAudio({ text, persona, emotionHint });
    if (edgeOut) return edgeOut;
  } catch {
    /* fallback below */
  }
  // 3. Optional OpenAI Neural TTS
  if (openaiKey) {
    try {
      const isMale = isMalePersona(persona);
      const voice = isMale ? 'onyx' : 'nova';
      const resp = await fetch('https://api.openai.com/v1/audio/speech', {
        method: 'POST',
        headers: { Authorization: `Bearer ${openaiKey}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ model: 'tts-1', voice, input: cleanForFlowingSpeech(text) }),
      });
      if (resp.ok) {
        const ab = Buffer.from(await resp.arrayBuffer());
        if (ab.length > 200) {
          return { ok: true, provider: 'openai-tts', voice, format: 'audio/mp3', audio: ab.toString('base64') };
        }
      }
    } catch {
      /* ignore */
    }
  }
  return { ok: false, error: 'Neural TTS unavailable; browser fallback suggested.' };
}

async function callCloudLLM({ provider, apiKey, model, systemPrompt, history, userPrompt }) {
  const prov = String(provider || 'gemini').trim().toLowerCase();
  const key = String(apiKey || '').trim();
  const chosenModel = String(model || DEFAULT_MODELS[prov] || DEFAULT_MODELS.gemini).trim();
  if (!key) throw new Error('API key missing');

  const trimmedHistory = Array.isArray(history)
    ? history.slice(-6).map((h) => ({
        role: h.role === 'assistant' ? 'assistant' : 'user',
        content: String(h.text || h.content || '').slice(0, 1200),
      })).filter((h) => h.content)
    : [];

  if (prov === 'gemini') {
    const modelsToTry = [...new Set([
      chosenModel === 'gemini-2.5-flash' ? 'gemini-3.5-flash-lite' : chosenModel,
      'gemini-3.5-flash-lite',
      'gemini-3.8-flash',
      'gemini-2.5-flash-lite',
    ])].filter((m) => m && !/^gemini-2\.0/i.test(m));
    const errors = [];
    for (const mdl of modelsToTry) {
      const contents = [
        ...trimmedHistory.map((h) => ({
          role: h.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: h.content }],
        })),
        { role: 'user', parts: [{ text: userPrompt }] },
      ];
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(mdl)}:generateContent?key=${encodeURIComponent(key)}`;
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), 6500);
      try {
        const resp = await fetch(url, {
          method: 'POST',
          signal: ctrl.signal,
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: systemPrompt }] },
            contents,
            generationConfig: { temperature: 0.45, maxOutputTokens: 900 },
          }),
        });
        if (resp.ok) {
          const data = await resp.json();
          const text = data?.candidates?.[0]?.content?.parts?.[0]?.text || '';
          if (text.trim()) return { text: text.trim(), modelUsed: mdl, providerUsed: 'gemini' };
        }
        errors.push(`${mdl} HTTP ${resp.status}: ${(await resp.text()).slice(0, 140)}`);
      } catch (e) {
        errors.push(`${mdl}: ${e?.message || 'timeout'}`);
      } finally {
        clearTimeout(timer);
      }
    }
    throw new Error(`Gemini error (${errors[0] || 'failed'})`);
  }

  if (prov === 'anthropic') {
    const resp = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-api-key': key,
        'anthropic-version': '2023-06-01',
      },
      body: JSON.stringify({
        model: chosenModel,
        max_tokens: 900,
        system: systemPrompt,
        messages: [...trimmedHistory, { role: 'user', content: userPrompt }],
      }),
    });
    if (!resp.ok) throw new Error(`Anthropic HTTP ${resp.status}: ${(await resp.text()).slice(0, 220)}`);
    const data = await resp.json();
    const text = (data?.content || []).map((c) => c.text || '').join('\n').trim();
    if (!text) throw new Error('Empty response from Anthropic');
    return { text, modelUsed: chosenModel, providerUsed: 'anthropic' };
  }

  // OpenAI-compatible: groq, openai, openrouter
  if (prov === 'openai' && key.startsWith('sk-or-')) {
    throw new Error('OpenRouter key (sk-or-...) cannot be used as OpenAI key');
  }
  const endpointMap = {
    groq: 'https://api.groq.com/openai/v1/chat/completions',
    openai: 'https://api.openai.com/v1/chat/completions',
    openrouter: 'https://openrouter.ai/api/v1/chat/completions',
  };
  const endpoint = endpointMap[prov] || endpointMap.openai;
  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${key}`,
  };
  if (prov === 'openrouter') {
    headers['HTTP-Referer'] = 'https://mbasofthub.com';
    headers['X-Title'] = 'MBA SoftHub AI Assistant';
  }
  const modelsToTry =
    prov === 'groq'
      ? [...new Set([chosenModel, 'llama-3.3-70b-versatile', 'openai/gpt-oss-20b', 'llama-3.1-8b-instant'])]
      : [chosenModel];

  let lastProvErr = `${prov.toUpperCase()} request failed`;
  for (const mdl of modelsToTry) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    try {
      const resp = await fetch(endpoint, {
        method: 'POST',
        signal: ctrl.signal,
        headers,
        body: JSON.stringify({
          model: mdl,
          temperature: 0.45,
          max_tokens: 900,
          messages: [
            { role: 'system', content: systemPrompt },
            ...trimmedHistory,
            { role: 'user', content: userPrompt },
          ],
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        const msgObj = data?.choices?.[0]?.message || {};
        const text = String(msgObj.content || '').trim();
        if (text) return { text, modelUsed: mdl, providerUsed: prov };
        lastProvErr = `Empty response from ${prov} (${mdl})`;
        continue;
      }
      lastProvErr = `${prov.toUpperCase()} HTTP ${resp.status}: ${(await resp.text()).slice(0, 180)}`;
    } catch (e) {
      lastProvErr = `${prov.toUpperCase()} (${mdl}): ${e?.message || 'timeout'}`;
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error(lastProvErr);
}

export function mountSaasAiRoutes(app, { query, normalizeTenant, requireTenant, createRateLimiter }) {
  const aiLimiter = typeof createRateLimiter === 'function'
    ? createRateLimiter({ windowMs: 60 * 1000, max: 30 })
    : { middleware: (req, res, next) => next() };
  const aiAuth = typeof requireTenant === 'function'
    ? requireTenant((req) => req.body?.tenant || req.query?.tenant || req.query?.domain || req.headers['x-tenant-id'] || `${normProductSafe(req)}.mbasofthub.com`)
    : (req, res, next) => next();
  function normProductSafe(req) {
    const p = String(req.body?.product || req.query?.product || 'school').trim().toLowerCase().replace(/^rice$/, 'humraz');
    return ['school', 'pharmigo', 'restaurant', 'shopigo', 'humraz'].includes(p) ? p : 'school';
  }
  let tableReady = false;

  async function ensureTable() {
    if (tableReady || typeof query !== 'function') return;
    try {
      await query(`
        CREATE TABLE IF NOT EXISTS saas_ai_settings (
          tenant_id TEXT NOT NULL,
          product TEXT NOT NULL,
          provider TEXT DEFAULT 'gemini',
          model TEXT DEFAULT '',
          api_keys JSONB DEFAULT '{}'::jsonb,
          preferences JSONB DEFAULT '{}'::jsonb,
          updated_at TIMESTAMP DEFAULT now(),
          PRIMARY KEY (tenant_id, product)
        )
      `);
      tableReady = true;
    } catch {
      /* fallback in memory if DB not ready */
    }
  }

  function normProduct(raw) {
    const p = String(raw || 'school').trim().toLowerCase().replace(/^rice$/, 'humraz');
    return ['school', 'pharmigo', 'restaurant', 'shopigo', 'humraz'].includes(p) ? p : 'school';
  }

  function resolveTen(req, prod) {
    const raw =
      req.tenantDomain ||
      req.body?.tenant ||
      req.query?.tenant ||
      req.query?.domain ||
      req.headers['x-tenant-id'] ||
      `${prod}.mbasofthub.com`;
    return typeof normalizeTenant === 'function' ? normalizeTenant(raw) : String(raw).trim().toLowerCase();
  }

  async function readTenantSettings(tenantId, product) {
    const key = `${tenantId}::${product}`;
    await ensureTable();
    try {
      if (typeof query === 'function') {
        const res = await query(
          `SELECT provider, model, api_keys, preferences FROM saas_ai_settings WHERE tenant_id = $1 AND product = $2 LIMIT 1`,
          [tenantId, product]
        );
        if (res?.rows?.[0]) {
          const r = res.rows[0];
          return {
            provider: r.provider || 'gemini',
            model: r.model || '',
            api_keys: r.api_keys || {},
            preferences: r.preferences || {},
          };
        }
      }
    } catch {
      /* fallback */
    }
    return (
      MEM_SETTINGS_FALLBACK.get(key) || {
        provider: 'gemini',
        model: DEFAULT_MODELS.gemini,
        api_keys: {},
        preferences: { voiceEnabled: false, newsRegion: 'PK', personaTone: 'warm' },
      }
    );
  }

  async function writeTenantSettings(tenantId, product, nextObj) {
    const key = `${tenantId}::${product}`;
    MEM_SETTINGS_FALLBACK.set(key, nextObj);
    await ensureTable();
    try {
      if (typeof query === 'function') {
        await query(
          `INSERT INTO saas_ai_settings (tenant_id, product, provider, model, api_keys, preferences, updated_at)
           VALUES ($1, $2, $3, $4, $5::jsonb, $6::jsonb, now())
           ON CONFLICT (tenant_id, product) DO UPDATE SET
             provider = EXCLUDED.provider,
             model = EXCLUDED.model,
             api_keys = EXCLUDED.api_keys,
             preferences = EXCLUDED.preferences,
             updated_at = now()`,
          [
            tenantId,
            product,
            nextObj.provider,
            nextObj.model || '',
            JSON.stringify(nextObj.api_keys || {}),
            JSON.stringify(nextObj.preferences || {}),
          ]
        );
      }
    } catch {
      /* memory fallback already stored */
    }
  }

  function toPublicSettings(row, tenantId, product) {
    const keys = row.api_keys || {};
    const providers = {};
    for (const p of ['gemini', 'groq', 'openai', 'openrouter', 'anthropic']) {
      const secret = keys[p] || '';
      providers[p] = {
        configured: Boolean(secret),
        masked: maskSecret(secret),
        model: (keys[`${p}_model`] || (row.provider === p ? row.model : '')) || DEFAULT_MODELS[p],
      };
    }
    return {
      ok: true,
      tenant: tenantId,
      product,
      activeProvider: row.provider || 'gemini',
      activeModel: row.model || DEFAULT_MODELS[row.provider || 'gemini'] || DEFAULT_MODELS.gemini,
      providers,
      integrations: {
        tavily_api_key: { configured: Boolean(keys.tavily_api_key), masked: maskSecret(keys.tavily_api_key) },
        gnews_api_key: { configured: Boolean(keys.gnews_api_key), masked: maskSecret(keys.gnews_api_key) },
      },
      preferences: {
        voiceEnabled: Boolean(row.preferences?.voiceEnabled),
        newsRegion: row.preferences?.newsRegion || 'PK',
        personaTone: row.preferences?.personaTone || 'warm',
        agentPersona: row.preferences?.agentPersona || 'female',
        languageMode: row.preferences?.languageMode || 'auto',
        voiceEmotion: row.preferences?.voiceEmotion || 'warm',
        voiceProfile: row.preferences?.voiceProfile || '',
      },
    };
  }

  // 1. GET /api/ai/settings
  app.get('/api/ai/settings', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const product = normProduct(req.query?.product);
      const tenantId = resolveTen(req, product);
      const row = await readTenantSettings(tenantId, product);
      res.json(toPublicSettings(row, tenantId, product));
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  // 2. POST /api/ai/settings
  app.post('/api/ai/settings', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const body = req.body || {};
      const product = normProduct(body.product || req.query?.product);
      const tenantId = resolveTen(req, product);
      const current = await readTenantSettings(tenantId, product);
      const nextKeys = { ...(current.api_keys || {}) };

      const nextProvider = ['gemini', 'groq', 'openai', 'openrouter', 'anthropic'].includes(
        String(body.provider || '').trim().toLowerCase()
      )
        ? String(body.provider).trim().toLowerCase()
        : current.provider || 'gemini';

      const providerInput = body.apiKeys || body.providers || {};
      for (const p of ['gemini', 'groq', 'openai', 'openrouter', 'anthropic']) {
        const val = typeof providerInput[p] === 'object' ? providerInput[p]?.apiKey : providerInput[p];
        if (!isMaskedOrEmpty(val)) {
          nextKeys[p] = String(val).trim();
        }
        const mdl = typeof providerInput[p] === 'object' ? providerInput[p]?.model : body[`${p}_model`];
        if (mdl && String(mdl).trim()) {
          nextKeys[`${p}_model`] = String(mdl).trim();
        }
      }

      if (!isMaskedOrEmpty(body.apiKey)) {
        nextKeys[nextProvider] = String(body.apiKey).trim();
      }
      if (!isMaskedOrEmpty(body.tavily_api_key)) {
        nextKeys.tavily_api_key = String(body.tavily_api_key).trim();
      }
      if (!isMaskedOrEmpty(body.gnews_api_key)) {
        nextKeys.gnews_api_key = String(body.gnews_api_key).trim();
      }

      const nextModel =
        (body.model && String(body.model).trim()) ||
        nextKeys[`${nextProvider}_model`] ||
        DEFAULT_MODELS[nextProvider];
      nextKeys[`${nextProvider}_model`] = nextModel;

      const nextPrefs = {
        ...(current.preferences || {}),
        ...(body.preferences || {}),
      };

      const nextObj = {
        provider: nextProvider,
        model: nextModel,
        api_keys: nextKeys,
        preferences: nextPrefs,
      };
      await writeTenantSettings(tenantId, product, nextObj);
      res.json({ ok: true, message: 'AI Settings & API Keys saved successfully!', settings: toPublicSettings(nextObj, tenantId, product) });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message });
    }
  });

  // 3. POST /api/ai/test-key
  app.post('/api/ai/test-key', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const body = req.body || {};
      const product = normProduct(body.product || req.query?.product);
      const tenantId = resolveTen(req, product);
      const provider = String(body.provider || 'gemini').trim().toLowerCase();
      const row = await readTenantSettings(tenantId, product);
      const key = (!isMaskedOrEmpty(body.apiKey) ? String(body.apiKey).trim() : '') || row.api_keys?.[provider] || '';
      if (!key) {
        return res.status(400).json({ ok: false, error: `Please enter a valid ${provider.toUpperCase()} API key first.` });
      }
      const start = Date.now();
      const out = await callCloudLLM({
        provider,
        apiKey: key,
        model: body.model || row.api_keys?.[`${provider}_model`] || DEFAULT_MODELS[provider],
        systemPrompt: 'You are MBA SoftHub Assistant. Reply in 1 short sentence confirming the API key works.',
        history: [],
        userPrompt: 'Connection check: reply Ready!',
      });
      res.json({ ok: true, provider: out.providerUsed, model: out.modelUsed, latencyMs: Date.now() - start, reply: out.text });
    } catch (err) {
      res.status(400).json({ ok: false, error: err.message || 'API key test failed' });
    }
  });

  // 4. GET /api/ai/news
  app.get('/api/ai/news', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const product = normProduct(req.query?.product);
      const tenantId = resolveTen(req, product);
      const domain = String(req.query?.domain || 'pakistan').trim().toLowerCase();
      const q = String(req.query?.q || '').trim();
      const limit = Number(req.query?.limit || 8);
      const row = await readTenantSettings(tenantId, product);
      const region = String(req.query?.region || row.preferences?.newsRegion || 'PK');
      const items = await fetchLiveNews({ domain, queryText: q, region, limit, integrations: row.api_keys || {} });
      res.json({ ok: true, domain, query: q, count: items.length, items });
    } catch (err) {
      res.status(500).json({ ok: false, error: err.message, items: [] });
    }
  });

  // 5. POST /api/ai/copilot — Full Cloud AI Brain for School, Pharmigo, Restaurant & Shopigo
  app.post('/api/ai/copilot', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const body = req.body || {};
      const prompt = String(body.prompt || '').trim();
      if (!prompt) return res.status(400).json({ ok: false, error: 'Prompt is required' });

      const product = normProduct(body.product);
      const tenantId = resolveTen(req, product);
      const userRole = String(body.userRole || 'admin').trim();
      const liveContext = body.liveContext && typeof body.liveContext === 'object' ? body.liveContext : {};
      const history = Array.isArray(body.history) ? body.history : [];

      const row = await readTenantSettings(tenantId, product);
      const prov = String(body.provider || row.provider || 'gemini').trim().toLowerCase();
      const envKeys = {
        gemini: process.env.GEMINI_API_KEY || '',
        groq: process.env.GROQ_API_KEY || '',
        openai: process.env.OPENAI_API_KEY || '',
        openrouter: process.env.OPENROUTER_API_KEY || '',
        anthropic: process.env.ANTHROPIC_API_KEY || '',
      };
      const candidateOrder = [...new Set([prov, 'gemini', 'groq', 'openai', 'openrouter', 'anthropic'])];
      const candidates = [];
      for (const p of candidateOrder) {
        const k =
          p === prov && !isMaskedOrEmpty(body.apiKey)
            ? String(body.apiKey).trim()
            : row.api_keys?.[p] || envKeys[p] || '';
        if (k) {
          const mdl = row.api_keys?.[`${p}_model`] || (p === prov ? row.model : '') || DEFAULT_MODELS[p];
          candidates.push({ provider: p, apiKey: k, model: mdl });
        }
      }

      // Automatic live news / web research enrichment when prompt asks for news or current rates
      const newsIntent = detectNewsIntent(prompt);
      let newsItems = [];
      if (newsIntent) {
        newsItems = await fetchLiveNews({
          domain: newsIntent.domain,
          queryText: newsIntent.queryText,
          region: row.preferences?.newsRegion || 'PK',
          limit: 6,
          integrations: row.api_keys || {},
        });
      }

      const agentPersonaEarly = isMalePersona(body.agentPersona || row.preferences?.agentPersona || 'female')
        ? 'male'
        : 'female';
      const languageModeEarly = normalizeLangMode(
        body.languageMode || body.preferredLanguage || row.preferences?.languageMode || 'auto',
        prompt,
        history
      );

      // If no LLM API key is configured anywhere yet, return rich news directly or clean setup prompt
      if (candidates.length === 0) {
        if (newsItems.length > 0) {
          const listTxt = newsItems
            .map((n, i) => `${i + 1}. **${n.title}** _(${n.source})_`)
            .join('\n');
          const topSpoken = newsItems.slice(0, 3).map((n) => cleanForFlowingSpeech(n.title)).filter(Boolean).join('. ');
          const directIntro =
            languageModeEarly === 'en'
              ? `Here are today's latest headlines. ${topSpoken}`
              : languageModeEarly === 'urdu'
                ? `آج کی تازہ خبریں یہ ہیں۔ ${topSpoken}`
                : `Aaj ki taza khabrain yeh hain. ${topSpoken}`;
          return res.json({
            ok: true,
            mode: 'news_direct',
            persona: agentPersonaEarly,
            languageMode: languageModeEarly,
            mood: 'curious',
            emotionHint: 'clear',
            newsItems,
            needsKey: true,
            speechText: cleanForFlowingSpeech(directIntro),
            reply:
              languageModeEarly === 'en'
                ? `📰 **Live ${newsIntent.domain.toUpperCase()} Headlines:**\n\n${listTxt}\n\n💡 _Tip: Add your free Gemini or Groq key in **🔑 AI Keys** for full bilingual AI summaries._`
                : `📰 **Live ${newsIntent.domain.toUpperCase()} Headlines:**\n\n${listTxt}\n\n💡 _Tip: Advanced Cloud AI analysis ke liye **🔑 AI Keys** button mein apni free Gemini ya Groq key add karein._`,
          });
        }
        const setupReply =
          languageModeEarly === 'en'
            ? '🔑 To unlock Cloud AI replies and Gemini 3.8 expressive voice, click **🔑 AI Keys** at the top and save your free Gemini or Groq key.'
            : '🔑 Full Advanced Cloud AI (`Gemini / Groq / GPT / Claude`) aur Gemini 3.8 emotional voice ke liye upar **🔑 AI Keys** icon par apni free Gemini key save karein. Offline ERP commands abhi bhi kaam kar rahe hain!';
        return res.json({
          ok: true,
          mode: 'needs_key',
          persona: agentPersonaEarly,
          languageMode: languageModeEarly,
          needsKey: true,
          mood: 'helpful',
          emotionHint: 'warm',
          speechText: cleanForFlowingSpeech(setupReply),
          reply: setupReply,
        });
      }

      const newsBlock =
        newsItems.length > 0
          ? `\nVERIFIED LIVE NEWS & RESEARCH SOURCES (${new Date().toISOString()}):\n` +
            newsItems.map((n, i) => `${i + 1}. [${n.source}] ${n.title} — ${n.summary}`).join('\n')
          : '';

      const portalRoleMap = {
        school: 'School & Madrasa Management ERP (Students, Attendance, Fee Challans, Quran Hifz, Teachers, Store, Exams)',
        pharmigo: 'Pharmigo Pharmacy & Medical Store Cloud ERP (POS Sales, Medicine Stock, FEFO Expiry Batches, Narcotics Register, Suppliers/Customers)',
        restaurant: 'Hotel & Restaurant Cloud ERP (KDS Kitchen Orders, Dining Tables, Hotel Rooms, Menu Items, Riders, Profit/Expenses)',
        shopigo: 'Shopigo Retail, POS, Wholesale & Distribution ERP (Inventory, Invoices, Khatabook, Van Trips, Order Bookers)',
      };

      const agentPersona = isMalePersona(body.agentPersona || row.preferences?.agentPersona || 'female')
        ? 'male'
        : 'female';
      const voiceEmotion = String(body.voiceEmotion || row.preferences?.voiceEmotion || row.preferences?.personaTone || 'warm').trim().toLowerCase();
      const voiceProfile = String(body.voiceProfile || row.preferences?.voiceProfile || '').trim();
      const languageMode = normalizeLangMode(
        body.languageMode || body.preferredLanguage || row.preferences?.languageMode || 'auto',
        prompt,
        history
      );

      const languageRule =
        languageMode === 'en'
          ? 'STRICT LANGUAGE RULE: The user has selected ENGLISH MODE. You MUST write BOTH the visible reply AND <speech> 100% in natural, fluent ENGLISH ONLY — even if the user wrote Roman Urdu like "aj ka news" or "kesy ho". NEVER output Urdu Arabic script or Roman Urdu.'
          : languageMode === 'roman_urdu'
            ? 'STRICT LANGUAGE RULE: The user requires ROMAN URDU. Write BOTH the visible reply AND <speech> 100% in natural, conversational Roman Urdu using Latin alphabet ONLY (for example: "Aaj ki taza khabrain yeh hain..."). NEVER output Urdu Arabic script (اردو حروف ہرگز استعمال نہ کریں).'
            : languageMode === 'urdu'
              ? 'STRICT LANGUAGE RULE: Write BOTH the visible reply AND <speech> in clear, natural Urdu Arabic script (اردو) with warm conversational flow.'
              : 'LANGUAGE RULE: Match the exact script of the user query cleanly (English -> English; Roman Urdu -> Latin-script Roman Urdu, NEVER switch to Arabic Urdu script; Urdu script -> Urdu).';

      const stylePersonality =
        voiceEmotion === 'romantic'
          ? 'Express gentle affection, soft warmth, and heartfelt human care like a deeply devoted, charming executive partner.'
          : 'Speak with genuine MBA-Jinn human warmth, grace, and clarity (never stiff or robotic).';

      const personaIdentity =
        agentPersona === 'male'
          ? 'APEX (Confident, warm, caring Male Executive Assistant — English / Roman Urdu / Urdu)'
          : 'MIRA (Warm, empathetic, affectionate, natural Female Neural Assistant — English / Roman Urdu / Urdu)';

      const pkNowStr = new Intl.DateTimeFormat('en-US', {
        timeZone: 'Asia/Karachi',
        weekday: 'long',
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hour12: true,
      }).format(new Date());
      const clientClockStr = liveContext?.clientTime
        ? `${liveContext.clientDate || ''} ${liveContext.clientTime} (${liveContext.clientTimezone || 'Local'})`.trim()
        : pkNowStr;

      const actionSchemaGuide =
        product === 'school'
          ? `UI & DATABASE ACTIONS (emit <action>{JSON}</action> at the very end when executing — ONLY fullName/name & core field are required; NEVER ask for optional rollNo, phone, email!):
  - Navigate to any tab: {"type":"navigate","tab":"dashboard|students|teachers|classes|attendance|hifz|timetable|store|fees|accounts|salaries|exams|certificates|family_accounts|transport|communications|reports|settings"}
  - Enroll student: {"type":"add_student","fullName":"...","fatherName":"Guardian","className":"Class 1","monthlyFee":2000} (if fatherName unknown, use "Guardian", NEVER "?")
  - Update student monthly fee: {"type":"update_student_fee","fullName":"...","monthlyFee":3000}
  - Collect / receive fee payment: {"type":"collect_fee","fullName":"...","amount":2500,"month":"Current Month"}
  - Mark class or student attendance: {"type":"mark_attendance","className":"Class 1","status":"Present|Absent|Leave","studentName":""}
  - Hire / add teacher: {"type":"add_teacher","fullName":"...","subject":"...","salary":25000,"phone":""}
  - Delete / remove student: {"type":"delete_student","fullName":"..."}
  - Add campus expense: {"type":"add_expense","amount":500,"title":"..."}
  - Add store product: {"type":"add_store_product","name":"...","category":"Books|Uniform|Stationery|Canteen","price":350,"stock":50}`
          : product === 'pharmigo'
            ? `UI & DATABASE ACTIONS (emit <action>{JSON}</action> at the very end — NEVER ask for optional barcode, batch, or salt if name & price are given!):
  - Navigate to tab: {"type":"navigate","tab":"dashboard|pos|inventory|expiry|suppliers|customers|reports|settings|narcotics|purchase"}
  - Add medicine: {"type":"add_medicine","name":"...","price":30,"category":"Tablets|Syrups|Capsules|Injections|General"}
  - Update medicine price: {"type":"update_medicine","name":"...","price":35}
  - Delete medicine: {"type":"delete_medicine","name":"..."}
  - Add pharmacy expense: {"type":"add_expense","amount":500,"note":"..."}`
            : product === 'restaurant'
              ? `UI & DATABASE ACTIONS (emit <action>{JSON}</action> at the very end — NEVER ask for optional cost or urdu name!):
  - Navigate to tab: {"type":"navigate","tab":"dashboard|pos|kitchen|tables|hotel|inventory|banquet|staff|expenses|waiter|rider|settings"}
  - Add menu dish: {"type":"add_dish","name":"...","price":450,"category":"bbq|karahi|fastfood|beverages|chinese|desserts|deals","station":"kitchen|bbq|fastfood|bar|bakery"}
  - Update dish price: {"type":"update_dish","name":"...","price":500}
  - Delete dish: {"type":"delete_dish","name":"..."}
  - Add expense: {"type":"add_expense","amount":500,"note":"..."}`
              : `UI & DATABASE ACTIONS (emit <action>{JSON}</action> at the very end — NEVER ask for optional barcode/phone!):
  - Navigate route: {"type":"navigate","route":"/|/pos|/products|/sales|/customers|/suppliers|/expenses|/reports|/settings|/van-loading"}
  - Add product: {"type":"add_product","name":"...","price":500,"stock":20}
  - Update product price: {"type":"update_price","name":"...","price":550}
  - Add expense: {"type":"create_expense","amount":500,"note":"..."}
  - Add customer: {"type":"create_customer","name":"...","phone":""}`;

      const sysPrompt = `You are ${personaIdentity}, embedded inside ${portalRoleMap[product] || product}.
Tenant Portal: ${tenantId} | Current User Role: ${userRole} | Tone Preference: ${voiceEmotion}
CURRENT REAL DATE & TIME: Client Local: ${clientClockStr} | Pakistan (PKT): ${pkNowStr}
${stylePersonality}
LIVE PORTAL TELEMETRY (use exact figures cleanly when asked about business/school/pharmacy/restaurant numbers):
${JSON.stringify(liveContext, null, 2).slice(0, 3200)}
${newsBlock}

${actionSchemaGuide}

INSTRUCTIONS & CAPABILITIES:
1. ${languageRule}
2. Prefix ONLY the very start with one emotional stage bracket from: [warm, delighted], [romantic, soft], [bright, excited], [soft and slow], [warm].
3. For current time or date questions: answer immediately using CURRENT REAL DATE & TIME above.
4. For live news / gold-dollar rates / world affairs: rely strictly on the VERIFIED LIVE NEWS SOURCES above; summarize concisely without printing raw GMT timestamps unless specifically asked.
5. STRICT ANTI-HALLUCINATION & EXECUTION RULE:
   - If the user asks to open a screen/dashboard/settings OR add/save/update a record and gave the key fields (or confirmed "yes"), emit the valid <action>{...}</action> JSON at the very end so the frontend actually runs it!
   - NEVER claim "record has been added/saved" or "screen opened" unless you emit the matching <action>{...}</action> tag! If details are missing, ask concisely ONCE (at most 1 confirmation).
6. Write your visible answer ONCE — do NOT repeat the full summary paragraph twice in the visible message.
7. IMPORTANT FOR VOICE QUALITY: Put 2-3 smooth spoken sentences inside <speech>...</speech> right after your visible reply (and before any <action>...</action>). Keep <speech> purely for voice playback: NO bullet numbers ("1."), NO asterisks, NO URLs, NO GMT dates, NO emojis, NO double dots or extra commas.`;

      let llmOut = null;
      const errList = [];
      for (const cand of candidates) {
        try {
          llmOut = await callCloudLLM({
            provider: cand.provider,
            apiKey: cand.apiKey,
            model: cand.model,
            systemPrompt: sysPrompt,
            history,
            userPrompt: prompt,
          });
          if (llmOut && llmOut.text) break;
        } catch (errCand) {
          errList.push(`${cand.provider}: ${errCand?.message || String(errCand)}`);
        }
      }
      if (!llmOut || !llmOut.text) {
        if (newsItems.length > 0) {
          const listTxt = newsItems
            .map((n, i) => `${i + 1}. **${n.title}** _(${n.source})_`)
            .join('\n');
          const topHeadlines = newsItems.slice(0, 3).map((n) => cleanForFlowingSpeech(n.title)).filter(Boolean).join('. ');
          const directIntro =
            languageMode === 'en'
              ? `Here are today's latest headlines. ${topHeadlines}`
              : languageMode === 'urdu'
                ? `آج کی تازہ خبریں یہ ہیں۔ ${topHeadlines}`
                : `Aaj ki taza khabrain yeh hain. ${topHeadlines}`;
          return res.json({
            ok: true,
            mode: 'news_direct',
            persona: agentPersona,
            voiceProfile: resolveGeminiVoiceName(agentPersona, voiceProfile, voiceEmotion),
            mood: 'curious',
            emotionHint: voiceEmotion || 'clear',
            languageMode,
            newsItems,
            speechText: cleanForFlowingSpeech(directIntro),
            reply:
              languageMode === 'en'
                ? `📰 **Live ${(newsIntent?.domain || 'pakistan').toUpperCase()} Headlines:**\n\n${listTxt}`
                : languageMode === 'urdu'
                  ? `📰 **آج کی تازہ خبریں (${(newsIntent?.domain || 'pakistan').toUpperCase()}):**\n\n${listTxt}`
                  : `📰 **Aaj Ki Taza Khabrain (${(newsIntent?.domain || 'pakistan').toUpperCase()}):**\n\n${listTxt}`,
          });
        }
        throw new Error(errList[0] || 'All configured AI providers failed to respond');
      }

      const { displayRaw, explicitSpeech, action } = extractSpeechSection(llmOut.text);
      const moodInfo = inferMoodAndTone(displayRaw, voiceEmotion);
      const cleanReply = stripActingBracketsOnly(displayRaw) || displayRaw;
      const cleanSpoken = cleanForFlowingSpeech(explicitSpeech || cleanReply, { preserveSoundCues: true }) || stripStageTags(cleanReply);
      res.json({
        ok: true,
        mode: 'cloud_llm',
        provider: llmOut.providerUsed,
        model: llmOut.modelUsed,
        persona: agentPersona,
        voiceProfile: resolveGeminiVoiceName(agentPersona, voiceProfile, moodInfo.emotionHint),
        mood: moodInfo.mood,
        emotionHint: moodInfo.emotionHint,
        languageMode,
        newsItems,
        action: action || null,
        needsKey: false,
        speechText: cleanSpoken,
        reply: cleanReply,
      });
    } catch (err) {
      res.status(200).json({
        ok: false,
        mode: 'error_fallback',
        error: err.message,
        mood: 'careful',
        emotionHint: 'soft',
        reply: `⚠️ Cloud AI error: ${err.message}. Apni **🔑 AI Keys** settings check karein ya free Gemini/Groq key verify karein.`,
      });
    }
  });

  // 6. POST /api/ai/tts — Expressive Male/Female Neural Speech (Gemini 3.8 Expressive TTS -> Edge Neural -> OpenAI)
  app.post('/api/ai/tts', aiAuth, aiLimiter.middleware, async (req, res) => {
    try {
      const body = req.body || {};
      const text = String(body.text || '').trim();
      if (!text) return res.status(400).json({ ok: false, error: 'Text is required for speech synthesis' });

      const product = normProduct(body.product || req.query?.product);
      const tenantId = resolveTen(req, product);
      const row = await readTenantSettings(tenantId, product);
      const persona = String(body.persona || row.preferences?.agentPersona || 'female').trim().toLowerCase();
      const voiceProfile = String(body.voiceProfile || row.preferences?.voiceProfile || '').trim();
      const explicitEmotion = String(body.emotion || row.preferences?.voiceEmotion || '').trim().toLowerCase();
      const moodInfo = inferMoodAndTone(text, explicitEmotion);
      const emotionHint = explicitEmotion || moodInfo.emotionHint || 'warm';

      const geminiKey = String(row.api_keys?.gemini || process.env.GEMINI_API_KEY || '').trim();
      const openaiKey = String(row.api_keys?.openai || process.env.OPENAI_API_KEY || '').trim();
      const preferEngine = String(body.preferEngine || '').trim().toLowerCase();

      const out = await synthesizeSaasSpeech({
        text,
        persona,
        voiceProfile,
        emotionHint,
        styleCue: moodInfo.styleCue,
        geminiKey,
        openaiKey,
        preferEngine,
      });

      if (!out.ok) {
        return res.status(200).json({ ok: false, fallback: 'browser', error: out.error });
      }
      res.json(out);
    } catch (err) {
      res.status(200).json({ ok: false, fallback: 'browser', error: err.message });
    }
  });
}
