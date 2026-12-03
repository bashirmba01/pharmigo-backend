/**
 * MBA SoftHub Unified Cloud SaaS AI Copilot Router
 * Powers School, Pharmigo, Restaurant/Hotel, and Shopigo web portals on api.mbasofthub.com.
 * Features:
 *  - Per-tenant API key vault (Gemini, Groq, OpenAI, OpenRouter, Anthropic, Tavily, GNews) — masked on read
 *  - Live News & Research RSS aggregator (Pakistan, World, Business, Urdu, Tech + topic search)
 *  - Multi-provider Cloud LLM Copilot with Portal Telemetry + Emotion/Tone metadata
 */

const MEM_SETTINGS_FALLBACK = new Map();

const DEFAULT_MODELS = {
  gemini: 'gemini-2.5-flash',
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
  return unique;
}

function detectNewsIntent(prompt) {
  const low = String(prompt || '').toLowerCase();
  const isNews = /(news|khabar|khabrain|headline|headlines|aaj ki|taza|today rate|gold rate|dollar rate|petrol price|weather|mausam|match score|cricket|research|psx|stock market|breaking)/.test(low)
    || /(خبریں|تازہ خبر|آج کا ریٹ|ڈالر|سونا|موسم)/.test(prompt || '');
  if (!isNews) return null;

  let domain = 'pakistan';
  if (/[\u0600-\u06FF]/.test(prompt || '') && /(خبریں|تازہ|دنیا)/.test(prompt || '')) domain = 'urdu';
  else if (/(world|international|global|middle east|gaza|ukraine|usa|uk)/.test(low)) domain = 'world';
  else if (/(business|market|stock|psx|dollar|gold|petrol|economy|bank|rupee)/.test(low)) domain = 'business';
  else if (/(tech|ai|software|coding|chatgpt|gemini|openai)/.test(low)) domain = 'tech';

  const isTopicSearch = /(gold|dollar|petrol|weather|mausam|cricket|rate|price|research|what is|who is|why|kya rate|batao)/.test(low);
  return { domain, queryText: isTopicSearch ? prompt : '' };
}

function inferMoodAndTone(replyText) {
  const low = String(replyText || '').toLowerCase();
  if (/(warning|alert|error|expired|shortage|due|arrears|low stock|urgent|خبردار|ختم)/.test(low)) {
    return { mood: 'careful', emotionHint: 'soft' };
  }
  if (/(congrat|success|added|updated|saved|great|excellent|kamyab|مبارک|محفوظ)/.test(low)) {
    return { mood: 'happy', emotionHint: 'delighted' };
  }
  if (/(headline|breaking|live|news|taza|خبریں)/.test(low)) {
    return { mood: 'curious', emotionHint: 'warm' };
  }
  return { mood: 'warm', emotionHint: 'warm' };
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
    const modelsToTry = [...new Set([chosenModel, 'gemini-2.5-flash', 'gemini-2.0-flash'])];
    let lastErr = 'Gemini request failed';
    for (const mdl of modelsToTry) {
      const contents = [
        ...trimmedHistory.map((h) => ({
          role: h.role === 'assistant' ? 'model' : 'user',
          parts: [{ text: h.content }],
        })),
        { role: 'user', parts: [{ text: userPrompt }] },
      ];
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(mdl)}:generateContent?key=${encodeURIComponent(key)}`;
      const resp = await fetch(url, {
        method: 'POST',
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
      lastErr = `Gemini HTTP ${resp.status}: ${(await resp.text()).slice(0, 220)}`;
    }
    throw new Error(lastErr);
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
  const resp = await fetch(endpoint, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      model: chosenModel,
      temperature: 0.45,
      max_tokens: 900,
      messages: [
        { role: 'system', content: systemPrompt },
        ...trimmedHistory,
        { role: 'user', content: userPrompt },
      ],
    }),
  });
  if (!resp.ok) throw new Error(`${prov.toUpperCase()} HTTP ${resp.status}: ${(await resp.text()).slice(0, 220)}`);
  const data = await resp.json();
  const text = data?.choices?.[0]?.message?.content?.trim() || '';
  if (!text) throw new Error(`Empty response from ${prov}`);
  return { text, modelUsed: chosenModel, providerUsed: prov };
}

export function mountSaasAiRoutes(app, { query, normalizeTenant }) {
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
    const p = String(raw || 'school').trim().toLowerCase();
    return ['school', 'pharmigo', 'restaurant', 'shopigo'].includes(p) ? p : 'school';
  }

  function resolveTen(req, prod) {
    const raw =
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
      },
    };
  }

  // 1. GET /api/ai/settings
  app.get('/api/ai/settings', async (req, res) => {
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
  app.post('/api/ai/settings', async (req, res) => {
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
  app.post('/api/ai/test-key', async (req, res) => {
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
  app.get('/api/ai/news', async (req, res) => {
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
  app.post('/api/ai/copilot', async (req, res) => {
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
      const envFallback =
        prov === 'gemini'
          ? process.env.GEMINI_API_KEY
          : prov === 'groq'
            ? process.env.GROQ_API_KEY
            : prov === 'openai'
              ? process.env.OPENAI_API_KEY
              : '';
      const activeKey =
        (!isMaskedOrEmpty(body.apiKey) ? String(body.apiKey).trim() : '') ||
        row.api_keys?.[prov] ||
        envFallback ||
        '';
      const activeModel = row.api_keys?.[`${prov}_model`] || row.model || DEFAULT_MODELS[prov];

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

      // If no LLM API key is configured anywhere yet, return rich news directly or clean setup prompt
      if (!activeKey) {
        if (newsItems.length > 0) {
          const listTxt = newsItems
            .map((n, i) => `${i + 1}. **${n.title}** _(${n.source}${n.pubDate ? ` • ${n.pubDate.slice(0, 16)}` : ''})_`)
            .join('\n');
          return res.json({
            ok: true,
            mode: 'news_direct',
            mood: 'curious',
            emotionHint: 'warm',
            newsItems,
            needsKey: true,
            reply: `📰 **Live ${newsIntent.domain.toUpperCase()} Headlines:**\n\n${listTxt}\n\n💡 _Tip: Advanced Cloud AI analysis ke liye **🔑 AI Keys** button mein apni free Gemini ya Groq key add karein._`,
          });
        }
        return res.json({
          ok: true,
          mode: 'needs_key',
          needsKey: true,
          mood: 'helpful',
          emotionHint: 'warm',
          reply:
            '🔑 Full Advanced Cloud AI (`Gemini / Groq / GPT / Claude`) use karne ke liye upar **🔑 AI Keys** icon par click karke apni free Gemini ya Groq API key save karein. Offline instant ERP entries aur bulk lists abhi bhi kaam kar rahi hain!',
        });
      }

      const newsBlock =
        newsItems.length > 0
          ? `\nVERIFIED LIVE NEWS & RESEARCH SOURCES (${new Date().toISOString()}):\n` +
            newsItems.map((n, i) => `${i + 1}. [${n.source}] ${n.title} (${n.pubDate}) — ${n.summary}`).join('\n')
          : '';

      const portalRoleMap = {
        school: 'School & Madrasa Management ERP (Students, Attendance, Fee Challans, Quran Hifz, Teachers, Store, Exams)',
        pharmigo: 'Pharmigo Pharmacy & Medical Store Cloud ERP (POS Sales, Medicine Stock, FEFO Expiry Batches, Narcotics Register, Suppliers/Customers)',
        restaurant: 'Hotel & Restaurant Cloud ERP (KDS Kitchen Orders, Dining Tables, Hotel Rooms, Menu Items, Riders, Profit/Expenses)',
        shopigo: 'Shopigo Retail, POS, Wholesale & Distribution ERP (Inventory, Invoices, Khatabook, Van Trips, Order Bookers)',
      };

      const sysPrompt = `You are the MBA SoftHub AI Copilot embedded inside ${portalRoleMap[product] || product}.
Tenant Portal: ${tenantId} | Current User Role: ${userRole} | Persona Tone: ${row.preferences?.personaTone || 'warm'}
LIVE PORTAL TELEMETRY (use exact figures cleanly when asked about business/school/pharmacy/restaurant numbers):
${JSON.stringify(liveContext, null, 2).slice(0, 3200)}
${newsBlock}

INSTRUCTIONS & CAPABILITIES:
1. Reply in the EXACT language & script of the user: English, Roman Urdu (Hinglish), Urdu Arabic script (اردو), Arabic, or Pashto.
2. Be warm, empathetic, professional, and crisp (easy to listen to if spoken aloud). Start with the key answer immediately.
3. For live news / gold-dollar rates / world affairs: rely strictly on the VERIFIED LIVE NEWS SOURCES above; summarize clearly with sources. Never fabricate unverified facts.
4. For ERP data entry or edits (adding student, fee update, adding medicine, menu dish update, expense entry): tell the user cleanly what exact record can be added or edited, OR guide them with the exact command syntax/tab if they want an immediate write. Never falsely claim database writes unless confirmed.
5. Keep responses concise (under ~220 words unless user asks for a detailed report).`;

      const llmOut = await callCloudLLM({
        provider: prov,
        apiKey: activeKey,
        model: activeModel,
        systemPrompt: sysPrompt,
        history,
        userPrompt: prompt,
      });

      const moodInfo = inferMoodAndTone(llmOut.text);
      res.json({
        ok: true,
        mode: 'cloud_llm',
        provider: llmOut.providerUsed,
        model: llmOut.modelUsed,
        mood: moodInfo.mood,
        emotionHint: moodInfo.emotionHint,
        newsItems,
        needsKey: false,
        reply: llmOut.text,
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
}
