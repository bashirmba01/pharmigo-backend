const SYNVOICE_BASE_URL = 'https://synvoice.io';
const DEFAULT_CREDITS_LIMIT = 100000;

function splitKeys(raw) {
  return String(raw || '')
    .split(/[,;\s\r\n]+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 10);
}

function maskKey(k) {
  const s = String(k || '').trim();
  if (s.length <= 10) return '••••••••';
  return `${s.slice(0, 6)}••••••${s.slice(-4)}`;
}

export function mountSynvoiceProxyRoutes(app, deps) {
  const { query, requireAdmin, evaluateMachineEntitlement } = deps;

  async function getServiceSettings() {
    let dbCfg = { keys: [], default_credits_limit: DEFAULT_CREDITS_LIMIT };
    try {
      const r = await query(`SELECT value FROM mba_service_settings WHERE key = 'synvoice_pool' LIMIT 1`);
      if (r.rows.length > 0 && r.rows[0].value && typeof r.rows[0].value === 'object') {
        const val = r.rows[0].value;
        if (Array.isArray(val.keys)) {
          dbCfg.keys = val.keys.map((k) => String(k || '').trim()).filter((k) => k.length >= 10);
        }
        if (Number(val.default_credits_limit) > 0) {
          dbCfg.default_credits_limit = Number(val.default_credits_limit);
        }
      }
    } catch {
      /* ignore before schema init */
    }
    const envKeys = [
      ...splitKeys(process.env.SYNVOICE_API_KEYS),
      ...splitKeys(process.env.SYNVOICE_API_KEY),
    ];
    const mergedKeys = Array.from(new Set([...dbCfg.keys, ...envKeys]));
    return {
      dbKeys: dbCfg.keys,
      envKeys,
      allKeys: mergedKeys,
      defaultCreditsLimit: dbCfg.default_credits_limit || DEFAULT_CREDITS_LIMIT,
    };
  }

  function extractMachineAuth(req) {
    const prod = String(
      req.headers['x-mba-product']
      || req.body?.product
      || req.query?.product
      || 'BADUB'
    ).trim().toUpperCase();
    const hwid = String(
      req.headers['x-mba-hwid']
      || req.body?.hwid
      || req.query?.hwid
      || ''
    ).trim().toUpperCase();
    return { prod, hwid };
  }

  function isExhaustionResponse(status, text = '') {
    const low = String(text || '').toLowerCase();
    if (status === 429 && /(too many generations|current ones finish|concurrent|in progress)/i.test(low)) {
      return false;
    }
    if (status === 401 || status === 402 || status === 403 || status === 429) {
      if (status === 403 && /model_access_restricted/i.test(low) && !/api_access_disabled/i.test(low)) {
        return false;
      }
      return true;
    }
    return /(insufficient credit|out of credit|credits exhausted|quota exceeded|invalid api key|unauthorized)/i.test(low);
  }

  function setCreditHeaders(res, limit, used, cost = 0) {
    const lim = Math.max(0, Number(limit ?? DEFAULT_CREDITS_LIMIT));
    const usd = Math.max(0, Number(used ?? 0));
    const rem = Math.max(0, lim - usd);
    res.setHeader('X-MBA-Credits-Limit', String(lim));
    res.setHeader('X-MBA-Credits-Used', String(usd));
    res.setHeader('X-MBA-Credits-Remaining', String(rem));
    res.setHeader('X-MBA-Credits-Cost', String(cost));
  }

  async function requireValidMachine(req, res, { needCredits = false } = {}) {
    const { prod, hwid } = extractMachineAuth(req);
    if (!hwid || hwid.length < 16) {
      res.status(400).json({ ok: false, code: 'INVALID_HWID', message: 'Valid Hardware ID required.' });
      return null;
    }
    const ent = await evaluateMachineEntitlement(prod, hwid);
    if (!ent || !ent.allowed) {
      res.status(403).json({
        ok: false,
        code: ent?.code || 'LICENSE_REQUIRED',
        message: ent?.message || 'Active BA Dub Studio Pro license or 3-day trial required.',
      });
      return null;
    }
    const creditsLimit = Number(ent.creditsLimit ?? DEFAULT_CREDITS_LIMIT);
    const creditsUsed = Number(ent.creditsUsed ?? 0);
    const creditsRemaining = Math.max(0, creditsLimit - creditsUsed);
    setCreditHeaders(res, creditsLimit, creditsUsed, 0);

    if (needCredits && creditsRemaining <= 0) {
      res.status(402).json({
        ok: false,
        code: 'CREDITS_EXHAUSTED',
        credits_limit: creditsLimit,
        credits_used: creditsUsed,
        credits_remaining: 0,
        buy_url: 'https://synvoice.io/',
        message: `All ${creditsLimit.toLocaleString()} included Premium SynVoice Credits have been used on this PC. Purchase more at https://synvoice.io/ or switch to Free Voices.`,
      });
      return null;
    }
    return { prod, hwid, ent, creditsLimit, creditsUsed, creditsRemaining };
  }

  // Public Machine Credit Balance Check
  app.get('/api/v2/synvoice/credits', async (req, res) => {
    try {
      const m = await requireValidMachine(req, res, { needCredits: false });
      if (!m) return;
      const cfg = await getServiceSettings();
      return res.json({
        ok: true,
        allowed: true,
        credits_limit: m.creditsLimit,
        credits_used: m.creditsUsed,
        credits_remaining: m.creditsRemaining,
        exhausted: m.creditsRemaining <= 0,
        has_server_pool: cfg.allKeys.length > 0,
        buy_url: 'https://synvoice.io/',
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Proxy SynVoice Catalog Search / Browse (Does NOT deduct user credits)
  app.get('/api/v2/synvoice/voices', async (req, res) => {
    try {
      const m = await requireValidMachine(req, res, { needCredits: false });
      if (!m) return;
      const cfg = await getServiceSettings();
      if (!cfg.allKeys.length) {
        return res.status(503).json({
          ok: false,
          code: 'SERVER_POOL_UNCONFIGURED',
          message: 'SynVoice master key pool is not configured on backend yet.',
        });
      }
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(req.query || {})) {
        if (k === 'product' || k === 'hwid') continue;
        if (v !== undefined && v !== null && String(v) !== '') {
          qs.set(k, String(v));
        }
      }
      const targetUrl = `${SYNVOICE_BASE_URL}/v1/voices${qs.toString() ? `?${qs.toString()}` : ''}`;
      let lastErr = '';
      for (const apiKey of cfg.allKeys) {
        try {
          const upstream = await fetch(targetUrl, {
            method: 'GET',
            headers: {
              Authorization: `Bearer ${apiKey}`,
              'X-API-Key': apiKey,
              'User-Agent': 'MBASoftHub-Proxy/1.0',
            },
            signal: AbortSignal.timeout(15000),
          });
          const bodyText = await upstream.text();
          if (upstream.ok) {
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            return res.status(200).send(bodyText);
          }
          lastErr = `HTTP ${upstream.status}: ${bodyText.slice(0, 140)}`;
          if (!isExhaustionResponse(upstream.status, bodyText)) {
            return res.status(upstream.status).send(bodyText);
          }
        } catch (ex) {
          lastErr = ex.message;
        }
      }
      return res.status(502).json({ ok: false, error: lastErr || 'SynVoice upstream error' });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  // Proxy SynVoice TTS & Deduct Exact Character Credits Atomically (1 char = 1 credit)
  app.post('/api/v2/synvoice/tts/:voiceId', async (req, res) => {
    try {
      const m = await requireValidMachine(req, res, { needCredits: true });
      if (!m) return;
      const cfg = await getServiceSettings();
      if (!cfg.allKeys.length) {
        return res.status(503).json({
          ok: false,
          code: 'SERVER_POOL_UNCONFIGURED',
          message: 'Master SynVoice API key pool not configured on MBA SoftHub backend. Add keys in Admin Panel or use your own key from synvoice.io.',
        });
      }

      const voiceId = String(req.params.voiceId || '').trim();
      const text = String(req.body?.text || '').trim();
      if (!voiceId || !text) {
        return res.status(400).json({ ok: false, message: 'voiceId and text are required.' });
      }

      const charCost = Math.max(1, text.length);
      const basePayload = { text };
      const expPayload = req.body?.voice_settings && typeof req.body.voice_settings === 'object'
        ? { text, voice_settings: req.body.voice_settings }
        : basePayload;

      let audioBuf = null;
      let contentType = 'audio/mpeg';
      let lastErr = '';

      for (const apiKey of cfg.allKeys) {
        let downloadUrl = '';
        let reqErr = '';
        let payloadUse = expPayload;

        for (let concTry = 0; concTry < 5; concTry += 1) {
          let upstream = await fetch(`${SYNVOICE_BASE_URL}/v1/text-to-speech/${encodeURIComponent(voiceId)}`, {
            method: 'POST',
            headers: {
              Authorization: `Bearer ${apiKey}`,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify(payloadUse),
            signal: AbortSignal.timeout(22000),
          }).catch((e) => ({ ok: false, status: 599, text: async () => e.message }));

          if ((upstream.status === 400 || upstream.status === 422) && payloadUse !== basePayload) {
            payloadUse = basePayload;
            upstream = await fetch(`${SYNVOICE_BASE_URL}/v1/text-to-speech/${encodeURIComponent(voiceId)}`, {
              method: 'POST',
              headers: {
                Authorization: `Bearer ${apiKey}`,
                'Content-Type': 'application/json',
              },
              body: JSON.stringify(basePayload),
              signal: AbortSignal.timeout(22000),
            }).catch((e) => ({ ok: false, status: 599, text: async () => e.message }));
          }

          const rawText = await upstream.text();
          if (upstream.status === 429 && /(too many generations|current ones finish|concurrent|in progress)/i.test(rawText) && concTry < 4) {
            let waitSec = 3.5;
            try {
              const j = JSON.parse(rawText);
              waitSec = Math.max(1.5, Math.min(9.0, Number(j.retry_after || 3.5) + 0.4));
            } catch { /* default wait */ }
            await new Promise((r) => setTimeout(r, waitSec * 1000));
            continue;
          }

          if (upstream.status === 200 || upstream.status === 202) {
            let jsonOut = {};
            try { jsonOut = JSON.parse(rawText); } catch { jsonOut = {}; }
            downloadUrl = jsonOut.download_url || jsonOut.result_audio_url || '';
            const statusUrl = jsonOut.status_url || '';
            if (!downloadUrl && statusUrl) {
              const deadline = Date.now() + 28000;
              while (Date.now() < deadline) {
                await new Promise((r) => setTimeout(r, 380));
                try {
                  const pr = await fetch(statusUrl.startsWith('/') ? `${SYNVOICE_BASE_URL}${statusUrl}` : statusUrl, {
                    headers: { Authorization: `Bearer ${apiKey}` },
                    signal: AbortSignal.timeout(10000),
                  });
                  if (pr.ok) {
                    const pj = await pr.json();
                    const pdata = pj?.data || pj || {};
                    if (pdata.status === 'completed') {
                      downloadUrl = pdata.download_url || pdata.result_audio_url || '';
                      break;
                    }
                    if (pdata.status === 'failed' || pdata.status === 'error') {
                      reqErr = String(pdata.error_message || 'SynVoice synthesis failed');
                      break;
                    }
                  }
                } catch { /* retry poll */ }
              }
            }
          } else {
            reqErr = `HTTP ${upstream.status}: ${rawText.slice(0, 160)}`;
          }
          break;
        }

        if (downloadUrl) {
          const fullDl = downloadUrl.startsWith('/') ? `${SYNVOICE_BASE_URL}${downloadUrl}` : downloadUrl;
          const dlResp = await fetch(fullDl, {
            headers: { Authorization: `Bearer ${apiKey}` },
            signal: AbortSignal.timeout(25000),
          }).catch(() => null);
          if (dlResp && dlResp.ok) {
            const arr = Buffer.from(await dlResp.arrayBuffer());
            if (arr.length >= 200) {
              audioBuf = arr;
              contentType = dlResp.headers.get('content-type') || 'audio/mpeg';
              break;
            }
          }
          lastErr = 'Audio download failed';
        } else {
          lastErr = reqErr || 'SynVoice generation timed out';
          if (isExhaustionResponse(0, lastErr)) {
            continue;
          }
          if (!/(HTTP 401|HTTP 402|HTTP 403|HTTP 429)/.test(lastErr)) {
            break;
          }
        }
      }

      if (!audioBuf) {
        return res.status(502).json({ ok: false, code: 'SYNVOICE_UPSTREAM_FAILED', message: lastErr || 'SynVoice upstream failed.' });
      }

      const upd = await query(
        `UPDATE mba_desktop_machines
         SET credits_used = LEAST(COALESCE(credits_limit, $4), COALESCE(credits_used, 0) + $3),
             credits_updated_at = now(),
             last_seen_at = now()
         WHERE product_code = $1 AND hwid_hash = $2
         RETURNING credits_limit, credits_used`,
        [m.prod, m.hwid, charCost, DEFAULT_CREDITS_LIMIT]
      );
      const row = upd.rows[0] || { credits_limit: m.creditsLimit, credits_used: m.creditsUsed + charCost };
      setCreditHeaders(res, row.credits_limit, row.credits_used, charCost);
      res.setHeader('Content-Type', contentType);
      return res.status(200).send(audioBuf);
    } catch (err) {
      return res.status(500).json({ ok: false, message: err.message });
    }
  });

  // Proxy SynVoice Instant Voice Clone (requires remaining credits > 0)
  app.post('/api/v2/synvoice/clone', async (req, res) => {
    try {
      const m = await requireValidMachine(req, res, { needCredits: true });
      if (!m) return;
      const cfg = await getServiceSettings();
      if (!cfg.allKeys.length) {
        return res.status(503).json({
          ok: false,
          code: 'SERVER_POOL_UNCONFIGURED',
          message: 'Master SynVoice API key pool not configured on MBA SoftHub backend.',
        });
      }
      const { voice_name = 'Clone', gender = 'male', description = '', audio_b64 = '' } = req.body || {};
      if (!audio_b64 || String(audio_b64).length < 100) {
        return res.status(400).json({ ok: false, message: 'audio_b64 WAV payload is required.' });
      }
      const wavBuf = Buffer.from(String(audio_b64), 'base64');
      let lastErr = '';

      for (const apiKey of cfg.allKeys) {
        try {
          const form = new FormData();
          form.append('voice_name', String(voice_name || 'Clone').slice(0, 64));
          form.append('gender', String(gender || 'male').toLowerCase());
          form.append('description', String(description || 'BA Dub Studio Clone').slice(0, 180));
          form.append('audio', new Blob([wavBuf], { type: 'audio/wav' }), `${String(voice_name || 'clone').replace(/[^a-zA-Z0-9_-]/g, '_')}.wav`);

          const upstream = await fetch(`${SYNVOICE_BASE_URL}/api/voice-clone`, {
            method: 'POST',
            headers: { Authorization: `Bearer ${apiKey}` },
            body: form,
            signal: AbortSignal.timeout(65000),
          });
          const bodyText = await upstream.text();
          if (upstream.ok) {
            setCreditHeaders(res, m.creditsLimit, m.creditsUsed, 0);
            res.setHeader('Content-Type', 'application/json; charset=utf-8');
            return res.status(upstream.status).send(bodyText);
          }
          lastErr = `HTTP ${upstream.status}: ${bodyText.slice(0, 160)}`;
          if (!isExhaustionResponse(upstream.status, bodyText)) {
            return res.status(upstream.status).send(bodyText);
          }
        } catch (ex) {
          lastErr = ex.message;
        }
      }
      return res.status(502).json({ ok: false, message: lastErr || 'SynVoice cloning failed' });
    } catch (err) {
      return res.status(500).json({ ok: false, message: err.message });
    }
  });

  // Admin: Inspect & Manage Server SynVoice Pool + Global Default Credits
  app.get('/api/v2/admin/synvoice/config', requireAdmin, async (_req, res) => {
    try {
      const cfg = await getServiceSettings();
      const statuses = await Promise.all(cfg.allKeys.map(async (k, idx) => {
        const source = idx < cfg.dbKeys.length ? 'Admin DB Pool' : 'Render Env';
        try {
          const r = await fetch(`${SYNVOICE_BASE_URL}/v1/user`, {
            headers: { Authorization: `Bearer ${k}` },
            signal: AbortSignal.timeout(8000),
          });
          if (r.ok) {
            const j = await r.json();
            const u = j?.user || j || {};
            return {
              index: idx,
              masked: maskKey(k),
              source,
              removable: idx < cfg.dbKeys.length,
              ok: Number(u.credits_balance ?? 1) > 0,
              plan_name: u.plan_name || 'Active',
              credits_balance: u.credits_balance ?? null,
            };
          }
          return { index: idx, masked: maskKey(k), source, removable: idx < cfg.dbKeys.length, ok: false, plan_name: `HTTP ${r.status}`, credits_balance: null };
        } catch (ex) {
          return { index: idx, masked: maskKey(k), source, removable: idx < cfg.dbKeys.length, ok: false, plan_name: ex.message, credits_balance: null };
        }
      }));
      return res.json({
        ok: true,
        default_credits_limit: cfg.defaultCreditsLimit,
        keys_count: cfg.allKeys.length,
        db_keys_count: cfg.dbKeys.length,
        env_keys_count: cfg.envKeys.length,
        statuses,
      });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });

  app.post('/api/v2/admin/synvoice/config', requireAdmin, async (req, res) => {
    try {
      const cfg = await getServiceSettings();
      const action = String(req.body?.action || 'add').toLowerCase();
      let nextDbKeys = [...cfg.dbKeys];
      let nextDefaultLimit = cfg.defaultCreditsLimit;

      if (req.body?.default_credits_limit !== undefined) {
        const parsedLim = parseInt(String(req.body.default_credits_limit), 10);
        if (!Number.isNaN(parsedLim) && parsedLim >= 0) {
          nextDefaultLimit = parsedLim;
        }
      }
      if (action === 'add' && req.body?.keys !== undefined) {
        const incoming = Array.isArray(req.body.keys) ? req.body.keys.flatMap(splitKeys) : splitKeys(req.body.keys);
        nextDbKeys = Array.from(new Set([...nextDbKeys, ...incoming]));
      } else if (action === 'replace' && req.body?.keys !== undefined) {
        const incoming = Array.isArray(req.body.keys) ? req.body.keys.flatMap(splitKeys) : splitKeys(req.body.keys);
        nextDbKeys = Array.from(new Set(incoming));
      } else if (action === 'remove_index') {
        const rmIdx = parseInt(String(req.body?.index ?? -1), 10);
        if (rmIdx >= 0 && rmIdx < nextDbKeys.length) {
          nextDbKeys.splice(rmIdx, 1);
        }
      }

      await query(
        `INSERT INTO mba_service_settings (key, value, updated_at)
         VALUES ('synvoice_pool', $1::jsonb, now())
         ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
        [JSON.stringify({ keys: nextDbKeys, default_credits_limit: nextDefaultLimit })]
      );
      return res.json({ ok: true, db_keys_count: nextDbKeys.length, default_credits_limit: nextDefaultLimit });
    } catch (err) {
      return res.status(500).json({ ok: false, error: err.message });
    }
  });
}
