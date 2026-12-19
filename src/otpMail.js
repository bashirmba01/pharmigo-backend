// Email OTP delivery via Resend — diagnosable, secret-safe.
// The client always gets a generic message; the server log gets the reason
// (Resend HTTP status + error name/message). The API key is never logged.

const FROM_RE = /^([^<>]+<)?[^\s<>]+@[^\s<>]+\.[^\s<>]+>?$/;

export function validateResendConfig(env = process.env) {
  const problems = [];
  const key = String(env.RESEND_API_KEY || '').trim();
  const from = String(env.RESEND_FROM || 'MBA SoftHub <noreply@mbasofthub.com>').trim();
  if (!key) problems.push('RESEND_API_KEY is not set');
  if (!FROM_RE.test(from)) problems.push(`RESEND_FROM format looks invalid: "${from}" (expected "Name <sender@verified-domain>" or a bare email)`);
  return { configured: problems.length === 0, problems, from };
}

export function logResendBootStatus(env = process.env, log = console) {
  const cfg = validateResendConfig(env);
  if (cfg.configured) {
    log.log(`[otp] Resend configured (from: ${cfg.from})`);
  } else {
    log.warn(`[otp] Email OTP NOT configured: ${cfg.problems.join('; ')}. Recovery falls back to Recovery Key / License Key.`);
  }
  return cfg;
}

// Returns { ok:true } or { ok:false, reason, status?, resendError? }.
// reason is for server logs only — never return it to the client verbatim.
export async function sendOtpEmail({ env = process.env, fetchImpl = fetch, domain, email, otp, log = console }) {
  const cfg = validateResendConfig(env);
  if (!cfg.configured) {
    log.warn(`[otp] send skipped for ${domain}: ${cfg.problems.join('; ')}`);
    return { ok: false, reason: 'not_configured' };
  }
  let res;
  try {
    res = await fetchImpl('https://api.resend.com/emails', {
      method: 'POST',
      headers: { Authorization: `Bearer ${String(env.RESEND_API_KEY).trim()}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: cfg.from,
        to: [email],
        subject: `Admin Password Reset OTP (${domain})`,
        text: `Your MBA SoftHub portal verification code for ${domain} is: ${otp} (valid for 10 minutes).`,
      }),
    });
  } catch (err) {
    log.error(`[otp] Resend request failed for ${domain}: network error: ${err?.message || err}`);
    return { ok: false, reason: 'network_error' };
  }
  if (!res.ok) {
    let detail = '';
    try {
      const body = await res.json();
      detail = [body?.name, body?.message].filter(Boolean).join(': ').slice(0, 300);
    } catch { /* non-JSON error body */ }
    log.error(`[otp] Resend rejected OTP for ${domain}: HTTP ${res.status}${detail ? ` — ${detail}` : ''}. Check RESEND_FROM domain verification and API key permissions.`);
    return { ok: false, reason: 'resend_rejected', status: res.status, resendError: detail };
  }
  log.log(`[otp] OTP email sent for ${domain} (Resend HTTP ${res.status})`);
  return { ok: true };
}
