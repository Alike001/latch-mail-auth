// Mail authentication audit: SPF (RFC 7208), DMARC (RFC 7489), DKIM (RFC 6376), MX and null MX (RFC 7505),
// MTA-STS (RFC 8461) and TLS-RPT (RFC 8460), all read from the zones' authoritative nameservers.
import { lookup, LookupError, type LookupReport, normaliseName, normaliseType } from "./resolve.js";

export { LookupError };

const SPF_LOOKUP_LIMIT = 10;

export interface SpfResult {
  record: string | null;
  all: string | null;
  dns_lookups: number;
  includes: string[];
  error: string | null;
}

export interface DmarcResult {
  record: string | null;
  policy: string | null;
  subdomain_policy: string | null;
  pct: number;
  reporting: string[];
  error: string | null;
}

async function txt(name: string): Promise<{ report: LookupReport | null; values: string[]; error: string | null }> {
  try {
    const report = await lookup(name, "TXT");
    return { report, values: report.records.map((r) => r.data), error: null };
  } catch (error) {
    return { report: null, values: [], error: error instanceof LookupError ? error.code : String(error) };
  }
}

export function pickSpf(values: string[]): { record: string | null; error: string | null } {
  const spf = values.filter((v) => /^v=spf1(\s|$)/i.test(v.trim()));
  if (spf.length === 0) return { record: null, error: null };
  if (spf.length > 1) return { record: spf[0], error: "permerror: more than one SPF record (RFC 7208 §4.5)" };
  return { record: spf[0].trim(), error: null };
}

/** Terms that cost a DNS lookup under RFC 7208 §4.6.4. */
export function spfTerms(record: string): { lookups: number; includes: string[]; redirect: string | null; all: string | null } {
  let lookups = 0;
  const includes: string[] = [];
  let redirect: string | null = null;
  let all: string | null = null;
  for (const term of record.trim().split(/\s+/).slice(1)) {
    const t = term.toLowerCase();
    // Optional dual CIDR after a or mx: "/24", "//64" or "/24//64" (RFC 7208 §5.6).
    const m = /^([+\-~?]?)(include|a|mx|ptr|exists|all)(?::(.+?))?(?:\/\d{1,2})?(?:\/\/\d{1,3})?$/.exec(t);
    if (t.startsWith("redirect=")) {
      redirect = t.slice(9);
      lookups++;
    } else if (m) {
      const [, qualifier, mechanism, target] = m;
      if (mechanism === "all") all = `${qualifier || "+"}all`;
      else lookups++;
      if (mechanism === "include" && target) includes.push(target);
    }
  }
  return { lookups, includes, redirect, all };
}

/** Counts DNS lookups through include and redirect chains, stopping once the RFC limit is passed. */
export async function evaluateSpf(record: string, fetchTxt: (name: string) => Promise<string[]> = async (n) => (await txt(n)).values): Promise<SpfResult> {
  const seen = new Set<string>();
  const includes: string[] = [];
  let total = 0;
  let error: string | null = null;
  const top = spfTerms(record);
  let all = top.all;

  async function walk(terms: ReturnType<typeof spfTerms>, depth: number): Promise<void> {
    total += terms.lookups;
    if (total > SPF_LOOKUP_LIMIT || depth > 10) return;
    const targets = [...terms.includes, ...(terms.redirect ? [terms.redirect] : [])].filter((t) => !t.includes("%") && !seen.has(t));
    targets.forEach((t) => seen.add(t)); // macros (%) expand per message and cannot be counted statically
    includes.push(...targets);
    // Fetch one level in parallel, then descend in record order so the count is deterministic.
    const children = await Promise.all(targets.map(async (target) => ({ target, ...pickSpf(await fetchTxt(target)) })));
    for (const { target, record: child, error: childError } of children) {
      if (!child) {
        error ??= `permerror: ${target} publishes no SPF record`;
        continue;
      }
      if (childError) error ??= `${childError} at ${target}`;
      const childTerms = spfTerms(child);
      if (terms.redirect === target && !all) all = childTerms.all;
      await walk(childTerms, depth + 1);
      if (total > SPF_LOOKUP_LIMIT) return;
    }
  }
  await walk(top, 0);
  if (total > SPF_LOOKUP_LIMIT) error = `permerror: more than ${SPF_LOOKUP_LIMIT} DNS lookups (RFC 7208 §4.6.4)`;
  return { record, all, dns_lookups: total, includes, error };
}

export function parseDmarc(values: string[]): DmarcResult {
  const records = values.filter((v) => /^v=dmarc1\s*(;|$)/i.test(v.trim()));
  if (records.length === 0) return { record: null, policy: null, subdomain_policy: null, pct: 100, reporting: [], error: null };
  if (records.length > 1) return { record: records[0], policy: null, subdomain_policy: null, pct: 100, reporting: [], error: "more than one DMARC record: receivers ignore both (RFC 7489 §6.6.3)" };
  const tags = Object.fromEntries(
    records[0]
      .split(";")
      .map((part) => part.trim().split("="))
      .filter((kv) => kv.length === 2)
      .map(([k, v]) => [k.trim().toLowerCase(), v.trim()]),
  );
  const policy = tags.p?.toLowerCase() ?? null;
  const valid = policy === "none" || policy === "quarantine" || policy === "reject";
  return {
    record: records[0],
    policy: valid ? policy : null,
    subdomain_policy: tags.sp?.toLowerCase() ?? (valid ? policy : null),
    pct: tags.pct ? Number(tags.pct) : 100,
    reporting: (tags.rua ?? "").split(",").map((s: string) => s.trim()).filter(Boolean),
    error: valid ? null : "DMARC record has no valid p= tag",
  };
}

export function spoofingProtection(spf: SpfResult | null, dmarc: DmarcResult): "enforced" | "partial" | "monitoring_only" | "none" {
  if (dmarc.policy === "reject" || dmarc.policy === "quarantine") return dmarc.pct >= 100 && spf?.record && !spf.error ? "enforced" : "partial";
  if (dmarc.policy === "none") return "monitoring_only";
  return "none";
}

const ALIASES: Record<string, (domain: string, selector?: string) => { name: string; type: string }> = {
  SPF: (d) => ({ name: d, type: "TXT" }),
  DMARC: (d) => ({ name: `_dmarc.${d}`, type: "TXT" }),
  "MTA-STS": (d) => ({ name: `_mta-sts.${d}`, type: "TXT" }),
  MTASTS: (d) => ({ name: `_mta-sts.${d}`, type: "TXT" }),
  TLSRPT: (d) => ({ name: `_smtp._tls.${d}`, type: "TXT" }),
  "TLS-RPT": (d) => ({ name: `_smtp._tls.${d}`, type: "TXT" }),
  DKIM: (d, s) => {
    if (!s) throw new LookupError(400, "dkim_selector_required", "A DKIM key lives at <selector>._domainkey.<domain>: pass dkim_selector");
    return { name: `${s}._domainkey.${d}`, type: "TXT" };
  },
};

export function requestedLookup(domain: string, recordType: string, selector?: string): { name: string; type: string } {
  const key = recordType.trim().toUpperCase();
  if (ALIASES[key]) return ALIASES[key](domain, selector);
  return { name: domain, type: normaliseType(key).name };
}

export async function audit(rawDomain: string, rawType: string, rawSelector?: string) {
  const domain = normaliseName(rawDomain);
  const selector = rawSelector?.trim().toLowerCase() || undefined;
  if (selector && !/^[a-z0-9]([a-z0-9._-]{0,62})$/.test(selector)) throw new LookupError(400, "invalid_selector", "dkim_selector must be a DNS label such as google or selector1");
  const asked = requestedLookup(domain, rawType, selector);

  const [main, apex, dmarcTxt, mx, stsTxt, rptTxt, dkimTxt] = await Promise.all([
    lookup(asked.name, asked.type),
    txt(domain),
    txt(`_dmarc.${domain}`),
    lookup(domain, "MX").catch(() => null),
    txt(`_mta-sts.${domain}`),
    txt(`_smtp._tls.${domain}`),
    selector ? txt(`${selector}._domainkey.${domain}`) : Promise.resolve(null),
  ]);

  const picked = pickSpf(apex.values);
  const spf = picked.record ? await evaluateSpf(picked.record) : null;
  if (spf && picked.error) spf.error = picked.error;
  const dmarc = parseDmarc(dmarcTxt.values);
  const mxHosts = mx?.records.filter((r) => r.type === "MX").map((r) => r.data) ?? [];
  const nullMx = mxHosts.length === 1 && /^0 \.$/.test(mxHosts[0]);
  const dkim = dkimTxt ? { selector, record: dkimTxt.values.find((v) => /(^|;)\s*(v=DKIM1|p=)/i.test(v)) ?? null } : null;
  const protection = spoofingProtection(spf, dmarc);

  const findings: string[] = [];
  if (!spf) findings.push("No SPF record: any server can claim to send for this domain");
  else {
    if (spf.error) findings.push(`SPF ${spf.error}`);
    if (spf.all === "+all") findings.push("SPF ends in +all: every server on the internet is authorised");
    if (spf.all === "?all") findings.push("SPF ends in ?all: neutral, unauthorised senders are not rejected");
    if (!spf.all) findings.push("SPF has no all mechanism: unlisted senders get a neutral result");
  }
  if (!dmarc.record) findings.push("No DMARC record: receivers get no policy for failed mail");
  else if (dmarc.error) findings.push(dmarc.error);
  else if (dmarc.policy === "none") findings.push("DMARC p=none: monitoring only, spoofed mail is still delivered");
  else if (dmarc.pct < 100) findings.push(`DMARC applies to only ${dmarc.pct}% of failing mail`);
  if (nullMx) findings.push("Null MX (RFC 7505): the domain declares it accepts no mail");
  else if (mxHosts.length === 0) findings.push("No MX record: mail falls back to the A record, if any");
  if (selector && !dkim?.record) findings.push(`No DKIM key at ${selector}._domainkey.${domain}`);

  return {
    domain,
    record_type: rawType.trim().toUpperCase(),
    queried: asked,
    lookup_ok: main.lookup_ok,
    rcode: main.rcode,
    has_record: main.has_record,
    records: main.records,
    authoritative: main.authoritative,
    spoofing_protection: protection,
    spf,
    dmarc,
    mx: { hosts: mxHosts, null_mx: nullMx },
    mta_sts: stsTxt.values.find((v) => /^v=STSv1/i.test(v)) ?? null,
    tls_rpt: rptTxt.values.find((v) => /^v=TLSRPTv1/i.test(v)) ?? null,
    dkim,
    findings,
    checked_at: new Date().toISOString(),
    method: "All records read from the zones' own authoritative nameservers (recursion off)",
  };
}
