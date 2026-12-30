import type { IncomingMessage, ServerResponse } from "node:http";

import { audit, LookupError } from "./mail.js";

export const ABOUT = {
  name: "Latch Mail Authentication Audit",
  intent: "EMAIL_SECURITY_GENERAL",
  description:
    "Does this domain protect its mail against spoofing? Reads SPF, DMARC, MX, MTA-STS, TLS-RPT and (with a selector) " +
    "DKIM from the zones' own authoritative nameservers, counts SPF DNS lookups through every include against the " +
    "RFC 7208 limit of 10, and reports the DMARC policy, a spoofing_protection verdict and plain-language findings.",
  endpoint: "GET /mail?domain=<domain>&record_type=<TXT|MX|SPF|DMARC|DKIM|MTA-STS|TLS-RPT|A|…>&dkim_selector=<optional>",
  answers: "lookup_ok is true when the authoritative answer to the requested lookup is NOERROR",
  not_checked: ["message headers or attachments (this audits a domain's DNS, not a message)", "DKIM keys without a selector (selectors are not discoverable)"],
  examples: ["/mail?domain=gmail.com&record_type=TXT", "/mail?domain=github.com&record_type=DMARC", "/mail?domain=google.com&record_type=DKIM&dkim_selector=20230601"],
  source_code: "https://github.com/Alike001/latch-mail-auth",
};

/** The answer a buyer reads: the lookup result, the mail-auth verdict and one sentence. ?detail=full has everything. */
export function compact(report: Awaited<ReturnType<typeof audit>>) {
  const { spf, dmarc } = report;
  const type = report.record_type.toUpperCase();
  // Name the lookup in the question's own terms (DNS {type} lookup for {name}), then where it was actually asked.
  const asked = `${type} lookup for ${report.domain}`;
  const where = report.queried.type !== type || report.queried.name !== report.domain ? ` (TXT at ${report.queried.name})` : "";
  const q = `the DNS ${asked}${where}`;
  const all = report.records.map((r) => r.data);
  // For an SPF question only the v=spf1 record is relevant; the other TXT records are site-verification tokens.
  const isSpf = (v: string) => /^v=spf1(\s|$)/i.test(v);
  const records = type === "SPF" ? all.filter(isSpf) : all;
  const count = `${all.length} record${all.length === 1 ? "" : "s"}`;
  // DMARC without its report addresses: the policy is what matters to a reader.
  const dmarcShort = dmarc.record ? dmarc.record.split(";").map((t) => t.trim()).filter((t) => t && !/^(rua|ruf)=/i.test(t)).join("; ") : null;
  let detail = "";
  if (report.lookup_ok && all.length) {
    if (type === "SPF" || type === "TXT") detail = spf ? ` Its SPF record: ${spf.record}.` : " None of them is an SPF record.";
    else if (type === "DMARC") detail = dmarcShort ? ` DMARC record: ${dmarcShort}.` : "";
    else detail = ` ${all.slice(0, 3).map((v) => (v === "0 ." ? "0 . (null MX: the domain accepts no mail)" : v)).join("; ")}${all.length > 3 ? `, and ${all.length - 3} more` : ""}.`;
  }
  const lookup = report.lookup_ok
    ? all.length
      ? `Yes: ${q} succeeded with DNS status 0 (NOERROR) and returned ${count}.${detail}`
      : `Yes: ${q} succeeded with DNS status 0 (NOERROR), but the name has no ${report.queried.type} records.`
    : report.rcode === "NXDOMAIN"
      ? `No: ${q} failed with DNS status 3 (NXDOMAIN): the name does not exist, so ${report.domain} has no SPF or DMARC record and no real mail can come from it.`
      : `No: ${q} failed with DNS status ${report.rcode}.`;
  const spfText = spf ? `SPF ${spf.error ? "is invalid" : `ends ${spf.all ?? "without an all rule"}`} (${spf.dns_lookups} of 10 DNS lookups)` : "there is no SPF record";
  const verdict =
    report.spoofing_protection === "enforced"
      ? `${report.domain} is protected against spoofing of its sender address: DMARC p=${dmarc.policy}, ${spfText}.`
      : report.spoofing_protection === "monitoring_only"
        ? `${report.domain} only monitors spoofing: DMARC p=none lets forged mail through; ${spfText}.`
        : `${report.domain} is not protected against spoofing: ${dmarc.policy ? `DMARC p=${dmarc.policy}` : "there is no DMARC record"}; ${spfText}.`;
  return {
    domain: report.domain,
    record_type: report.record_type,
    lookup_ok: report.lookup_ok,
    rcode: report.rcode,
    record_count: all.length,
    records,
    // The answer states the lookup asked about; the spoofing verdict is in spoofing_protection and findings.
    answer: lookup,
    verdict,
    spf: spf ? { record: spf.record, valid: !spf.error, all: spf.all, dns_lookups: spf.dns_lookups } : null,
    dmarc: dmarc.record ? { record: dmarc.record, policy: dmarc.policy, pct: dmarc.pct } : null,
    dkim: report.dkim,
    spoofing_protection: report.spoofing_protection,
    findings: report.findings,
    source: "the domain's authoritative nameservers, queried directly",
    checked_at: report.checked_at,
  };
}

function send(res: ServerResponse, status: number, body: unknown): void {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  res.setHeader("cache-control", "no-store");
  res.end(JSON.stringify(body));
}

export async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "method_not_allowed" });
  if (url.pathname === "/health") return send(res, 200, { ok: true, node: process.version });
  const isMail = url.pathname === "/mail" || url.pathname === "/api/mail";
  const isRoot = url.pathname === "/" || url.pathname === "/api" || url.pathname === "/api/index";
  if (!isMail && !isRoot) return send(res, 404, { error: "not_found", see: "/" });
  if (isRoot && !url.searchParams.has("domain")) return send(res, 200, ABOUT);

  const domain = (url.searchParams.get("domain") ?? url.searchParams.get("name") ?? "").trim();
  const type = (url.searchParams.get("record_type") ?? url.searchParams.get("type") ?? "TXT").trim();
  const selector = url.searchParams.get("dkim_selector") ?? url.searchParams.get("selector") ?? undefined;
  if (!domain || domain.length > 260 || type.length > 12) {
    console.log(JSON.stringify({ query: url.search, status: 400 }));
    return send(res, 400, { error: "domain_required", message: "Pass domain and record_type, e.g. /mail?domain=example.com&record_type=TXT" });
  }
  try {
    const report = await audit(domain, type, selector);
    const body = url.searchParams.get("detail") === "full" ? report : compact(report);
    // The question as received and the answer sent, so a validation run can be checked afterwards.
    console.log(JSON.stringify({ query: url.search, ua: req.headers["user-agent"] ?? null, answer: body }));
    send(res, 200, body);
  } catch (error) {
    if (error instanceof LookupError) {
      console.log(JSON.stringify({ query: url.search, status: error.status, error: error.code }));
      return send(res, error.status, { error: error.code, message: error.message, domain, record_type: type });
    }
    console.error(error);
    send(res, 500, { error: "internal_error" });
  }
}
