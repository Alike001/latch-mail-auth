import { describe, expect, it } from "vitest";

import { evaluateSpf, LookupError, parseDmarc, pickSpf, requestedLookup, spfTerms, spoofingProtection } from "../src/mail.js";

const fakeDns = (zone: Record<string, string[]>) => async (name: string) => zone[name] ?? [];

describe("SPF", () => {
  it("counts lookup-costing terms per RFC 7208 §4.6.4", () => {
    const t = spfTerms("v=spf1 ip4:192.0.2.0/24 include:_spf.example.net a mx:mail.example.com ptr exists:%{i}.x.example redirect=_spf.example.org");
    expect(t.lookups).toBe(6); // include, a, mx, ptr, exists, redirect; ip4 is free
    expect(t.includes).toEqual(["_spf.example.net"]);
    expect(t.redirect).toBe("_spf.example.org");
    expect(spfTerms("v=spf1 -all").all).toBe("-all");
    expect(spfTerms("v=spf1 all").all).toBe("+all");
    expect(spfTerms("v=spf1 a/24 mx/24//64 ~all").lookups).toBe(2);
  });

  it("walks includes and redirects and totals their lookups", async () => {
    const dns = fakeDns({
      "a.example": ["v=spf1 include:b.example include:c.example ~all"],
      "b.example": ["v=spf1 ip4:192.0.2.1 a -all"],
      "c.example": ["v=spf1 include:d.example ?all"],
      "d.example": ["v=spf1 mx -all"],
    });
    const r = await evaluateSpf("v=spf1 include:a.example -all", dns);
    expect(r.dns_lookups).toBe(6); // a, b, c (includes) + a-mech + d (include) + mx
    expect(r.includes).toEqual(["a.example", "b.example", "c.example", "d.example"]);
    expect(r.error).toBeNull();
    expect(r.all).toBe("-all");
  });

  it("flags more than 10 lookups, missing includes and duplicate records", async () => {
    const many = Object.fromEntries(Array.from({ length: 11 }, (_, i) => [`s${i}.example`, ["v=spf1 -all"]]));
    const big = await evaluateSpf(`v=spf1 ${Object.keys(many).map((d) => `include:${d}`).join(" ")} -all`, fakeDns(many));
    expect(big.error).toMatch(/more than 10 DNS lookups/);
    const missing = await evaluateSpf("v=spf1 include:gone.example -all", fakeDns({}));
    expect(missing.error).toMatch(/gone.example publishes no SPF record/);
    expect(pickSpf(["v=spf1 -all", "v=spf1 ~all"]).error).toMatch(/more than one SPF record/);
    expect(pickSpf(["google-site-verification=x"]).record).toBeNull();
  });

  it("takes the all qualifier from a redirect target", async () => {
    const r = await evaluateSpf("v=spf1 redirect=_spf.example", fakeDns({ "_spf.example": ["v=spf1 ip4:192.0.2.0/24 -all"] }));
    expect(r.all).toBe("-all");
    expect(r.dns_lookups).toBe(1);
  });

  it("does not loop on include cycles", async () => {
    const r = await evaluateSpf("v=spf1 include:x.example -all", fakeDns({ "x.example": ["v=spf1 include:y.example -all"], "y.example": ["v=spf1 include:x.example -all"] }));
    expect(r.dns_lookups).toBe(3);
  });
});

describe("DMARC", () => {
  it("parses policy, subdomain policy, pct and reporting", () => {
    const d = parseDmarc(["v=DMARC1; p=reject; sp=quarantine; pct=50; rua=mailto:a@example.com,mailto:b@example.com"]);
    expect(d).toMatchObject({ policy: "reject", subdomain_policy: "quarantine", pct: 50, error: null });
    expect(d.reporting).toHaveLength(2);
    expect(parseDmarc(["v=DMARC1; p=none"]).subdomain_policy).toBe("none");
    expect(parseDmarc([]).record).toBeNull();
    expect(parseDmarc(["v=DMARC1; p=bogus"]).error).toMatch(/no valid p=/);
    expect(parseDmarc(["v=DMARC1; p=none", "v=DMARC1; p=reject"]).error).toMatch(/more than one/);
  });

  it("grades spoofing protection", () => {
    const spf = { record: "v=spf1 -all", all: "-all", dns_lookups: 0, includes: [], error: null };
    expect(spoofingProtection(spf, parseDmarc(["v=DMARC1; p=reject"]))).toBe("enforced");
    expect(spoofingProtection(spf, parseDmarc(["v=DMARC1; p=quarantine; pct=20"]))).toBe("partial");
    expect(spoofingProtection(null, parseDmarc(["v=DMARC1; p=reject"]))).toBe("partial");
    expect(spoofingProtection(spf, parseDmarc(["v=DMARC1; p=none"]))).toBe("monitoring_only");
    expect(spoofingProtection(spf, parseDmarc([]))).toBe("none");
  });
});

describe("record_type aliases", () => {
  it("maps mail names to the DNS names they live at", () => {
    expect(requestedLookup("example.com", "dmarc")).toEqual({ name: "_dmarc.example.com", type: "TXT" });
    expect(requestedLookup("example.com", "SPF")).toEqual({ name: "example.com", type: "TXT" });
    expect(requestedLookup("example.com", "TLS-RPT")).toEqual({ name: "_smtp._tls.example.com", type: "TXT" });
    expect(requestedLookup("example.com", "DKIM", "s1")).toEqual({ name: "s1._domainkey.example.com", type: "TXT" });
    expect(requestedLookup("example.com", "mx")).toEqual({ name: "example.com", type: "MX" });
    expect(() => requestedLookup("example.com", "DKIM")).toThrow(LookupError);
  });
});

describe("compact answer", () => {
  it("states the lookup result and the mail-auth verdict", async () => {
    const { compact } = await import("../src/handler.js");
    const full = {
      domain: "apple-id-verify.co", record_type: "SPF", queried: { name: "apple-id-verify.co", type: "TXT" }, lookup_ok: false, rcode: "NXDOMAIN",
      records: [], spf: null, dmarc: { record: null, policy: null, pct: null }, dkim: null, spoofing_protection: "none",
      findings: ["No SPF record: any server can claim to send for this domain"], checked_at: "2026-12-29T15:05:41Z",
    } as unknown as Parameters<typeof compact>[0];
    const short = compact(full);
    expect(short).toMatchObject({ lookup_ok: false, rcode: "NXDOMAIN", spf: null, dmarc: null });
    expect(short.answer).toBe(
      "No: the DNS SPF lookup for apple-id-verify.co (TXT at apple-id-verify.co) failed with DNS status 3 (NXDOMAIN): the name does not exist, so apple-id-verify.co has no SPF or DMARC record and no real mail can come from it.",
    );
  });

  it("gives the SPF record, not every TXT record, for an SPF question", async () => {
    const { compact } = await import("../src/handler.js");
    const spf = "v=spf1 include:_fidelitynets.fmr.com include:_fidelitypartners-a.fidelity.com -all";
    const full = {
      domain: "fidelity.com", record_type: "SPF", queried: { name: "fidelity.com", type: "TXT" }, lookup_ok: true, rcode: "NOERROR",
      records: [{ data: "MS=ms52443120" }, { data: spf }, { data: "google-site-verification=abc" }],
      spf: { record: spf, error: null, all: "-all", dns_lookups: 5 },
      dmarc: { record: "v=DMARC1; p=reject; rua=mailto:d@fmr.com", policy: "reject", pct: 100 }, dkim: null, spoofing_protection: "enforced",
      findings: [], checked_at: "2026-12-30T16:16:38Z",
    } as unknown as Parameters<typeof compact>[0];
    const short = compact(full);
    expect(short.records).toEqual([spf]);
    expect(short.record_count).toBe(3);
    expect(short.answer).toBe(
      `Yes: the DNS SPF lookup for fidelity.com (TXT at fidelity.com) succeeded with DNS status 0 (NOERROR) and returned 3 records. Its SPF record: ${spf}. fidelity.com is protected against spoofing of its sender address: DMARC p=reject, SPF ends -all (5 of 10 DNS lookups).`,
    );
    expect(short.answer).not.toContain("MS=ms52443120");
  });
});
