// Answers a DNS question from the zone's own authoritative nameservers, not from a cache.
import { isIP } from "node:net";

import { type DnsRecord, type DnsResponse, query, TYPES } from "./wire.js";

export class LookupError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/** Public recursive resolvers, used only to find the zone's nameservers and their addresses. */
const DISCOVERY = ["1.1.1.1", "8.8.8.8", "9.9.9.9"];
const MAX_SERVERS = 3;
const MAX_CNAME_HOPS = 8;

export interface ServerAnswer {
  nameserver: string;
  address: string;
  rcode: string;
  authoritative: boolean;
  records: DnsRecord[];
  error?: string;
}

export interface LookupReport {
  name: string;
  record_type: string;
  has_record: boolean;
  lookup_ok: boolean;
  rcode: string;
  records: DnsRecord[];
  cname_chain: string[];
  zone: string;
  authoritative: boolean;
  servers_agree: boolean;
  identical_records: boolean;
  servers: ServerAnswer[];
  checked_at: string;
  method: string;
}

const NAME_PATTERN = /^(?=.{1,253}$)([a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z0-9-]{2,63}$/;

export function normaliseName(input: string): string {
  let value = input.trim().toLowerCase();
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(value)) {
    try {
      value = new URL(value).hostname;
    } catch {
      throw new LookupError(400, "invalid_name", "Pass a domain name such as example.com");
    }
  }
  value = value.replace(/^\S+@/, "").replace(/\/.*$/, "").replace(/\.$/, "");
  if (isIP(value)) throw new LookupError(400, "ip_address_not_supported", "Pass a domain name; reverse (PTR) lookups are not served");
  const ascii = value.normalize("NFC");
  if (/[^\x00-\x7f]/.test(ascii)) {
    try {
      value = new URL(`http://${ascii}`).hostname;
    } catch {
      throw new LookupError(400, "invalid_name", "Pass a domain name such as example.com");
    }
  }
  if (!NAME_PATTERN.test(value)) throw new LookupError(400, "invalid_name", "Pass a domain name such as example.com");
  return value;
}

export function normaliseType(input: string): { name: string; code: number } {
  const name = input.trim().toUpperCase();
  const code = TYPES[name];
  if (!code || name === "PTR") {
    throw new LookupError(400, "unsupported_record_type", `Supported record types: ${Object.keys(TYPES).filter((t) => t !== "PTR").join(", ")}`);
  }
  return { name, code };
}

async function recursive(name: string, type: number): Promise<DnsResponse> {
  let last: unknown;
  for (const server of DISCOVERY) {
    try {
      const response = await query(server, name, type, { recursionDesired: true });
      if (response.rcode !== 2) return response; // SERVFAIL: try the next resolver
      last = new Error(`SERVFAIL from ${server}`);
    } catch (error) {
      last = error;
    }
  }
  throw new LookupError(502, "discovery_failed", `Could not reach a resolver to find the nameservers (${String(last)})`);
}

/**
 * The zone apex is the closest enclosing name that owns NS records. Walking up label by label (rather than asking a
 * resolver for the SOA) keeps an alias in the zone that publishes it: resolvers follow CNAMEs, so an NS answer owned
 * by another name means "not a zone cut here".
 */
const ZONE_TTL_MS = 5 * 60_000;
const zoneCache = new Map<string, { at: number; zone: Promise<string> }>();
const nsCache = new Map<string, { at: number; servers: Promise<{ nameserver: string; address: string }[]> }>();

function cached<T>(cache: Map<string, { at: number } & Record<string, unknown>>, key: string, field: string, make: () => Promise<T>): Promise<T> {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < ZONE_TTL_MS) return hit[field] as Promise<T>;
  const value = make();
  cache.set(key, { at: Date.now(), [field]: value });
  value.catch(() => cache.delete(key)); // never cache a failure
  return value;
}

function findZone(name: string): Promise<string> {
  return cached(zoneCache as never, name, "zone", () => findZoneUncached(name));
}

async function findZoneUncached(name: string): Promise<string> {
  const labels = name.split(".");
  for (let i = 0; i < labels.length; i++) {
    const candidate = labels.slice(i).join(".");
    const response = await recursive(candidate, TYPES.NS);
    if (response.answers.some((r) => r.type === "NS" && r.name === candidate)) return candidate;
    // NXDOMAIN/NODATA carries the enclosing zone's SOA in the authority section.
    const soa = response.authority.find((r) => r.type === "SOA");
    if (soa && (candidate === soa.name || candidate.endsWith(`.${soa.name}`))) return soa.name;
  }
  return ""; // the root zone
}

function nameservers(zone: string): Promise<{ nameserver: string; address: string }[]> {
  return cached(nsCache as never, zone, "servers", () => nameserversUncached(zone));
}

async function nameserversUncached(zone: string): Promise<{ nameserver: string; address: string }[]> {
  const ns = (await recursive(zone, TYPES.NS)).answers.filter((r) => r.type === "NS").map((r) => r.data).sort();
  if (ns.length === 0) throw new LookupError(502, "no_nameservers", `${zone} lists no NS records`);
  const addresses = await Promise.all(
    ns.slice(0, MAX_SERVERS + 1).map(async (nameserver) => {
      const a = (await recursive(nameserver, TYPES.A).catch(() => null))?.answers.find((r) => r.type === "A");
      return a ? { nameserver, address: a.data } : null;
    }),
  );
  const found = addresses.filter((x): x is { nameserver: string; address: string } => x !== null).slice(0, MAX_SERVERS);
  if (found.length === 0) throw new LookupError(502, "nameserver_unreachable", `None of the nameservers of ${zone} has an IPv4 address`);
  return found;
}

/** Servers agree when they give the same response code and the same yes/no on records of the type asked. */
function sameVerdict(a: ServerAnswer, b: ServerAnswer, type: string): boolean {
  const has = (s: ServerAnswer) => s.records.some((r) => r.type === type);
  return a.rcode === b.rcode && has(a) === has(b);
}

function sameRecords(a: ServerAnswer, b: ServerAnswer): boolean {
  const key = (s: ServerAnswer) => s.records.map((r) => `${r.type} ${r.data}`).sort().join(",");
  return key(a) === key(b);
}

async function askZone(name: string, type: number): Promise<{ zone: string; answers: ServerAnswer[] }> {
  // A DS record is published by the parent zone, at the delegation point.
  const zone = type === TYPES.DS ? await findZone(name.split(".").slice(1).join(".")) : await findZone(name);
  const servers = await nameservers(zone);
  const answers = await Promise.all(
    servers.map(async ({ nameserver, address }): Promise<ServerAnswer> => {
      try {
        const response = await query(address, name, type);
        return { nameserver, address, rcode: response.rcodeName, authoritative: response.authoritative, records: response.answers };
      } catch (error) {
        return { nameserver, address, rcode: "NO_ANSWER", authoritative: false, records: [], error: String((error as Error).message ?? error) };
      }
    }),
  );
  return { zone, answers };
}

export async function lookup(rawName: string, rawType: string, now: () => Date = () => new Date()): Promise<LookupReport> {
  const name = normaliseName(rawName);
  const type = normaliseType(rawType);
  const chain: string[] = [];
  const servers: ServerAnswer[] = [];
  let current = name;
  let zone = "";

  for (let hop = 0; hop <= MAX_CNAME_HOPS; hop++) {
    const asked = await askZone(current, type.code);
    zone ||= asked.zone;
    servers.push(...asked.answers);
    const answered = asked.answers.filter((a) => a.rcode !== "NO_ANSWER" && a.rcode !== "SERVFAIL" && a.rcode !== "REFUSED");
    if (answered.length === 0) {
      throw new LookupError(502, "nameservers_did_not_answer", `No authoritative nameserver of ${asked.zone} answered for ${current}`);
    }
    const first = answered[0];
    const wanted = first.records.filter((r) => r.type === type.name && r.name === current);
    const cname = first.records.find((r) => r.type === "CNAME" && r.name === current);
    if (type.name !== "CNAME" && wanted.length === 0 && cname && first.rcode === "NOERROR") {
      // The answer is an alias. Follow it, possibly into another zone, like a resolver would.
      chain.push(cname.data);
      if (chain.length > MAX_CNAME_HOPS) throw new LookupError(502, "cname_loop", "CNAME chain longer than 8 hops");
      current = cname.data;
      continue;
    }

    const agree = answered.every((a) => sameVerdict(a, first, type.name));
    const identical = answered.every((a) => sameRecords(a, first));
    const records = first.records.filter((r) => r.type === type.name || (r.type === "CNAME" && type.name === "CNAME"));
    return {
      name,
      record_type: type.name,
      has_record: first.rcode === "NOERROR" && records.length > 0,
      lookup_ok: first.rcode === "NOERROR",
      rcode: first.rcode,
      records,
      cname_chain: chain,
      zone,
      authoritative: answered.every((a) => a.authoritative),
      servers_agree: agree,
      identical_records: identical,
      servers,
      checked_at: now().toISOString(),
      method: "Queried the zone's own nameservers directly (recursion off); public resolvers were used only to find them",
    };
  }
  throw new LookupError(502, "cname_loop", "CNAME chain longer than 8 hops");
}
