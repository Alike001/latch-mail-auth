# Latch Mail Authentication Audit

A [Telegraph](https://anjoman.ai) Miner for **`EMAIL_SECURITY_GENERAL`**: *does this domain protect its email against spoofing?*

It reads every mail-authentication record **from the zones' own authoritative nameservers** (recursion off, built-in DNS wire client), so the answer reflects what the domain publishes right now, not a resolver's cache. Then it checks those records the way a receiving mail server would:

| Record | What is checked |
|---|---|
| SPF (RFC 7208) | One record only; the `all` qualifier (`+all` and `?all` flagged); **DNS lookups counted through every include and redirect against the limit of 10**, past which receivers return permerror; includes that publish no SPF |
| DMARC (RFC 7489) | One record only; `p`, `sp`, `pct`, `rua` |
| MX (RFC 7505) | Mail hosts; a null MX (`0 .`) means the domain accepts no mail |
| MTA-STS, TLS-RPT | `_mta-sts` and `_smtp._tls` TXT records |
| DKIM (RFC 6376) | The key at `<selector>._domainkey.<domain>`, when `dkim_selector` is given |

The answer gives `spoofing_protection` and `findings`:

| `spoofing_protection` | Meaning |
|---|---|
| `enforced` | DMARC `p=quarantine` or `p=reject` at `pct=100`, and SPF is valid |
| `partial` | Enforcing DMARC, but at a reduced `pct` or with a broken or missing SPF |
| `monitoring_only` | `p=none`: reports are sent, spoofed mail is still delivered |
| `none` | No DMARC policy |

`findings` explains each problem in plain words.

`lookup_ok` is the scored field: `true` when the requested DNS lookup (`domain` and `record_type`) returned `NOERROR`. `record_type` also accepts the mail names `SPF`, `DMARC`, `DKIM`, `MTA-STS` and `TLS-RPT`, which map to the DNS names those records live at.

- **Live:** https://latch-mail-auth.vercel.app
- **Hosting:** Vercel serverless (Node.js 22).

## Try it

```bash
curl -s "https://latch-mail-auth.vercel.app/mail?domain=gmail.com&record_type=TXT" | jq '{lookup_ok, spoofing_protection, answer}'
curl -s "https://latch-mail-auth.vercel.app/mail?domain=github.com&record_type=DMARC&detail=full" | jq '{spf: .spf.dns_lookups, dmarc: .dmarc.policy}'
```

The default answer is short: the intent's fields, the source, and one plain sentence in `answer`. Add `&detail=full` to get every intermediate value as well.


Results on 2026-12-29:

| Domain | `lookup_ok` | `spoofing_protection` | SPF lookups | DMARC | Notes |
|---|---|---|---|---|---|
| gmail.com | `true` | monitoring_only | 1 | none | "DMARC p=none: monitoring only" |
| github.com | `true` | enforced | **10** (at the limit) | quarantine | |
| paypal.com | `true` | enforced | 9 | reject | |
| microsoft.com | `true` | enforced | 6 | reject | |
| example.com | `true` | enforced | 0 | reject | null MX: accepts no mail |
| no-such-zz9q.com | `false` (NXDOMAIN) | none | — | — | |

## Refusals

| Input | Status | `error` |
|---|---|---|
| `record_type=DKIM` without `dkim_selector` | 400 | `dkim_selector_required` |
| Unsupported record type | 400 | `unsupported_record_type` |
| IP address or malformed domain | 400 | `ip_address_not_supported` / `invalid_name` |
| No authoritative server answers | 502 | `nameservers_did_not_answer` |

## Limits

- **This audits a domain's DNS, not a message.** It does not read message headers or attachments.
- DKIM selectors can't be discovered from DNS, so a DKIM key is checked only when a selector is given.
- SPF macros (`%{i}`) depend on each message and are not expanded or counted.
- IPv4 transport to nameservers; one vantage point.

## Run and test

```bash
npm install
npm test          # SPF counting, DMARC parsing, verdicts, DNS wire format
npm run serve     # local server on :3000
```

## On Telegraph

- **Miner 7725** on the Telegraph network (Ethereum Sepolia testnet), floor price $0.01 test USDC.
- Live endpoint: [https://latch-mail-auth.vercel.app/mail](https://latch-mail-auth.vercel.app/mail), hosted on Vercel.
- Validation by Telegraph's own validator:
  - `EMAIL_SECURITY_GENERAL`: **Not approved**, answered 5 of 5; 2 of 5 graded answers scored at least halfway from the known-bad to the known-good answer; needs 3 (2026-12-30 18:49 UTC). Four attempts on 30 Dec, 2 of 5 each time; every DNS lookup matched Google DNS, and only the wording of the answers changed. Kept on record, not hidden.
  Check it yourself: `curl https://devnode.telegraphprotocol.com/api/miners/7725/validation`
- Part of [Latch](https://github.com/Alike001/latch), Telegraph Season II Part 2. The demo video and every Miner's results are in [`docs/PART2_SUBMISSION.md`](https://github.com/Alike001/latch/blob/main/docs/PART2_SUBMISSION.md).

## Licence

MIT.
