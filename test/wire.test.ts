import { describe, expect, it } from "vitest";

import { decodeResponse, encodeQuery } from "../src/wire.js";

// Builds a response the way a server would: header, the echoed question, then answers using name compression.
function response(id: number, flags: number, answers: Buffer[]): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(flags, 2);
  header.writeUInt16BE(1, 4);
  header.writeUInt16BE(answers.length, 6);
  const question = Buffer.concat([Buffer.from([7, ...Buffer.from("example"), 3, ...Buffer.from("com"), 0]), Buffer.from([0, 15, 0, 1])]);
  return Buffer.concat([header, question, ...answers]);
}

function record(type: number, ttl: number, rdata: Buffer): Buffer {
  const fixed = Buffer.alloc(10);
  fixed.writeUInt16BE(type, 0);
  fixed.writeUInt16BE(1, 2);
  fixed.writeUInt32BE(ttl, 4);
  fixed.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([Buffer.from([0xc0, 12]), fixed, rdata]); // owner: pointer to the question name
}

describe("encodeQuery", () => {
  it("writes the header, question and an EDNS0 OPT record", () => {
    const q = encodeQuery(0x1234, "example.com", 15, false);
    expect(q.readUInt16BE(0)).toBe(0x1234);
    expect(q.readUInt16BE(2)).toBe(0); // recursion not desired
    expect(q.readUInt16BE(4)).toBe(1);
    expect(q.readUInt16BE(10)).toBe(1);
    expect(q.subarray(12, 25).toString("latin1")).toBe("\x07example\x03com\x00");
    expect(encodeQuery(1, "example.com", 1, true).readUInt16BE(2)).toBe(0x0100);
  });
});

describe("decodeResponse", () => {
  it("reads flags, a compressed MX answer and the null MX", () => {
    const mx = Buffer.concat([Buffer.from([0, 10, 4, ...Buffer.from("mail"), 0xc0, 12])]);
    const nullMx = Buffer.from([0, 0, 0]);
    const parsed = decodeResponse(response(7, 0x8400, [record(15, 300, mx), record(15, 300, nullMx)]), 7);
    expect(parsed.authoritative).toBe(true);
    expect(parsed.rcodeName).toBe("NOERROR");
    expect(parsed.answers.map((r) => r.data)).toEqual(["10 mail.example.com", "0 ."]);
    expect(parsed.answers[0]).toMatchObject({ name: "example.com", type: "MX", ttl: 300 });
  });

  it("joins TXT character-strings and reads A, AAAA and DS", () => {
    const txt = Buffer.from([5, ...Buffer.from("v=spf"), 6, ...Buffer.from("1 -all")]);
    const a = Buffer.from([93, 184, 215, 14]);
    const aaaa = Buffer.from("26064700000000000000000068108500", "hex");
    const ds = Buffer.from("093d0d023299", "hex");
    const parsed = decodeResponse(response(9, 0x8400, [record(16, 60, txt), record(1, 60, a), record(28, 60, aaaa), record(43, 60, ds)]), 9);
    expect(parsed.answers.map((r) => r.data)).toEqual(["v=spf1 -all", "93.184.215.14", "2606:4700::6810:8500", "2365 13 2 3299"]);
  });

  it("reports NXDOMAIN and refuses mismatched ids or queries", () => {
    expect(decodeResponse(response(3, 0x8403, []), 3).rcodeName).toBe("NXDOMAIN");
    expect(() => decodeResponse(response(3, 0x8400, []), 4)).toThrow(/id does not match/);
    expect(() => decodeResponse(response(3, 0x0000, []), 3)).toThrow(/not a response/);
    expect(() => decodeResponse(Buffer.alloc(5), 3)).toThrow(/shorter/);
  });

  it("stops on a compression loop instead of hanging", () => {
    const looped = response(5, 0x8400, [Buffer.from([0xc0, 29, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0])]);
    looped[29] = 0xc0;
    looped[30] = 29;
    expect(() => decodeResponse(looped, 5)).toThrow();
  });
});
