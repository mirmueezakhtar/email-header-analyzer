import assert from "node:assert/strict";
import { test } from "node:test";
import { analyze, authResults, decodeWords, formatDelay, hops, lookalike, orgDomain, parseAddress, parseHeaders } from "../headers.js";
import { FAKE, REAL } from "../samples.js";

const titles = (r) => r.findings.map((f) => f.title);
const build = (extra = {}, base = {}) => Object.entries({ From: "Ali <ali@shop.pk>", "Message-ID": "<1@shop.pk>", "Authentication-Results": "mx.x; spf=pass smtp.mailfrom=shop.pk; dmarc=pass header.from=shop.pk", ...base, ...extra })
  .filter(([, v]) => v !== null).map(([k, v]) => `${k}: ${v}`).join("\n") + "\n";

test("folded lines are joined and the body is ignored", () => {
  const h = parseHeaders("A: 1\r\n  2\r\nB: x\r\nC: y\r\n\r\nNot-A-Header: body\r\n");
  assert.deepEqual(h, [{ name: "A", value: "1 2" }, { name: "B", value: "x" }, { name: "C", value: "y" }]);
});

test("encoded words", () => {
  assert.equal(decodeWords("=?UTF-8?B?2LPZhNin2YU=?="), "سلام");
  assert.equal(decodeWords("=?utf-8?Q?a_b=3D?= =?utf-8?q?c?="), "a b=c");
  assert.equal(decodeWords("=?nope?B?!!!?="), "=?nope?B?!!!?=");
  assert.equal(decodeWords("plain"), "plain");
});

test("addresses", () => {
  assert.deepEqual(parseAddress('"Khan, Ali" <Ali@Shop.PK>'), { name: "Khan, Ali", address: "ali@shop.pk", domain: "shop.pk" });
  assert.equal(parseAddress("ali@shop.pk").address, "ali@shop.pk");
  assert.equal(parseAddress("<>").address, "");
  assert.equal(orgDomain("mail.hbl.com.pk"), "hbl.com.pk");
  assert.equal(orgDomain("a.b.example.com"), "example.com");
});

test("a real newsletter", () => {
  const r = analyze(REAL);
  assert.equal(r.verdict.level, "good");
  assert.equal(r.summary.subject, "Your weekly digest – 3 new stars");
  assert.equal(r.hops.length, 3);
  assert.deepEqual(r.hops.map((h) => h.delay), [null, 3, 1]);
  assert.equal(r.origin, "198.51.100.24");
  assert.equal(r.hops[0].internal, true);
  assert.equal(r.hops[1].tls, true);
  assert.equal(r.total, 4);
  assert.deepEqual(titles(r), ["DMARC passed", "Different Return-Path"]);
});

test("a fake bank message", () => {
  const r = analyze(FAKE);
  assert.equal(r.verdict.level, "bad");
  assert.equal(r.summary.subject, "Your account is blocked");
  for (const t of ["DMARC failed", "SPF softfail", "Name does not fit the address", "Domain imitates a brand", "Answers go somewhere else", "No Message-ID", "Sent by a script"]) assert.ok(titles(r).includes(t), t);
});

test("authentication results", () => {
  const a = authResults(parseHeaders(REAL));
  assert.deepEqual(a.dkim, [{ result: "pass", domain: "github.com" }]);
  assert.deepEqual(a.spf, { result: "pass", domain: "mailer.example.net" });
  assert.deepEqual(a.dmarc, { result: "pass", domain: "github.com", policy: "reject" });
  const old = authResults(parseHeaders('Received-SPF: Fail (x) client-ip=1.2.3.4; envelope-from="a@b.co";\nA: 1\n'));
  assert.deepEqual(old.spf, { result: "fail", domain: "b.co" });
});

test("only the first result is trusted", () => {
  // a sender can add his own header, but it ends up below the one of the receiving server
  const r = analyze("Authentication-Results: mx.me; dmarc=fail header.from=x.pk\nAuthentication-Results: evil; dmarc=pass header.from=x.pk\nFrom: a@x.pk\nMessage-ID: <1>\n");
  assert.equal(r.auth.dmarc.result, "fail");
});

test("single checks", () => {
  assert.equal(analyze(build()).verdict.level, "good");
  assert.ok(titles(analyze(build({ From: '"ceo@company.com" <x@evil.top>' }))).includes("Address inside the name"));
  assert.ok(titles(analyze(build({ "Reply-To": "a@gmail.com" }))).includes("Answers go somewhere else"));
  assert.equal(analyze(build({ "Reply-To": "help@shop.pk" })).verdict.level, "good");
  assert.ok(titles(analyze(build() + "From: other@x.y\n")).includes("Two From headers"));
  assert.ok(titles(analyze(build({ "Authentication-Results": null }))).includes("No check results"));
  assert.ok(titles(analyze(build({ "Authentication-Results": "mx; spf=softfail smtp.mailfrom=shop.pk; dkim=pass header.d=shop.pk; dmarc=pass header.from=shop.pk" }))).includes("SPF softfail"));
});

test("forwarded mail with broken SPF is not called fake", () => {
  const r = analyze(build({ "Authentication-Results": "mx; spf=fail smtp.mailfrom=shop.pk; dkim=pass header.d=shop.pk; dmarc=pass header.from=shop.pk" }));
  assert.equal(r.verdict.level, "good");
});

test("brand names at their own domains are fine", () => {
  for (const from of ["PayPal <service@paypal.com>", "Amazon <a@amazon.co.uk>", "Google Calendar <c@google.com>", "Pineapple Ltd <a@pineapple.com>"]) assert.equal(analyze(build({ From: from })).verdict.level, "good", from);
});

test("lookalike domains", () => {
  assert.equal(lookalike("paypa1.com"), "paypal");
  assert.equal(lookalike("mail.rnicrosoft.com"), "microsoft");
  assert.equal(lookalike("xn--pypal-4ve.com"), "paypal");
  assert.equal(lookalike("hbl-verify.top"), "hbl");
  for (const ok of ["paypal.com", "amazon.co.uk", "example.com", "apples.com", "github.com"]) assert.equal(lookalike(ok), "", ok);
});

test("times that go backwards", () => {
  const r = analyze(build() + "Received: from a by b; Mon, 21 Dec 2026 10:00:00 +0000\nReceived: from x by a; Mon, 21 Dec 2026 12:00:00 +0000\n");
  assert.ok(titles(r).includes("Times do not fit"));
  assert.equal(hops(parseHeaders("Received: from a by b; nonsense\nX: 1\n"))[0].time, null);
});

test("text that is not a header", () => {
  assert.throws(() => analyze("hello\nhow are you"), /do not look like/);
  assert.throws(() => analyze(""), /do not look like/);
});

test("delays", () => {
  assert.deepEqual([5, 60, 95, 3700, 300000, -20].map(formatDelay), ["5 s", "1 min", "1 min 35 s", "1 h 2 min", "3 days", "-20 s"]);
});
