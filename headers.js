// Parse raw email headers and look for signs of spoofing. No page code in here.

/** Header lines to a list of {name, value}. Folded lines are joined, reading stops at the message body. */
export function parseHeaders(raw) {
  const out = [];
  for (const line of raw.replace(/\r\n?/g, "\n").replace(/^\n+/, "").split("\n")) {
    if (/^[ \t]/.test(line) && out.length) {
      out.at(-1).value += " " + line.trim();
      continue;
    }
    if (!line.trim()) {
      if (out.length > 2) break; // empty line: the body starts
      continue;
    }
    const m = /^([!-9;-~]+):\s?(.*)$/.exec(line);
    if (m) out.push({ name: m[1], value: m[2].trim() });
    else if (/^From \S+/.test(line) || !out.length) continue; // mbox line or something copied above the headers
  }
  return out;
}

const all = (hs, name) => hs.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((h) => h.value);
const first = (hs, name) => all(hs, name)[0] ?? "";

/** =?utf-8?B?...?= and =?utf-8?Q?...?= */
export function decodeWords(s) {
  return s
    .replace(/(=\?[^?]+\?[bq]\?[^?]*\?=)\s+(?==\?)/gi, "$1")
    .replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (whole, charset, kind, text) => {
      try {
        const bytes = kind.toLowerCase() === "b"
          ? Uint8Array.from(atob(text), (c) => c.charCodeAt(0))
          : Uint8Array.from(text.replace(/_/g, " ").replace(/=([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))), (c) => c.charCodeAt(0));
        return new TextDecoder(charset).decode(bytes);
      } catch {
        return whole;
      }
    });
}

/** "Name" <user@host> to {name, address, domain} */
export function parseAddress(value) {
  const v = decodeWords(value).trim();
  const angle = /^(.*)<([^<>]*)>[^<>]*$/s.exec(v);
  const address = (angle ? angle[2] : /[^\s,;<>"]+@[^\s,;<>"]+/.exec(v)?.[0] ?? "").trim().toLowerCase();
  const name = angle ? angle[1].trim().replace(/^"(.*)"$/s, "$1").replace(/\\(.)/g, "$1") : "";
  return { name, address, domain: address.split("@")[1] ?? "" };
}

const TWO_LEVEL = new Set(["com", "co", "org", "net", "gov", "edu", "ac", "or", "ne", "go"]);
export function orgDomain(domain) {
  const p = domain.replace(/\.$/, "").split(".");
  return (p.length > 2 && p.at(-1).length === 2 && TWO_LEVEL.has(p.at(-2)) ? p.slice(-3) : p.slice(-2)).join(".");
}

function parseDate(s) {
  const t = Date.parse(s.replace(/\([^)]*\)/g, "").trim());
  return Number.isNaN(t) ? null : t;
}

const PRIVATE = /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|::1$|f[cd][0-9a-f]{2}:|fe80:)/i;

/** Received lines, oldest first, with the delay of each step. */
export function hops(headers) {
  const list = all(headers, "Received").map((v) => {
    const semi = v.lastIndexOf(";");
    const head = semi >= 0 ? v.slice(0, semi) : v;
    const from = /^from\s+(\S+)(?:\s+\(([^)]*(?:\([^)]*\)[^)]*)*)\))?/i.exec(head);
    const ip = /\[(?:IPv6:)?([0-9a-f.:]+)\]/i.exec(from?.[2] ?? "")?.[1] ?? /\[(?:IPv6:)?([0-9a-f.:]{7,})\]/i.exec(head.split(/\sby\s/i)[0])?.[1] ?? "";
    return {
      from: from?.[1].replace(/^\[|\]$/g, "") ?? "", by: /(?:^|\s)by\s+(\S+)/i.exec(head)?.[1] ?? "", with: /\swith\s+(\S+)/i.exec(head)?.[1] ?? "",
      ip, internal: !!ip && PRIVATE.test(ip), tls: /\b(TLS|ESMTPS|SMTPS)/i.test(head), time: semi >= 0 ? parseDate(v.slice(semi + 1)) : null, raw: v,
    };
  }).reverse();
  let before = null;
  for (const h of list) {
    h.delay = h.time !== null && before !== null ? Math.round((h.time - before) / 1000) : null;
    if (h.time !== null) before = h.time;
  }
  return list;
}

/** spf, dkim, dmarc and arc from Authentication-Results. The top one was written by your own mail provider. */
export function authResults(headers) {
  const out = { source: "", spf: null, dkim: [], dmarc: null, arc: null };
  const own = first(headers, "Authentication-Results");
  const text = own || first(headers, "ARC-Authentication-Results").replace(/^i=\d+;\s*/, "");
  if (text) {
    out.source = text.split(";")[0].trim().split(/\s/)[0];
    for (const part of text.replace(/\([^()]*\)/g, " ").split(";").slice(1)) {
      const m = /^\s*(spf|dkim|dmarc|arc)\s*=\s*(\w+)/i.exec(part);
      if (!m) continue;
      const kind = m[1].toLowerCase(), result = m[2].toLowerCase();
      const prop = (...names) => {
        for (const n of names) {
          const p = new RegExp(`(?:^|\\s)${n.replace(".", "\\.")}=\\"?([^\\s;"]+)`, "i").exec(part);
          if (p) return p[1].toLowerCase().split("@").at(-1);
        }
        return "";
      };
      if (kind === "spf") out.spf ??= { result, domain: prop("smtp.mailfrom", "smtp.helo") };
      else if (kind === "dkim") out.dkim.push({ result, domain: prop("header.d", "header.i") });
      else if (kind === "dmarc") out.dmarc ??= { result, domain: prop("header.from"), policy: /\bp=(\w+)/i.exec(text)?.[1].toLowerCase() ?? "" };
      else out.arc ??= { result };
    }
  }
  if (!out.spf) {
    const m = /^(\w+)/.exec(first(headers, "Received-SPF"));
    if (m) out.spf = { result: m[1].toLowerCase(), domain: /(?:envelope-from|domain of)[=\s]+\"?<?([^\s;"<>]+)/i.exec(first(headers, "Received-SPF"))?.[1].split("@").at(-1).toLowerCase() ?? "" };
  }
  return out;
}

const BRANDS = {
  paypal: ["paypal.com"], apple: ["apple.com", "icloud.com"], microsoft: ["microsoft.com", "microsoftonline.com", "outlook.com", "office.com"], google: ["google.com", "gmail.com"],
  amazon: ["amazon.com", "amazonses.com"], netflix: ["netflix.com"], facebook: ["facebook.com", "facebookmail.com"], instagram: ["instagram.com"], linkedin: ["linkedin.com"], github: ["github.com"],
  dhl: ["dhl.com"], fedex: ["fedex.com"], binance: ["binance.com"], daraz: ["daraz.pk"], hbl: ["hbl.com"], ubl: ["ubl.com.pk", "ubldigital.com"], mcb: ["mcb.com.pk"], meezan: ["meezanbank.com"],
  easypaisa: ["easypaisa.com.pk"], jazzcash: ["jazzcash.com.pk"], nadra: ["nadra.gov.pk"], fbr: ["fbr.gov.pk"],
};
const FREE_MAIL = new Set(["gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "aol.com", "proton.me", "protonmail.com", "icloud.com", "gmx.com", "mail.com", "yandex.com", "mail.ru", "zoho.com"]);
const LOOKS = { "0": "o", 1: "l", 3: "e", 5: "s", "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ӏ": "l" };

function unpuny(label) {
  if (!label.startsWith("xn--")) return label;
  // RFC 3492, decode only
  let out = [], i = 0, n = 128, bias = 72;
  const s = label.slice(4), cut = s.lastIndexOf("-");
  if (cut > 0) out = [...s.slice(0, cut)];
  for (let pos = cut > 0 ? cut + 1 : 0; pos < s.length; ) {
    const old = i;
    for (let w = 1, k = 36; ; k += 36) {
      const c = s.charCodeAt(pos++);
      const digit = c - 48 < 10 ? c - 22 : c - 97;
      if (!(digit >= 0 && digit < 36)) return label;
      i += digit * w;
      const t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
      if (digit < t) break;
      w *= 36 - t;
    }
    const len = out.length + 1;
    let delta = Math.floor((i - old) / (old === 0 ? 700 : 2));
    delta += Math.floor(delta / len);
    let k = 0;
    for (; delta > 455; k += 36) delta = Math.floor(delta / 35);
    bias = k + Math.floor((36 * delta) / (delta + 38));
    n += Math.floor(i / len);
    i %= len;
    out.splice(i++, 0, String.fromCodePoint(n));
  }
  return out.join("");
}

export function lookalike(domain) {
  const org = orgDomain(domain);
  for (const label of org.split(".")[0].split("-").map(unpuny).concat(unpuny(org.split(".")[0]))) {
    const plain = [...label].map((c) => LOOKS[c] ?? c).join("").replace(/rn/g, "m").replace(/vv/g, "w");
    for (const [brand, real] of Object.entries(BRANDS)) {
      if (real.includes(org) || real.some((r) => r.split(".")[0] === org.split(".")[0])) continue;
      if (plain === brand || (brand.length >= 6 && label.includes(brand))) return brand;
    }
  }
  return "";
}

/** Everything together: {summary, hops, auth, findings, verdict} */
export function analyze(raw) {
  const headers = parseHeaders(raw);
  if (!headers.some((h) => /^(from|received|return-path|subject)$/i.test(h.name))) throw new Error("These do not look like email headers. Copy the full source of the message, see the help below.");
  const from = parseAddress(first(headers, "From"));
  const replyTo = parseAddress(first(headers, "Reply-To"));
  const returnPath = parseAddress(first(headers, "Return-Path"));
  const auth = authResults(headers);
  const route = hops(headers);
  const findings = [];
  const add = (level, title, text) => findings.push({ level, title, text });
  const org = orgDomain(from.domain);
  const same = (d) => !!d && orgDomain(d) === org;

  // authentication
  const passedDkim = auth.dkim.filter((d) => d.result === "pass");
  const aligned = (auth.spf?.result === "pass" && same(auth.spf.domain)) || passedDkim.some((d) => same(d.domain));
  const dm = auth.dmarc?.result;
  if (dm === "pass") add("good", "DMARC passed", `The message really comes from ${org}, or a service that ${org} allowed.`);
  else if (dm === "fail") add("bad", "DMARC failed", `The sender says ${org}, but neither SPF nor DKIM confirm it.${auth.dmarc.policy === "none" ? " The domain owner only watches such messages and does not ask to reject them." : ""}`);
  else if (aligned) add("good", "Sender confirmed", `No DMARC result, but SPF or DKIM passed for ${org}.`);
  else if (auth.source || auth.spf) add("warn", "Sender not confirmed", `There is no DMARC result and nothing that passed belongs to ${org || "the sender"}.`);
  else add("warn", "No check results", "The headers have no Authentication-Results. Maybe they were cut off, or the message was copied from the Sent folder.");
  if (auth.spf && /^(fail|softfail)$/.test(auth.spf.result)) add(dm === "pass" ? "info" : "bad", `SPF ${auth.spf.result}`, `The sending server is not on the list of ${auth.spf.domain || "the domain"}.${dm === "pass" ? " Normal for forwarded mail, DKIM still confirms the sender." : ""}`);
  if (auth.dkim.some((d) => d.result === "fail") && !passedDkim.length) add(dm === "pass" ? "info" : "warn", "DKIM failed", "The signature does not fit. The message was changed on the way (mailing lists do that) or the signature is forged.");

  // names and addresses
  const inName = /[\w.+-]+@([\w-]+\.[\w.-]+)/.exec(from.name)?.[1];
  if (inName && !same(inName)) add("bad", "Address inside the name", `The name shows an address at ${inName}, but the real sender is ${from.address}. Phones often show only the name.`);
  const brand = Object.keys(BRANDS).find((b) => new RegExp(`(^|[^a-z])${b}([^a-z]|$)`, "i").test(from.name));
  if (brand && !BRANDS[brand].some((d) => orgDomain(from.domain) === d) && org.split(".")[0] !== brand) add("bad", "Name does not fit the address", `The name says "${from.name}", but the address is at ${from.domain || "an unknown domain"}.`);
  const fake = lookalike(from.domain);
  if (fake) add("bad", "Domain imitates a brand", `${from.domain} looks like ${fake}, but is not one of its domains.`);
  if (/(^|\.)xn--/.test(from.domain)) add("warn", "Foreign letters in the domain", `${from.domain} is shown as ${from.domain.split(".").map(unpuny).join(".")}. Some letters look like Latin ones.`);
  if (replyTo.domain && !same(replyTo.domain)) {
    const free = FREE_MAIL.has(replyTo.domain) && !FREE_MAIL.has(from.domain);
    add(free ? "bad" : dm === "pass" ? "info" : "warn", "Answers go somewhere else", `Reply-To is ${replyTo.address}${free ? ", a free mail account. Companies do not do that" : ". Newsletters do this too, so check the other points"}.`);
  }
  if (returnPath.domain && !same(returnPath.domain)) add("info", "Different Return-Path", `Errors go to ${returnPath.domain}. That is normal when a mailing service sends for a company.`);
  if (all(headers, "From").length > 1) add("bad", "Two From headers", "A normal message has one. Programs may show the wrong one.");

  // route
  const back = route.find((h) => h.delay !== null && h.delay < -300);
  if (back) add("warn", "Times do not fit", `${back.by || "One server"} received the message before the previous server did. A clock is wrong, or a Received line was invented.`);
  const slow = route.filter((h) => h.delay > 3600);
  if (slow.length) add("info", "Slow delivery", `${slow[0].by || "One server"} took ${formatDelay(slow[0].delay)}.`);
  const sent = parseDate(first(headers, "Date"));
  if (sent && route.length && route[0].time && Math.abs(route[0].time - sent) > 24 * 3600e3) add("warn", "Date header is off", "The Date in the message is more than a day away from the time of the first server.");
  if (!first(headers, "Message-ID")) add("warn", "No Message-ID", "Every normal mail program writes one.");
  const mailer = first(headers, "X-Mailer") || first(headers, "User-Agent") || first(headers, "X-PHP-Originating-Script");
  if (/phpmailer|php\/|leaf|swiftmailer|\.php/i.test(mailer)) add("warn", "Sent by a script", `The mailer is "${mailer.slice(0, 80)}". Common on hacked web servers, but also used by small shops.`);

  const bad = findings.filter((f) => f.level === "bad").length;
  const warn = findings.filter((f) => f.level === "warn").length;
  const verdict = bad ? { level: "bad", title: "Probably fake", text: "Do not click, reply or open files. If you know the sender, ask them in another way." }
    : warn >= 1 && !(dm === "pass" && warn === 1) ? { level: "warn", title: "Not clear", text: "Some points could not be confirmed. Be careful with links and payments." }
      : { level: "good", title: "Sender looks real", text: "The technical checks fit. A real account can still be hacked, so an unusual request is worth a phone call." };
  const order = { bad: 0, warn: 1, good: 2, info: 3 };
  findings.sort((a, b) => order[a.level] - order[b.level]);
  return {
    headers, auth, hops: route, findings, verdict,
    summary: { from, replyTo, returnPath, to: decodeWords(first(headers, "To")), subject: decodeWords(first(headers, "Subject")), date: first(headers, "Date"), messageId: first(headers, "Message-ID"), mailer },
    origin: route.find((h) => h.ip && !h.internal)?.ip ?? "",
    total: route.filter((h) => h.time !== null).length > 1 ? Math.round((route.filter((h) => h.time !== null).at(-1).time - route.find((h) => h.time !== null).time) / 1000) : null,
  };
}

export function formatDelay(s) {
  if (s === null) return "";
  const n = Math.abs(s), sign = s < 0 ? "-" : "";
  if (n < 60) return `${sign}${n} s`;
  if (n < 3600) return `${sign}${Math.floor(n / 60)} min ${n % 60 ? `${n % 60} s` : ""}`.trim();
  if (n < 172800) return `${sign}${Math.floor(n / 3600)} h ${Math.round((n % 3600) / 60)} min`;
  return `${sign}${Math.round(n / 86400)} days`;
}
