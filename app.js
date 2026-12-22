import { analyze, formatDelay } from "./headers.js";
import { FAKE, REAL } from "./samples.js";

const $ = (id) => document.getElementById(id);

function el(tag, text = "", cls = "") {
  const e = document.createElement(tag);
  if (text) e.textContent = text;
  if (cls) e.className = cls;
  return e;
}

function run() {
  $("error").textContent = "";
  let r;
  try {
    r = analyze($("raw").value);
  } catch (e) {
    $("report").hidden = true;
    $("error").textContent = e.message;
    return;
  }
  $("report").hidden = false;
  const v = $("verdict");
  v.className = r.verdict.level;
  v.querySelector("h2").textContent = r.verdict.title;
  v.querySelector("p").textContent = r.verdict.text;

  const s = r.summary;
  const who = (a) => (a.name ? `${a.name} <${a.address}>` : a.address);
  const rows = [["From", who(s.from)], ["Reply to", s.replyTo.address && who(s.replyTo)], ["Return path", s.returnPath.address], ["To", s.to], ["Subject", s.subject], ["Date", s.date], ["First public server", r.origin], ["Program", s.mailer]];
  $("summary").replaceChildren(...rows.filter(([, x]) => x).flatMap(([k, x]) => [el("dt", k), el("dd", x)]));

  $("findings").replaceChildren(...r.findings.map((f) => {
    const li = el("li", "", f.level);
    li.append(el("b", f.title), el("span", f.text));
    return li;
  }));

  const badge = (name, x) => {
    const ok = x && (Array.isArray(x) ? x.some((d) => d.result === "pass") : x.result === "pass");
    const none = !x || (Array.isArray(x) && !x.length);
    const b = el("div", "", `badge ${none ? "none" : ok ? "good" : "bad"}`);
    const list = [x ?? []].flat();
    b.append(el("b", name), el("span", none ? "no result" : [...new Set(list.map((d) => d.result))].join(", ")), el("small", [...new Set(list.map((d) => d.domain).filter(Boolean))].join(", ")));
    return b;
  };
  $("auth").replaceChildren(badge("SPF", r.auth.spf), badge("DKIM", r.auth.dkim), badge("DMARC", r.auth.dmarc));
  $("authSource").textContent = r.auth.source ? `Reported by ${r.auth.source}. SPF: is the server allowed to send for the domain? DKIM: is the signature valid? DMARC: do they belong to the address you see?` : "";

  const longest = Math.max(1, ...r.hops.map((h) => h.delay ?? 0));
  $("hops").replaceChildren(...r.hops.map((h) => {
    const li = el("li");
    const line = el("div", "", "hop");
    line.append(el("b", h.from || "written here"), el("span", h.ip ? `${h.ip}${h.internal ? " (internal)" : ""}` : "", "mono"));
    const to = el("div", `to ${h.by || "unknown"}${h.with ? ` with ${h.with}` : ""}${h.tls ? ", encrypted" : ""}`, "muted");
    li.append(line, to);
    if (h.delay !== null) {
      const d = el("div", "", "delay");
      const bar = el("i");
      bar.style.setProperty("--w", Math.max(2, (100 * Math.max(0, h.delay)) / longest) + "%");
      d.append(bar, el("span", formatDelay(h.delay), h.delay < -300 ? "warn" : ""));
      li.append(d);
    }
    if (h.time) li.append(el("small", new Date(h.time).toLocaleString("en-GB", { dateStyle: "medium", timeStyle: "medium" }), "muted"));
    return li;
  }));
  $("route").textContent = r.hops.length ? `Oldest step first, times in your time zone.${r.total !== null ? ` ${formatDelay(r.total)} in total.` : ""} Lines before the first server you trust can be invented by the sender.` : "No Received lines found.";

  $("all").replaceChildren(...r.headers.map((h) => {
    const tr = el("tr");
    tr.append(el("td", h.name), el("td", h.value));
    return tr;
  }));
  v.focus({ preventScroll: true });
  v.scrollIntoView({ block: "start" });
}

$("go").addEventListener("click", run);
$("raw").addEventListener("keydown", (e) => (e.ctrlKey || e.metaKey) && e.key === "Enter" && run());
for (const [id, text] of [["fake", FAKE], ["real", REAL]]) {
  $(id).addEventListener("click", () => {
    $("raw").value = text;
    run();
  });
}
async function load(file) {
  if (!file) return;
  // headers are at the top, attachments can be large
  $("raw").value = (await file.slice(0, 300_000).text()).split(/\r?\n\r?\n/)[0];
  run();
}
$("open").addEventListener("click", () => $("file").click());
$("file").addEventListener("change", (e) => load(e.target.files[0]));
$("raw").addEventListener("dragover", (e) => e.preventDefault());
$("raw").addEventListener("drop", (e) => {
  if (e.dataTransfer.files.length) {
    e.preventDefault();
    load(e.dataTransfer.files[0]);
  }
});

if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});
