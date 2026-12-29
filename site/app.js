// The page: reads the message, asks the engine, shows the answer. User text is only ever put in
// with textContent, never as HTML, and nothing here talks to a network.
(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);

  const SAMPLES = [
    ["A prize message (scam)", "Dear customer, you have won Rs 500,000 in the Jazz lucky draw! Send your CNIC and pay Rs 2,500 tax at easypaisa-claim.top to receive your prize. Act now!"],
    ["A parcel fee message (scam)", "Your parcel is held at customs. Pay a clearance fee of Rs 4,500 through bit.ly/clear-4500 today to release it."],
    ["A bank asks for your code (scam)", "I am calling from your bank. We sent a code to your phone, please read it out to me so I can cancel the fraud transaction."],
    ["A normal bank alert", "Transaction alert: Rs 1,200 debited from your account ending 4521 at Carrefour. If you did not make this transaction, visit your nearest branch."],
  ];
  const LABELS = {
    LIKELY_SCAM: ["Likely a scam", "Several strong red flags. Do not click, reply, pay or share anything."],
    SUSPICIOUS: ["Suspicious", "Some red flags. Check with the organisation using a number or website you already trust."],
    NO_KNOWN_RED_FLAGS: ["No known red flags", "That does not mean it is genuine. This tool only knows the patterns it has been taught."],
  };
  const PACK_LABELS = { global: "Worldwide rules", pk: "Pakistan rules (Roman Urdu, JazzCash, Easypaisa, CNIC)" };

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (key === "class") node.className = value;
      else node.setAttribute(key, value);
    }
    for (const child of children) node.append(child);
    return node;
  }

  // Packs to choose from.
  const names = ScamLens.packNames();
  for (const name of names) {
    const box = el("input", { type: "checkbox", id: "pack-" + name, value: name });
    box.checked = true;
    if (name === "global") { box.disabled = true; }
    $("packs").append(el("label", { for: "pack-" + name }, box, el("span", {}, PACK_LABELS[name] || name)));
  }
  const chosenPacks = () => names.filter((n) => n === "global" || $("pack-" + n).checked);

  SAMPLES.forEach(([label], i) => $("example").append(el("option", { value: String(i) }, label)));

  let lastReport = "";

  function show(text) {
    if (!text.trim()) { $("result").hidden = true; lastReport = ""; return; }
    const report = ScamLens.analyze(text, chosenPacks());
    const [title, advice] = LABELS[report.verdict];

    const verdict = $("verdict");
    verdict.className = "verdict " + report.verdict;
    verdict.replaceChildren(el("h2", {}, title), el("p", {}, advice));

    $("findings").replaceChildren(...report.findings.map((f) => el("div", { class: "finding" },
      el("h3", {}, el("span", { class: "badge " + f.severity }, f.severity), f.title),
      el("div", { class: "saw" }, "We saw: \u201c" + f.evidence + "\u201d"),
      el("p", {}, f.explanation),
    )));

    $("links-box").hidden = report.links.length === 0;
    $("links").replaceChildren(...report.links.map((u) => el("li", {}, u)));
    $("disclaimer").textContent = report.disclaimer;
    $("result").hidden = false;

    lastReport = [
      "scam-lens report: " + title + " (score " + report.score + ")",
      ...report.findings.map((f) => "- [" + f.severity + "] " + f.title + ': "' + f.evidence + '"'),
      ...(report.links.length ? ["Links (do not open): " + report.links.join(" ")] : []),
      report.disclaimer,
    ].join("\n");
    $("copied").textContent = "";
  }

  $("check").addEventListener("click", () => { show($("message").value); $("verdict").scrollIntoView({ block: "nearest" }); });
  $("clear").addEventListener("click", () => { $("message").value = ""; $("example").value = ""; show(""); $("message").focus(); });
  $("example").addEventListener("change", () => {
    const sample = SAMPLES[Number($("example").value)];
    if (sample) { $("message").value = sample[1]; show(sample[1]); }
  });
  $("packs").addEventListener("change", () => show($("message").value));
  let timer;
  $("message").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(() => show($("message").value), 400); });
  $("copy").addEventListener("click", async () => {
    try { await navigator.clipboard.writeText(lastReport); $("copied").textContent = "Copied."; }
    catch (problem) { $("copied").textContent = "Could not copy: select the text on the page instead."; }
  });
})();
