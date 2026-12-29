/*
 * scam-lens in the browser: a port of src/scam_lens/{analyzer,rules,urls}.py.
 *
 * It runs entirely on the visitor's device and makes no network request. The rule packs come from
 * packs.js (generated from the same JSON files the Python tool uses), and tests/test_web_parity.py
 * checks that this engine and the Python engine give the same answers on hundreds of messages.
 *
 * Python and JavaScript regular expressions differ in small ways (\w, \b, $, "." and named groups), so
 * every pattern goes through translate() first. If you change the Python engine, change this file too.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ScamLens = factory();
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";

  const NO_KNOWN_RED_FLAGS = "NO_KNOWN_RED_FLAGS";
  const SUSPICIOUS = "SUSPICIOUS";
  const LIKELY_SCAM = "LIKELY_SCAM";
  const DISCLAIMER =
    "This tool only looks for known patterns. 'No known red flags' does NOT mean a message is " +
    "genuine or safe. If you are unsure, contact the organisation using a phone number or website " +
    "you already trust, never the ones inside the message.";

  // ---- Python regular expressions, as JavaScript ones --------------------------------------------

  // Python's \w: letters and numbers of any alphabet, and "_".
  const WORD = "[\\p{L}\\p{N}_]";

  /** Rewrite a Python pattern so that it means the same in JavaScript (flags "iu"). */
  function translate(source) {
    let out = "";
    let inClass = false;
    for (let i = 0; i < source.length; i++) {
      const c = source[i];
      if (c === "\\") {
        const n = source[++i];
        if (n === "b" && !inClass) out += `(?:(?<=${WORD})(?!${WORD})|(?<!${WORD})(?=${WORD}))`;
        else if (n === "B" && !inClass) out += `(?:(?<=${WORD})(?=${WORD})|(?<!${WORD})(?!${WORD}))`;
        else if (n === "w") out += inClass ? "\\p{L}\\p{N}_" : WORD;
        else if (n === "W" && !inClass) out += "[^\\p{L}\\p{N}_]";
        else if (n === "d") out += "\\p{Nd}";
        else if (n === "D" && !inClass) out += "\\P{Nd}";
        else if (n === "W" || n === "D" || n === "A" || n === "Z") {
          throw new Error("unsupported escape \\" + n + " in " + source);
        } else out += "\\" + n;
      } else if (inClass) {
        if (c === "]") inClass = false;
        out += c;
      } else if (c === "[") {
        inClass = true;
        out += c;
        if (source[i + 1] === "^") {
          out += "^";
          i++;
        }
        if (source[i + 1] === "]") {
          out += "\\]"; // a "]" right after "[" is a letter in Python
          i++;
        }
      } else if (source.startsWith("(?P<", i)) {
        out += "(?<";
        i += 3;
      } else if (c === "$") {
        out += "(?=\\n?(?![\\s\\S]))"; // Python's $ also matches before a final newline
      } else if (c === ".") {
        out += "[^\\n]"; // Python's "." excludes only the newline
      } else out += c;
    }
    return out;
  }

  function compile(source, extraFlags) {
    return new RegExp(translate(source), "iud" + (extraFlags || ""));
  }

  const escapeRegex = (text) => text.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
  const length = (text) => Array.from(text).length; // Python counts letters, JavaScript counts UTF-16 units

  /** The index ``count`` letters before (negative) or after (positive) ``index``; emoji count as one. */
  function shift(text, index, count) {
    let i = index;
    for (let step = 0; step < Math.abs(count); step++) {
      if (count < 0) {
        if (i <= 0) return 0;
        i -= 1;
        if (i > 0 && /[\uDC00-\uDFFF]/.test(text[i]) && /[\uD800-\uDBFF]/.test(text[i - 1])) i -= 1;
      } else {
        if (i >= text.length) return text.length;
        i += /[\uD800-\uDBFF]/.test(text[i]) && /[\uDC00-\uDFFF]/.test(text[i + 1] || "") ? 2 : 1;
      }
    }
    return i;
  }

  /** Python's text[a:b] for a "b" that may be negative. */
  function pySlice(text, a, b) {
    const to = b < 0 ? Math.max(0, text.length + b) : b;
    return text.slice(Math.max(0, a), to);
  }

  /** pattern.search(text, pos, endpos) for a pattern built with the "g" flag. */
  function search(re, text, pos, end) {
    const subject = end === undefined ? text : text.slice(0, end);
    re.lastIndex = pos || 0;
    return re.exec(subject);
  }

  // ---- Negation, warnings and "supporting" signals -------------------------------------------------

  const NEGATION = compile(
    String.raw`(?:\bnot\b|\bnever\b|n't\b|\bno ?one\b|\bnobody\b)` +
      String.raw`(?!\s+(?:delay|hesitate|wait|worry|forget|miss|panic)\b)[^.!?\n]{0,30}$`,
  );
  const NEGATION_UR = compile(String.raw`\b(?:na|nah|mat|nahi|nahin)\b(?:\s+(?!toh?\b)\w+){0,2}\s*$`);
  const NEW_INSTRUCTION = compile(
    String.raw`[,;]\s*(?:(?:please|just|then|instead|now)\s+)?(?:buy|send|pay|share|install|download|open|enter|provide|` +
      String.raw`confirm|give|forward|submit|reply|transfer|deposit|purchase|get|verify)\b`,
    "g",
  );
  const WARNING = compile(String.raw`\b(?:beware|be aware|fake|fraud(?:ulent)? alert|scam alert|warning)\b`);

  /** True if the words just before ``position`` forbid what follows. */
  function negated(text, position) {
    const start = Math.max(0, shift(text, position, -40));
    const before = pySlice(text, start, position);
    const negator = NEGATION.exec(before) || NEGATION_UR.exec(before);
    if (!negator) return false;
    const from = start + negator.index;
    const to = position < 0 ? position + 12 : shift(text, position, 12);
    return !search(NEW_INSTRUCTION, pySlice(text, from, to), 0);
  }

  /** True if the same sentence, before ``position``, warns about fakes. */
  function warned(text, position) {
    const sentence = text.slice(0, position).split(/[.!?\n]/).pop();
    return WARNING.test(sentence);
  }

  // ---- Links ---------------------------------------------------------------------------------------

  const SHORTENERS = new Set([
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly",
    "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "buff.ly", "t.ly",
  ]);
  const ABUSED_TLDS = new Set(["top", "xyz", "click", "icu", "cfd", "sbs", "rest", "buzz", "cyou", "monster"]);
  const SHORTENER_ALT = Array.from(SHORTENERS).sort().map(escapeRegex).join("|");
  const BARE_TLDS = Array.from(
    new Set([
      ...ABUSED_TLDS,
      ..."com net org info biz co io me online site live shop store app link vip pk uk in us".split(" "),
    ]),
  ).sort().join("|");
  const URL_PATTERN = compile(
    String.raw`(?:https?://|www\.)[^\s<>"'\)\]]+` +
      String.raw`|\b(?:${SHORTENER_ALT})/[^\s<>"'\)\]]*` +
      String.raw`|(?<![\w-])(?<![\w-]\.)(?:[a-z0-9-]+\.)+[a-z]{2,}/[^\s<>"'\)\]]*` +
      String.raw`|(?<![\w@.-])(?:[a-z0-9-]+\.)+(?:${BARE_TLDS})(?![\w@-]|\.\w)`,
    "g",
  );
  const TRAILING = ".,;:!?";

  function findUrls(text) {
    const seen = new Set();
    const out = [];
    URL_PATTERN.lastIndex = 0;
    let match;
    while ((match = URL_PATTERN.exec(text)) !== null) {
      let url = match[0];
      while (url && TRAILING.includes(url[url.length - 1])) url = url.slice(0, -1);
      if (url && !seen.has(url.toLowerCase())) {
        seen.add(url.toLowerCase());
        out.push(url);
      }
      if (match[0].length === 0) URL_PATTERN.lastIndex++;
    }
    return out;
  }

  const SCHEME_CHARS = /^[A-Za-z0-9+.-]*$/;

  /** The "user@host:port" part of a link, as Python's urlsplit sees it; null where urlsplit raises. */
  function netlocOf(candidate) {
    let rest = candidate;
    const colon = candidate.indexOf(":");
    if (colon > 0 && /^[A-Za-z]/.test(candidate) && SCHEME_CHARS.test(candidate.slice(0, colon))) {
      rest = candidate.slice(colon + 1);
    }
    if (!rest.startsWith("//")) return "";
    let end = rest.length;
    for (const delimiter of "/?#") {
      const at = rest.indexOf(delimiter, 2);
      if (at >= 0) end = Math.min(end, at);
    }
    const netloc = rest.slice(2, end);
    if ((netloc.includes("[") && !netloc.includes("]")) || (netloc.includes("]") && !netloc.includes("["))) return null;
    return netloc;
  }

  /** Lower-case host name of a link, or null. */
  function hostOf(url) {
    const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : "http://" + url;
    const netloc = netlocOf(candidate);
    if (netloc === null) return null;
    const info = netloc.slice(netloc.lastIndexOf("@") + 1);
    let host;
    if (info.includes("[")) host = info.slice(info.indexOf("[") + 1).split("]")[0];
    else host = info.split(":")[0];
    if (!host) return null;
    const zone = host.indexOf("%");
    host = zone >= 0 ? host.slice(0, zone).toLowerCase() + host.slice(zone) : host.toLowerCase();
    return host.toLowerCase();
  }

  const belongsTo = (host, domain) => host === domain || host.endsWith("." + domain);

  function isIPv4(host) {
    const parts = host.split(".");
    return parts.length === 4 && parts.every((p) => /^(0|[1-9][0-9]{0,2})$/.test(p) && Number(p) <= 255);
  }

  function isIPv6(host) {
    const address = host.split("%")[0];
    if (!address.includes(":") || /[^0-9a-f:.]/i.test(address)) return false;
    const halves = address.split("::");
    if (halves.length > 2) return false;
    let groups = 0;
    for (const half of halves) {
      if (half === "") continue;
      const parts = half.split(":");
      for (let i = 0; i < parts.length; i++) {
        const last = half === halves[halves.length - 1] && i === parts.length - 1;
        if (last && parts[i].includes(".")) {
          if (!isIPv4(parts[i])) return false;
          groups += 2;
        } else if (/^[0-9a-f]{1,4}$/i.test(parts[i])) groups += 1;
        else return false;
      }
    }
    return halves.length === 2 ? groups <= 7 : groups === 8;
  }

  const isIp = (host) => isIPv4(host) || isIPv6(host);

  // Cyrillic and Greek letters that look like a Latin letter. Not exhaustive.
  const LOOKALIKE_FROM = [
    0x0430, 0x0435, 0x043e, 0x0440, 0x0441, 0x0443, 0x0445, 0x0456, 0x0458, 0x0455, 0x04cf, 0x0501, 0x051b, 0x051d,
    0x04bb, 0x03bf, 0x03b1, 0x03bd, 0x03b9, 0x03c1,
  ];
  const LOOKALIKE_TO = "aeopcyxijsldqwhoavip";
  const LOOKALIKES = new Map(LOOKALIKE_FROM.map((code, i) => [String.fromCodePoint(code), LOOKALIKE_TO[i]]));

  const skeleton = (host) => Array.from(host, (ch) => LOOKALIKES.get(ch) || ch).join("");

  function mixesAlphabets(label) {
    let latin = false;
    let cyrillic = false;
    let greek = false;
    for (const ch of label) {
      if (!/\p{L}/u.test(ch)) continue;
      if (/\p{Script=Latin}/u.test(ch)) latin = true;
      else if (/\p{Script=Cyrillic}/u.test(ch)) cyrillic = true;
      else if (/\p{Script=Greek}/u.test(ch)) greek = true;
    }
    return latin + cyrillic + greek > 1;
  }

  /** Structural red flags for one link: [id, title, weight, explanation] tuples. */
  function linkSignals(url) {
    const signals = [];
    const host = hostOf(url);
    if (!host) return signals;
    const netloc = netlocOf(url.includes("://") ? url : "http://" + url) || "";
    if (SHORTENERS.has(host)) {
      signals.push([
        "link-shortener", "Uses a link shortener", 1,
        "Shortened links hide the real destination, so you cannot tell where they lead before clicking.",
      ]);
    }
    if (isIp(host)) {
      signals.push([
        "link-ip-address", "Link points to a raw IP address", 2,
        "Real organisations almost always use a normal domain name, not a bare IP address.",
      ]);
    }
    if (host.split(".").some((label) => label.startsWith("xn--"))) {
      signals.push([
        "link-punycode", "Link uses look-alike (punycode) characters", 2,
        "Domains starting with 'xn--' can display foreign letters that imitate a familiar brand.",
      ]);
    }
    if (host.split(".").some(mixesAlphabets)) {
      signals.push([
        "link-mixed-script", "Link mixes letters from different alphabets", 2,
        "Letters from another alphabet can look identical to familiar ones and disguise a fake address.",
      ]);
    }
    if (netloc.includes("@")) {
      signals.push([
        "link-userinfo", "Link contains an '@' before the real host", 2,
        "In 'http://trusted.com@evil.example' the part before '@' is ignored and only what follows is visited.",
      ]);
    }
    if (ABUSED_TLDS.has(host.slice(host.lastIndexOf(".") + 1))) {
      signals.push([
        "link-abused-tld", "Link ends in a frequently abused domain suffix", 1,
        "Some cheap domain endings are common in scam campaigns. This is a weak signal, not proof.",
      ]);
    }
    return signals;
  }

  // ---- Brands in links -------------------------------------------------------------------------------

  const SHORT_BRAND = 5;
  const BAIT =
    "account|delivery|express|id|login|my|online|parcel|pay|post|secure|security|support|" +
    "track|tracking|update|verify";
  const ORDINARY = compile(
    String.raw`amazon(?:ia|ite|as(?!s)|aws(?=\.com$))|google(?:usercontent|apis)(?=\.com$)`,
    "g",
  );

  function usesBrand(host, brand) {
    if (length(brand) > SHORT_BRAND) return host.replace(ORDINARY, " ").includes(brand);
    const word = new RegExp(`^(?:${BAIT})*${escapeRegex(brand)}(?:${BAIT})*$`, "u");
    return host.split(/[._0-9-]+/).some((part) => word.test(part));
  }

  // ---- Packs -----------------------------------------------------------------------------------------

  const compiled = new Map();

  function loadPack(name) {
    if (compiled.has(name)) return compiled.get(name);
    const all = (typeof globalThis !== "undefined" && globalThis.SCAMLENS_PACKS) || {};
    const data = all[name];
    if (!data) throw new Error(`unknown pack ${name}`);
    const pack = {
      name: String(data.name),
      description: String(data.description || ""),
      rules: (data.rules || []).map((raw) => ({
        id: String(raw.id),
        title: String(raw.title),
        weight: Number(raw.weight),
        explanation: String(raw.explanation),
        patterns: raw.patterns.map((source) => ({
          re: compile(source, "g"),
          named: source.includes("(?P<verb>"),
        })),
        skipIfNegated: Boolean(raw.skip_if_negated),
        group: String(raw.group || ""),
        supporting: Boolean(raw.supporting),
        skipIfWarning: Boolean(raw.skip_if_warning),
      })),
      brands: (data.brands || []).map((b) => ({
        name: String(b.name).toLowerCase(),
        domains: b.domains.map((d) => d.toLowerCase()),
      })),
    };
    compiled.set(name, pack);
    return pack;
  }

  // ---- Analysis --------------------------------------------------------------------------------------

  /** The first match of a pattern that is not excused by a nearby "not" or a warning. */
  function firstHit(pattern, text, skipIfNegated, skipIfWarning) {
    let position = 0;
    for (;;) {
      const match = search(pattern.re, text, position);
      if (!match) return null;
      const start = match.index;
      const end = start + match[0].length;
      if (skipIfWarning && warned(text, start)) {
        position = end > position ? end : position + 1;
        continue;
      }
      let at = start;
      if (pattern.named) at = match.indices.groups.verb ? match.indices.groups.verb[0] : -1;
      if (!(skipIfNegated && negated(text, at))) return match;
      // The excused words may have swallowed a fresh instruction ("do not tell anyone, send your PIN").
      const fresh = search(NEW_INSTRUCTION, text, start, end);
      position = fresh && fresh.index > start ? fresh.index : end;
      if (position <= start) position = start + 1;
    }
  }

  function snippet(text, start, end, limit = 80) {
    const flat = text.slice(start, end).split(/\s+/).filter(Boolean).join(" ");
    const letters = Array.from(flat);
    return letters.length <= limit ? flat : letters.slice(0, limit - 1).join("") + "\u2026";
  }

  const severity = (weight) => ({ 1: "low", 2: "medium", 3: "high" })[weight];

  function verdictFor(score) {
    if (score <= 0) return NO_KNOWN_RED_FLAGS;
    return score <= 2 ? SUSPICIOUS : LIKELY_SCAM;
  }

  function addFinding(map, id, title, weight, explanation, evidence) {
    if (!map.has(id)) map.set(id, { id, title, weight, severity: severity(weight), explanation, evidence });
  }

  /**
   * Analyse a message. ``packNames`` are the packs to use, such as ["global", "pk"].
   * Returns { verdict, score, findings, links, packs, disclaimer }.
   */
  function analyze(text, packNames) {
    const packs = (packNames || ["global"]).map(loadPack);
    const findings = new Map();
    const groups = new Map(); // group -> [weight, matched length, rule id]

    for (const pack of packs) {
      for (const rule of pack.rules) {
        if (findings.has(rule.id)) continue;
        for (const pattern of rule.patterns) {
          const hit = firstHit(pattern, text, rule.skipIfNegated, rule.skipIfWarning);
          if (!hit) continue;
          const start = hit.index;
          const end = start + hit[0].length;
          if (rule.group) {
            // Keep the heavier rule, then the one that matched more text.
            const rank = [rule.weight, length(hit[0])];
            const best = groups.get(rule.group);
            if (best) {
              if (rank[0] < best[0] || (rank[0] === best[0] && rank[1] < best[1])) break;
              findings.delete(best[2]);
            }
            groups.set(rule.group, [rank[0], rank[1], rule.id]);
          }
          findings.set(rule.id, {
            id: rule.id,
            title: rule.title,
            weight: rule.weight,
            severity: severity(rule.weight),
            explanation: rule.explanation,
            evidence: snippet(text, start, end),
          });
          break;
        }
      }
    }

    const links = findUrls(text);
    const lowered = text.toLowerCase();
    const brands = packs.flatMap((pack) => pack.brands);
    for (const url of links) {
      for (const [id, title, weight, explanation] of linkSignals(url)) addFinding(findings, id, title, weight, explanation, url);
      const host = hostOf(url);
      if (!host) continue;
      for (const brand of brands) {
        if (brand.domains.some((d) => belongsTo(host, d))) continue;
        const mentionedPattern = compile(String.raw`(?<![\w-])${escapeRegex(brand.name)}\b`);
        const mentioned = mentionedPattern.test(lowered);
        const inHost = usesBrand(skeleton(host), brand.name);
        const shown = brand.name.replace(/\p{L}+/gu, (w) => w[0].toUpperCase() + w.slice(1).toLowerCase()); // Python title()
        if (inHost) {
          if (!host.includes(brand.name)) {
            const mixed = findings.get("link-mixed-script");
            if (mixed && mixed.evidence === url) findings.delete("link-mixed-script");
          }
          addFinding(
            findings, `lookalike-${brand.name}`, `Link imitates the ${shown} name`, 3,
            `The address reads as '${brand.name}' but is not an official ${shown} domain (${brand.domains.join(", ")}).`,
            url,
          );
        } else if (mentioned) {
          addFinding(
            findings, `brand-mismatch-${brand.name}`, `Mentions ${shown} but links somewhere else`, 2,
            `The message talks about ${shown} but the link goes to ${host}, which is not one of its official ` +
              `domains (${brand.domains.join(", ")}).`,
            url,
          );
        }
      }
    }

    let ordered = Array.from(findings.values()).sort(
      (a, b) => b.weight - a.weight || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
    );
    const supporting = new Set(packs.flatMap((pack) => pack.rules.filter((r) => r.supporting).map((r) => r.id)));
    if (ordered.length && ordered.every((f) => supporting.has(f.id))) ordered = [];
    const score = ordered.reduce((sum, f) => sum + f.weight, 0);
    return {
      verdict: verdictFor(score),
      score,
      findings: ordered,
      links,
      packs: packs.map((p) => p.name),
      disclaimer: DISCLAIMER,
    };
  }

  return {
    analyze,
    findUrls,
    hostOf,
    translate,
    NO_KNOWN_RED_FLAGS,
    SUSPICIOUS,
    LIKELY_SCAM,
    DISCLAIMER,
    packNames: () => Object.keys((typeof globalThis !== "undefined" && globalThis.SCAMLENS_PACKS) || {}).sort(),
  };
});
