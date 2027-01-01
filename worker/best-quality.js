/**
 * Cloudflare Worker: «найвища якість» для будь-якого HLS-потоку.
 *
 *   GET https://<ваш-воркер>.workers.dev/best?u=<URL-енкоджене посилання на m3u8>
 *
 * Воркер завантажує master-плейлист (з усіма редиректами і свіжими токенами),
 * лишає в ньому тільки найкращу якість (+ її звук), робить усі шляхи абсолютними
 * і віддає плеєру. Відео плеєр качає напряму з сервісу — через воркер іде тільки
 * короткий текстовий плейлист, тож безкоштовного ліміту (100 000 запитів/добу) вистачає.
 */

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

// Дозволені домени джерел (щоб воркер не став відкритим проксі для будь-чого)
const ALLOWED = [
  "jmp2.uk", "pluto.tv", "akamaized.net", "roku.com", "plex.tv",
  "tubi.io", "adrise.io", "samsung.com", "amagi.tv", "wurl.com", "wurl.tv",
  // рок/метал-канали з репозиторію Rock
  "cloudfront.net", "stingray.com", "broadcasting.ro", "nasatv.com.mk", "vantagetv.ee", "cdni.live",
  "amg-rockefellas.com", "samsungtv.plus", "amazonaws.com", "msvdn.net",
];

function allowed(url) {
  try {
    const h = new URL(url).hostname;
    return ALLOWED.some((d) => h === d || h.endsWith("." + d));
  } catch {
    return false;
  }
}

function parseAttrs(line) {
  const out = {};
  const s = line.slice(line.indexOf(":") + 1);
  const re = /([A-Z0-9-]+)=("[^"]*"|[^,]*)/g;
  let m;
  while ((m = re.exec(s))) out[m[1]] = m[2].replace(/^"|"$/g, "");
  return out;
}

function absolutize(text, base) {
  return text
    .split(/\r?\n/)
    .map((line) => {
      if (!line) return line;
      if (line.startsWith("#")) {
        return line.replace(/URI="([^"]+)"/g, (_, u) => `URI="${new URL(u, base).href}"`);
      }
      return new URL(line.trim(), base).href;
    })
    .join("\n");
}

export function bestQuality(text, base, maxH = 0) {
  const lines = absolutize(text, base).split("\n");
  const header = [];
  const media = [];
  const variants = [];

  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (l.startsWith("#EXT-X-STREAM-INF:")) {
      let j = i + 1;
      while (j < lines.length && (lines[j] === "" || lines[j].startsWith("#"))) j++;
      if (j < lines.length) variants.push({ inf: l, uri: lines[j] });
      i = j;
    } else if (l.startsWith("#EXT-X-MEDIA:")) {
      media.push(l);
    } else if (/^#(EXTM3U|EXT-X-VERSION|EXT-X-INDEPENDENT-SEGMENTS)/.test(l)) {
      header.push(l);
    }
  }

  if (!variants.length) return null; // це вже не master-плейлист

  const score = (v) => {
    const a = parseAttrs(v.inf);
    const h = parseInt((a.RESOLUTION || "0x0").split("x")[1] || "0", 10);
    return [h, parseFloat(a["FRAME-RATE"] || "0"), parseInt(a.BANDWIDTH || "0", 10)];
  };
  variants.sort((x, y) => {
    const a = score(x), b = score(y);
    return b[0] - a[0] || b[1] - a[1] || b[2] - a[2];
  });
  // maxH — обмеження висоти кадру (напр. 720 для надто «важких» каналів); якщо нічого не підходить — найнижча
  const fit = maxH ? variants.filter((v) => !score(v)[0] || score(v)[0] <= maxH) : variants;
  const best = fit.length ? fit[0] : variants[variants.length - 1];
  const attrs = parseAttrs(best.inf);

  // Лишаємо звук обраної якості і вбудовані CC; окремі субтитри прибираємо
  // (вбудований плеєр LG webOS погано їх підтримує, а живому ефіру вони не потрібні).
  const keep = media.filter((m) => {
    const a = parseAttrs(m);
    if (a.TYPE === "AUDIO") return a["GROUP-ID"] === attrs.AUDIO;
    if (a.TYPE === "CLOSED-CAPTIONS") return a["GROUP-ID"] === attrs["CLOSED-CAPTIONS"];
    return false;
  });
  const inf = best.inf.replace(/,SUBTITLES="[^"]*"/, "");

  return [...(header.length ? header : ["#EXTM3U"]), ...keep, inf, best.uri].join("\n") + "\n";
}

// --- Прихований рок-плейлист ---
// GitHub Actions (crux1974/Rock) надсилає готовий плейлист сюди, підписуючи запит своїм OIDC-токеном
// (без жодних паролів). Віддаємо його лише з ключем: /rock.m3u8?key=…  (ключі — секрет ROCK_KEYS, через кому)
const OIDC_ISS = "https://token.actions.githubusercontent.com";
const OIDC_AUD = "best-worker";
const M3U = { "content-type": "application/vnd.apple.mpegurl", "cache-control": "no-store", "access-control-allow-origin": "*" };

function b64uBytes(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}

async function verifyGithubOidc(token) {
  const parts = (token || "").split(".");
  if (parts.length !== 3) throw new Error("bad token");
  const header = JSON.parse(new TextDecoder().decode(b64uBytes(parts[0])));
  const claims = JSON.parse(new TextDecoder().decode(b64uBytes(parts[1])));
  const jwks = await (await fetch(OIDC_ISS + "/.well-known/jwks", { cf: { cacheTtl: 3600 } })).json();
  const jwk = jwks.keys.find((k) => k.kid === header.kid);
  if (!jwk || header.alg !== "RS256") throw new Error("unknown key");
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
  const ok = await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, b64uBytes(parts[2]),
    new TextEncoder().encode(parts[0] + "." + parts[1]));
  const now = Date.now() / 1000;
  if (!ok || claims.iss !== OIDC_ISS || claims.aud !== OIDC_AUD || claims.exp < now ||
      claims.repository !== "crux1974/Rock" || claims.ref !== "refs/heads/main") throw new Error("denied");
  return claims;
}

function rockKeyOk(env, k) {
  const keys = (env.ROCK_KEYS || "").split(",").map((x) => x.trim()).filter(Boolean);
  return !!k && keys.includes(k);
}

async function rock(request, env, url) {
  if (!env.ROCK) return new Response("KV не підключено\n", { status: 500 });
  if (url.pathname === "/rock/upload" && request.method === "POST") {
    try {
      await verifyGithubOidc((request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, ""));
    } catch (e) {
      return new Response("Forbidden\n", { status: 403 });
    }
    const body = await request.text();
    const data = JSON.parse(body);
    if (typeof data.playlist !== "string" || !data.playlist.startsWith("#EXTM3U")) return new Response("bad\n", { status: 400 });
    await env.ROCK.put("bundle", body);
    return new Response("saved " + Object.keys(data.channels || {}).length + "\n");
  }
  const k = url.searchParams.get("key");
  if (!rockKeyOk(env, k)) return new Response("Forbidden\n", { status: 403 });
  const data = await env.ROCK.get("bundle", "json");
  if (!data) return new Response("ще немає\n", { status: 404 });
  if (url.pathname === "/rock.m3u8") {
    return new Response(data.playlist.replaceAll("__KEY__", encodeURIComponent(k)), { headers: M3U });
  }
  const m = url.pathname.match(/^\/rock\/ch\/([\w-]+)\.m3u8$/);
  if (m && data.channels && data.channels[m[1]]) return new Response(data.channels[m[1]], { headers: M3U });
  return new Response("Not found\n", { status: 404 });
}

// Samsung TV Plus (MediaTailor): плеєр LG (webOS) вічно буферизує, якщо отримує master-плейлист
// або плейлист прямо з сесії Samsung. Тому віддаємо одразу media-плейлист найвищої якості,
// щоразу зі свіжої сесії — плеєр сам перезапитує те саме посилання кожні кілька секунд.
// Деякі канали Samsung TV Plus показують лише в США (Samsung відповідає 403 на запит з Європи).
// Тоді беремо плейлисти через Durable Object, закріплений у Північній Америці (UsFetch нижче),
// а шматочки відео — теж через нього (/us/seg), бо їх видають лише туди ж.
function usStub(env) {
  return env.US.get(env.US.idFromName("us-east-1"), { locationHint: "enam" });
}

async function viaUS(env, target) {
  return usStub(env).fetch("https://us/fetch?u=" + encodeURIComponent(target));
}

// jmp2.uk лише перенаправляє на справжню адресу каналу Samsung, але з Cloudflare відповідає по 5–20 с.
// Адреса перенаправлення для каналу стала — тримаємо її в пам'яті 6 год.
async function resolveJmp(u, env) {
  if (!/^https?:\/\/jmp2\.uk\//.test(u)) return u;
  const memo = globalThis.__jr || (globalThis.__jr = new Map());
  const hit = memo.get(u);
  if (hit && Date.now() - hit.t < 6 * 3600e3) return hit.l;
  // пам'ять воркера живе недовго — тому ще й KV (доба)
  if (env && env.ROCK) try { const k = await env.ROCK.get("jr:" + u); if (k) { memo.set(u, { t: Date.now(), l: k }); return k; } } catch (e) { /* далі */ }
  try {
    const r = await fetch(u, { redirect: "manual", signal: AbortSignal.timeout(6000) });
    const l = r.headers.get("location");
    if (l && /^https:\/\//.test(l)) {
      if (memo.size > 500) memo.clear();
      memo.set(u, { t: Date.now(), l });
      if (env && env.ROCK) try { await env.ROCK.put("jr:" + u, l, { expirationTtl: 86400 }); } catch (e) { /* не страшно */ }
      return l;
    }
  } catch (e) { /* нижче */ }
  return hit ? hit.l : u;
}

// Плейлист зі слабкого сервера каналу (relay=1): тримаємо останню відповідь у пам'яті. До 1,5 с —
// віддаємо її, до 4 с — віддаємо й оновлюємо у фоні, старішу — чекаємо свіжу (а якщо джерело впало —
// віддаємо останню). Так плеєр, що питає плейлист кожні 2 с, не чекає по 2–20 с.
async function swFetch(u, ctx) {
  const memo = globalThis.__sw || (globalThis.__sw = new Map());
  let hit = memo.get(u);
  const go = () => ({ t: Date.now(), n: 0, p: fetch(u, { headers: { "User-Agent": "Mozilla/5.0" }, redirect: "follow",
    signal: AbortSignal.timeout(15000) }).then(async (r) => { if (!r.ok) throw new Error("s" + r.status); return { s: r.status, b: await r.text() }; }) });
  if (!hit || hit.bad || (Date.now() - hit.t > 4000 && !hit.n)) {
    const old = hit && !hit.bad ? hit : null;
    hit = go(); if (memo.size > 100) memo.clear(); memo.set(u, hit);
    try { const v = await hit.p; return new Response(v.b, { status: v.s }); }
    catch (e) { if (old) { memo.set(u, old); const v = await old.p; return new Response(v.b, { status: v.s }); } hit.bad = 1; throw e; }
  }
  if (Date.now() - hit.t > 1500 && !hit.n) {
    hit.n = 1; const nx = go();
    const w = nx.p.then(() => { memo.set(u, nx); }).catch(() => { hit.n = 0; });
    if (ctx) ctx.waitUntil(w);
  }
  const v = await hit.p; return new Response(v.b, { status: v.s });
}

// країни, де шматочки Samsung напряму не грають — їм шматочки йдуть через воркер
const RELAY_COUNTRIES = ["UA"];

async function liveMedia(src, maxH = 0, env = {}, origin = "", forceUS = false, relay = false) {
  try {
    let us = false;
    let m = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
    if ((forceUS || m.status === 403 || m.status === 451) && env.US) {
      // канал лише для США: беремо його через сервер у США. Щоразу свіжа сесія — так плеєр LG
      // тримається найкраще (зі сталою сесією і виправленим лічильником міток LG зависав)
      m = await viaUS(env, src);
      us = true;
    }
    const base = m.headers.get("x-final-url") || m.url || src;
    const text = await m.text();
    const best = text.includes("#EXT-X-STREAM-INF") ? bestQuality(text, base, maxH) : null;
    if (!best) return new Response(absolutize(text, base), { headers: M3U });
    const vurl = best.split("\n").filter((l) => l && !l.startsWith("#")).pop();
    const v = us ? await viaUS(env, vurl) : await fetch(vurl, { headers: { "User-Agent": UA } });
    if (!v.ok) return new Response("upstream " + v.status + "\n", { status: 502 });
    let out = absolutize(await v.text(), v.headers.get("x-final-url") || v.url || vurl);
    if (us && origin) {
      out = out.split("\n").map((l) => (l && !l.startsWith("#") ? `${origin}/us/seg?u=${encodeURIComponent(l)}&f=.ts` : l)).join("\n");
      try {
        const d = await usStub(env).fetch("https://us/ds?k=" + encodeURIComponent(src + "|" + maxH), { method: "POST", body: out });
        if (d.ok) out = await d.text();
      } catch (e) { /* лишаємо список як є */ }
    } else if (relay && origin) {
      // глядач у країні, звідки сервери Samsung шматочки не віддають (напр., Україна) —
      // шматочки йдуть через воркер (у Європі)
      out = out.split("\n").map((l) => (l && !l.startsWith("#") ? `${origin}/seg?u=${encodeURIComponent(l)}&f=.ts` : l)).join("\n");
    }
    return new Response(out, { headers: M3U });
  } catch (e) {
    return new Response("upstream error\n", { status: 502 });
  }
}

// Samsung/MediaTailor завжди пише EXT-X-DISCONTINUITY-SEQUENCE:0, навіть коли мітка
// EXT-X-DISCONTINUITY (межа між кліпами) вже «виїхала» з вікна плейлиста. За стандартом
// лічильник має зрости — інакше плеєр плутає час і зависає (чорний екран). Рахуємо самі.
function fixDiscSeq(text, st) {
  const lines = text.split("\n");
  const first = parseInt((text.match(/#EXT-X-MEDIA-SEQUENCE:(\d+)/) || [])[1] || "0", 10);
  const base = parseInt((text.match(/#EXT-X-DISCONTINUITY-SEQUENCE:(\d+)/) || [])[1] || "0", 10);
  st.discs = st.discs || new Set();
  let seq = first, pending = false;
  for (const l of lines) {
    if (l.startsWith("#EXT-X-DISCONTINUITY") && !l.startsWith("#EXT-X-DISCONTINUITY-SEQUENCE")) pending = true;
    else if (l && !l.startsWith("#")) { if (pending) st.discs.add(seq); pending = false; seq++; }
  }
  st.pruned = st.pruned || 0;
  let gone = 0;
  for (const n of st.discs) {
    if (n < first - 5000) { st.discs.delete(n); st.pruned++; }
    else if (n < first) gone++;
  }
  st.gone = Math.max(st.gone || 0, gone + st.pruned); // лише зростає
  return lines.map((l) => (l.startsWith("#EXT-X-DISCONTINUITY-SEQUENCE:") ? `#EXT-X-DISCONTINUITY-SEQUENCE:${base + st.gone}` : l)).join("\n");
}

// Durable Object у США: робить запит від імені американської адреси Cloudflare
export class UsFetch {
  constructor(state, env) {
    this.sessions = new Map(); // src|h -> { vurl, ts }
    this.st = new Map();       // src|h -> сталий список (див. stable)
  }

  // Сталий список для LG: кожна сесія Samsung нумерує шматки по-своєму, тож плеєр, який щоразу
  // отримує нову сесію, губиться. Тут шматки впізнаються за вмістом (шлях після /seg/), мають
  // власні наскрізні номери, а межі кліпів — правильний DISCONTINUITY-SEQUENCE. Звичайний
  // «живий» плейлист, як у Pluto, з яким LG справляється.
  async stable(src, maxH, origin, bg = false) {
    const k = src + "|" + maxH;
    let st = this.st.get(k);
    // є готовий список — віддаємо одразу, а оновлюємо у фоні
    if (!bg && st && st.out && !st.p && Date.now() - st.ts > 3000) {
      this.stable(src, maxH, origin, true).catch(() => 0);
      return new Response(st.out, { headers: M3U });
    }
    if (!st) { st = { segs: [], seq: 0, disc: 0, ts: 0, out: "", target: 7 }; this.st.set(k, st); }
    if (Date.now() - st.ts > 3000 || !st.out) {
      // LG питає щосекунди: поки одне оновлення триває, інші запити не запускають нових сесій
      // Samsung (раніше вони накопичувались, і плейлист віддавався по 10–40 с)
      if (st.p) {
        if (st.out) return new Response(st.out, { headers: M3U });
        await st.p;
        return st.out ? new Response(st.out, { headers: M3U }) : new Response("upstream error\n", { status: 502 });
      }
      let done;
      st.p = new Promise((r) => (done = r));
      try {
        const m = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow", signal: AbortSignal.timeout(15000) });
        const mt = await m.text();
        const best = mt.includes("#EXT-X-STREAM-INF") ? bestQuality(mt, m.url || src, maxH) : null;
        const vurl = best ? best.split("\n").filter((l) => l && !l.startsWith("#")).pop() : (m.url || src);
        const v = await fetch(vurl, { headers: { "User-Agent": UA }, signal: AbortSignal.timeout(15000) });
        const vt = absolutize(await v.text(), v.url || vurl);
        const items = []; let dur = 6, disc = false;
        for (const l of vt.split("\n")) {
          if (l.startsWith("#EXTINF:")) dur = parseFloat(l.slice(8)) || 6;
          else if (l.startsWith("#EXT-X-DISCONTINUITY") && !l.startsWith("#EXT-X-DISCONTINUITY-SEQUENCE")) disc = true;
          else if (l.startsWith("#EXT-X-TARGETDURATION:")) st.target = parseInt(l.slice(22), 10) || st.target;
          else if (l && !l.startsWith("#")) {
            const p = new URL(l).pathname;
            const key = (p.includes("/seg/") ? p.split("/seg/")[1] : p).replace(/_\d+kbps/g, "");
            items.push({ key, url: l, dur, disc }); disc = false;
          }
        }
        if (items.length) {
          const known = new Set(st.segs.map((x) => x.key));
          const lastKey = st.segs.length ? st.segs[st.segs.length - 1].key : null;
          let add;
          if (!lastKey) add = items;
          else {
            const i = items.findIndex((x) => x.key === lastKey);
            add = i >= 0 ? items.slice(i + 1) : items.slice(-2).map((x, j) => (j === 0 ? { ...x, disc: true } : x));
          }
          add = add.filter((x) => !known.has(x.key));
          st.segs.push(...add);
          // тег DISCONTINUITY стоїть перед шматком; коли такий шматок стає першим, його тег зникає
          // зі списку — тоді лічильник DISCONTINUITY-SEQUENCE +1 (так вимагає стандарт)
          while (st.segs.length > 10) { st.segs.shift(); st.seq++; if (st.segs[0].disc) st.disc++; }
        }
        st.ts = Date.now();
        const out = ["#EXTM3U", "#EXT-X-VERSION:3", `#EXT-X-TARGETDURATION:${st.target}`, `#EXT-X-MEDIA-SEQUENCE:${st.seq}`, `#EXT-X-DISCONTINUITY-SEQUENCE:${st.disc}`];
        st.segs.forEach((x, i) => {
          if (x.disc && i > 0) out.push("#EXT-X-DISCONTINUITY");
          out.push(`#EXTINF:${x.dur.toFixed(3)},`, origin ? `${origin}/us/seg?u=${encodeURIComponent(x.url)}&f=.ts` : x.url);
        });
        st.out = out.join("\n") + "\n";
      } catch (e) { /* лишаємо попередній список */ } finally { st.p = null; done(); }
      if (!st.out) return new Response("upstream error\n", { status: 502 });
    }
    return new Response(st.out, { headers: M3U });
  }
  async fetch(request) {
    const q = new URL(request.url);
    if (q.pathname === "/ds") {
      this.ds = this.ds || new Map();
      const k = q.searchParams.get("k") || "", st = this.ds.get(k) || {};
      this.ds.set(k, st);
      return new Response(fixDiscSeq(await request.text(), st), { headers: M3U });
    }
    if (q.pathname === "/stable") return this.stable(q.searchParams.get("u"), parseInt(q.searchParams.get("h") || "0", 10) || 0, q.searchParams.get("o") || "");
    if (q.pathname === "/media") return this.media(q.searchParams.get("u"), parseInt(q.searchParams.get("h") || "0", 10) || 0);
    const u = q.searchParams.get("u");
    if (!u) return new Response("bad\n", { status: 400 });
    const r = await fetch(u, { headers: { "User-Agent": UA }, redirect: "follow" });
    const h = new Headers(r.headers);
    h.set("x-final-url", r.url || u);
    return new Response(r.body, { status: r.status, headers: h });
  }
  // Живий media-плейлист з ОДНІЄЇ сесії Samsung: master відкриваємо раз, далі лише оновлюємо
  // той самий variant (як робить справжній плеєр). Нова сесія — якщо стара зникла або старша 2 год.
  async media(src, maxH) {
    const key = src + "|" + maxH;
    let s = this.sessions.get(key);
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!s || Date.now() - s.ts > 2 * 3600e3) {
        const m = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
        if (!m.ok) return new Response("master " + m.status + "\n", { status: 502 });
        const base = m.url || src, text = await m.text();
        const best = text.includes("#EXT-X-STREAM-INF") ? bestQuality(text, base, maxH) : null;
        const vurl = best ? best.split("\n").filter((l) => l && !l.startsWith("#")).pop() : base;
        s = { vurl, ts: Date.now() };
        this.sessions.set(key, s);
      }
      const v = await fetch(s.vurl, { headers: { "User-Agent": UA } });
      if (v.ok) {
        const txt = await v.text();
        if (txt.includes("#EXTINF")) return new Response(fixDiscSeq(absolutize(txt, v.url || s.vurl), s), { headers: M3U });
      }
      this.sessions.delete(key); s = null; // сесія протухла — відкриємо нову
    }
    return new Response("upstream\n", { status: 502 });
  }
}

function isSamsung(src) {
  return /^https?:\/\/jmp2\.uk\/stvp-/.test(src);
}

// --- Надійний розклад замість cron GitHub (той часто пропускає запуски) ---
// Потрібно в налаштуваннях воркера: секрет GH_TOKEN (GitHub fine-grained token,
// доступ Actions: Read and write до потрібних репозиторіїв) і Cron Trigger «17 * * * *».
const WORKFLOWS = [
  // [репозиторій, файл workflow, як часто: кожні N годин]
  ["crux1974/Rock", "update.yml", 4],
  ["crux1974/app-m3u-generator", "generate_playlists.yml", 24],
];

// Ключ для сторінки діагностики /status (щоб сторонні не могли запускати workflow)
const STATUS_KEY = "6_79tbeAYFJdoD8J";

async function dispatchOne(env, repo, file) {
  const r = await fetch(`https://api.github.com/repos/${repo}/actions/workflows/${file}/dispatches`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${(env.GH_TOKEN || "").trim()}`,
      Accept: "application/vnd.github+json",
      "User-Agent": "best-quality-worker",
    },
    body: JSON.stringify({ ref: "main" }),
  });
  const body = r.status === 204 ? "" : (await r.text()).slice(0, 200);
  const line = `dispatch ${repo}/${file}: ${r.status} ${body}`;
  (r.status === 204 ? console.log : console.error)(line);
  return line;
}

async function dispatchWorkflows(env, scheduledTime) {
  if (!env.GH_TOKEN) { console.error("GH_TOKEN не задано"); return ["GH_TOKEN не задано"]; }
  const d = new Date(scheduledTime);
  // Працює з будь-яким розкладом (*/30, 17 * * * * тощо): не частіше разу на годину
  if (d.getUTCMinutes() >= 30) return [];
  const hour = d.getUTCHours();
  const res = [];
  for (const [repo, file, everyHours] of WORKFLOWS) {
    if (everyHours > 1 && hour % everyHours !== 3) continue; // щодоби — о 03:xx UTC
    res.push(await dispatchOne(env, repo, file));
  }
  return res;
}

async function status(env, run) {
  const t = (env.GH_TOKEN || "").trim();
  const out = [`GH_TOKEN: ${t ? "є, довжина " + t.length + ", починається на " + t.slice(0, 11) : "НЕМАЄ"}`];
  if (t) {
    for (const [repo, file] of WORKFLOWS) {
      const r = await fetch(`https://api.github.com/repos/${repo}/actions/workflows/${file}`, {
        headers: { Authorization: `Bearer ${t}`, Accept: "application/vnd.github+json", "User-Agent": "best-quality-worker" },
      });
      out.push(`read ${repo}/${file}: ${r.status}`);
      if (run) out.push(await dispatchOne(env, repo, file));
    }
  }
  return out.join("\n") + "\n";
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(dispatchWorkflows(env, event.scheduledTime));
  },

  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    // Короткі адреси для роутера: curl -sL best.vital-shevchuk.workers.dev/r | sh
    const SHORT = {
      "/r": "https://raw.githubusercontent.com/crux1974/Rock/main/router/setup.sh",
      "/c": "https://raw.githubusercontent.com/crux1974/Rock/main/router/check.sh",
      "/o": "https://raw.githubusercontent.com/crux1974/Rock/main/router/oracle-tunnel.sh",
      "/t": "https://raw.githubusercontent.com/crux1974/Rock/main/router/tunnel.sh",
    };
    if (SHORT[url.pathname]) {
      const r = await fetch(SHORT[url.pathname] + "?t=" + Date.now(), { cf: { cacheTtl: 0 } });
      return new Response(await r.text(), {
        status: r.status,
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }
    if (url.pathname === "/rock.m3u8" || url.pathname.startsWith("/rock/")) return rock(request, env, url);
    // NZTV Live одразу в найвищій якості для LG: /nztv.m3u8
    // Перевіряємо, що потік справді віддається; якщо ні — перекидаємо на звичайне посилання.
    // Адреса потоку прив'язана до глядача, тому передаємо його IP та User-Agent.
    if (url.pathname === "/nztv.m3u8") {
      const page = "http://kinowalk.hopto.org/nztv_live";
      const ua = request.headers.get("User-Agent") || UA;
      const back = (why) => {
        console.log("nztv fallback: " + why);
        return new Response(null, { status: 302, headers: { location: page + "?.m3u8", "cache-control": "no-store", "x-nztv": why } });
      };
      const get = (u, extra = {}) => fetch(u, {
        headers: { "User-Agent": ua, ...extra }, redirect: "manual", signal: AbortSignal.timeout(5000),
      });
      try {
        const r = await get(page, { "X-Forwarded-For": request.headers.get("CF-Connecting-IP") || "" });
        const loc = r.headers.get("location") || "";
        if (!/^https:\/\/[^\/]+\.okcdn\.ru\/hls\//.test(loc)) return back("source " + r.status);
        const m = await get(loc);
        if (!m.ok) return back("master " + m.status);
        const best = bestQuality(await m.text(), loc);
        if (!best) return back("no variants");
        const v = await get(best.split("\n").filter((l) => l && !l.startsWith("#")).pop());
        if (!v.ok || !(await v.text()).includes("#EXTINF")) return back("variant " + v.status);
        return new Response(best, {
          headers: { "content-type": "application/vnd.apple.mpegurl", "cache-control": "no-store", "access-control-allow-origin": "*", "x-nztv": "best" },
        });
      } catch (e) {
        return back("error " + (e && e.name));
      }
    }
    if (url.pathname === "/nm.m3u8") {
      // NM Television (Catcast): потік тепер вимагає свіжий token — беремо його з API Catcast
      try {
        const j = await (await fetch("https://api.catcast.tv/api/channels/40650/getcurrentprogram", { headers: { "User-Agent": "Mozilla/5.0" } })).json();
        const loc = j && j.data && j.data.is_online && j.data.full_url;
        if (loc) return new Response(null, { status: 302, headers: { location: loc, "cache-control": "no-store" } });
      } catch (e) { /* нижче */ }
      return new Response("NM Television offline\n", { status: 503 });
    }
    if (url.pathname === "/live.m3u8" || url.pathname === "/live") {
      const src = url.searchParams.get("u");
      if (!src || !allowed(src)) return new Response("Bad or not allowed URL\n", { status: 400 });
      return liveMedia(src, Math.max(0, parseInt(url.searchParams.get("h") || "0", 10) || 0), env, url.origin);
    }

    // Твій плейлист з app.m3u.in (m3u.work), виправлений для LG: /lg/<код>.m3u
    // Посилання воркера без закінчення «.m3u8» отримують «&f=.m3u8» — плеєр LG без нього не грає.
    const lgp = url.pathname.match(/^\/lg\/([A-Za-z0-9]{3,16})\.m3u8?$/);
    if (lgp) {
      const r = await fetch(`https://m3u.work/${lgp[1]}`, { headers: { "User-Agent": UA } });
      if (!r.ok) return new Response("m3u.work " + r.status + "\n", { status: 502 });
      const me = url.origin + "/best?";
      const out = (await r.text()).split("\n").map((l) => {
        const t = l.trim();
        return t.startsWith(me) && !t.toLowerCase().endsWith(".m3u8") ? t + "&f=.m3u8" : l;
      }).join("\n");
      return new Response(out, { headers: { "content-type": "audio/x-mpegurl; charset=utf-8", "cache-control": "no-store", "access-control-allow-origin": "*" } });
    }

    if (url.pathname === "/seg") {
      const u = url.searchParams.get("u");
      if (!u || !allowed(u)) return new Response("Bad or not allowed URL\n", { status: 400 });
      // шматочки не змінюються — кешуємо на хвилину, щоб кілька глядачів не тягнули їх з джерела щоразу
      const r = await fetch(u, { headers: { "User-Agent": UA }, redirect: "follow", cf: { cacheTtl: 60, cacheEverything: true } });
      const h = { "content-type": "video/mp2t", "access-control-allow-origin": "*", "cache-control": "no-store" };
      const len = r.headers.get("content-length");
      if (len) h["content-length"] = len;
      return new Response(r.body, { status: r.status, headers: h });
    }
    if (url.pathname === "/us/seg" && env.US) {
      const su = url.searchParams.get("u");
      if (!su || !allowed(su)) return new Response("Bad or not allowed URL\n", { status: 400 });
      const r = await viaUS(env, su);
      const h = { "content-type": "video/mp2t", "access-control-allow-origin": "*", "cache-control": "no-store" };
      const len = r.headers.get("content-length");
      if (len) h["content-length"] = len;
      return new Response(r.body, { status: r.status, headers: h });
    }
    if (url.pathname === "/us/probe" && env.US) {
      // діагностика: звідки бачить Samsung і чи пускають шматочки відео напряму
      const rep = [`ти: ${request.cf && request.cf.colo} ${request.cf && request.cf.country}`];
      const t = await (await viaUS(env, "https://www.cloudflare.com/cdn-cgi/trace")).text();
      rep.push("сервер США: " + ((t.match(/^colo=.*$/m) || [""])[0]));
      const src = "https://jmp2.uk/stvp-USBD3000145P";
      const d = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
      rep.push(`master напряму: ${d.status}`);
      const m = await viaUS(env, src);
      const vurl = bestQuality(await m.text(), m.headers.get("x-final-url") || src).split("\n").filter((l) => l && !l.startsWith("#")).pop();
      const v = await viaUS(env, vurl);
      const segs = absolutize(await v.text(), v.headers.get("x-final-url") || vurl).split("\n").filter((l) => l && !l.startsWith("#"));
      const seg = segs[segs.length - 2] || segs[0];
      let t0 = Date.now();
      const sd = await fetch(seg, { headers: { "User-Agent": UA } });
      const bd = (await sd.arrayBuffer()).byteLength;
      rep.push(`шматочок напряму: ${sd.status} ${bd} байт за ${Date.now() - t0} мс`);
      t0 = Date.now();
      const su = await viaUS(env, seg);
      const bu = (await su.arrayBuffer()).byteLength;
      rep.push(`шматочок через США: ${su.status} ${bu} байт за ${Date.now() - t0} мс`);
      return new Response(rep.join("\n") + "\n", { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" } });
    }
    if (url.pathname === "/status") {
      if (url.searchParams.get("key") !== STATUS_KEY) return new Response("Forbidden\n", { status: 403 });
      return new Response(await status(env, url.searchParams.get("run") === "1"), {
        headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" },
      });
    }
    if (url.pathname === "/") {
      return new Response("OK. Використання: /best?u=<посилання на m3u8>\n", {
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    }
    if (url.pathname !== "/best") return new Response("Not found\n", { status: 404 });

    const src = url.searchParams.get("u");
    if (!src || !allowed(src)) return new Response("Bad or not allowed URL\n", { status: 400 });

    const maxH = Math.max(0, parseInt(url.searchParams.get("h") || "0", 10) || 0);
    if (isSamsung(src) && url.searchParams.get("st") !== "0" && env.US) {
      // сталий список (тепер для всіх каналів Samsung; st=0 — старий спосіб): сервер у США тримає
      // його готовим і оновлює у фоні, тож плеєр отримує плейлист миттєво
      return usStub(env).fetch(`https://us/stable?u=${encodeURIComponent(await resolveJmp(src, env))}&h=${maxH}&o=${encodeURIComponent(url.origin)}`);
    }
    if (isSamsung(src)) {
      // LG питає плейлист щосекунди, а кожна нова сесія Samsung — це 1–18 с. Тому відповідь
      // тримаємо в пам'яті 3 с, і одночасні запити чекають одну й ту саму відповідь
      const key = url.href + "|" + ((request.cf && request.cf.country) || "");
      const memo = globalThis.__pc || (globalThis.__pc = new Map());
      let hit = memo.get(key);
      if (!hit || Date.now() - hit.t > 3000) {
        hit = { t: Date.now(), p: liveMedia(await resolveJmp(src, env), maxH, env, url.origin, url.searchParams.get("us") === "1",
          url.searchParams.get("relay") === "1" || RELAY_COUNTRIES.includes((request.cf && request.cf.country) || ""))
          .then(async (r) => ({ s: r.status, b: await r.text() })) };
        if (memo.size > 300) memo.clear();
        memo.set(key, hit);
      }
      const res = await hit.p;
      if (res.s !== 200 && memo.get(key) === hit) memo.delete(key);
      return new Response(res.b, { status: res.s, headers: M3U });
    }

    let resp;
    try {
      resp = url.searchParams.get("relay") === "1" ? await swFetch(src, ctx) : await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
    } catch (e) {
      return Response.redirect(src, 302); // джерело недоступне з воркера — нехай плеєр пробує сам
    }
    if (!resp.ok) return Response.redirect(src, 302);

    const finalUrl = resp.url || src;
    const text = await resp.text();
    const out = text.includes("#EXT-X-STREAM-INF") ? bestQuality(text, finalUrl, maxH) : null;

    if (!out) {
      // Не master-плейлист: віддаємо як є, але з абсолютними шляхами
      let pl = absolutize(text, finalUrl);
      if (url.searchParams.get("relay") === "1" && ctx) {
        // наперед кладемо найновіші шматочки в кеш Cloudflare — плеєр отримає їх миттєво
        const last = pl.split("\n").filter((l) => l && !l.startsWith("#")).slice(-4);
        ctx.waitUntil(Promise.all(last.map((u) => fetch(u, { headers: { "User-Agent": "Mozilla/5.0" }, redirect: "follow",
          cf: { cacheTtl: 60, cacheEverything: true } }).then((r) => r.arrayBuffer()).catch(() => 0))));
      }
      if (url.searchParams.get("relay") === "1") {
        // шматочки через воркер (Cloudflare ближче й швидше за слабкий сервер каналу)
        pl = pl.split("\n").map((l) => (l && !l.startsWith("#") ? `${url.origin}/seg?u=${encodeURIComponent(l)}&f=.ts` : l)).join("\n");
      }
      return new Response(pl, {
        headers: { "content-type": "application/vnd.apple.mpegurl", "cache-control": "no-store" },
      });
    }
    const body = out;
    return new Response(body, {
      headers: {
        "content-type": "application/vnd.apple.mpegurl",
        "cache-control": "no-store",
        "access-control-allow-origin": "*",
      },
    });
  },
};
