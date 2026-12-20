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
async function liveMedia(src, maxH = 0) {
  try {
    const m = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
    const text = await m.text();
    const best = text.includes("#EXT-X-STREAM-INF") ? bestQuality(text, m.url || src, maxH) : null;
    if (!best) return new Response(absolutize(text, m.url || src), { headers: M3U });
    const vurl = best.split("\n").filter((l) => l && !l.startsWith("#")).pop();
    const v = await fetch(vurl, { headers: { "User-Agent": UA } });
    if (!v.ok) return new Response("upstream " + v.status + "\n", { status: 502 });
    return new Response(absolutize(await v.text(), v.url || vurl), { headers: M3U });
  } catch (e) {
    return new Response("upstream error\n", { status: 502 });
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

  async fetch(request, env) {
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
    if (url.pathname === "/live.m3u8" || url.pathname === "/live") {
      const src = url.searchParams.get("u");
      if (!src || !allowed(src)) return new Response("Bad or not allowed URL\n", { status: 400 });
      return liveMedia(src, Math.max(0, parseInt(url.searchParams.get("h") || "0", 10) || 0));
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

    // ТИМЧАСОВО: розбір Vevo Rock (Samsung) на LG
    if (url.pathname.startsWith("/lgtest/")) {
      const VEVO = "https://jmp2.uk/stvp-USBD3000145P";
      const H = { "access-control-allow-origin": "*", "cache-control": "no-store" };
      const st = url.pathname.match(/^\/lgtest\/V\/(index\.m3u8|s[0-9]\.ts)$/);
      if (st) {
        const r = await fetch(`https://raw.githubusercontent.com/crux1974/Rock/lgtest/lgtest/V/${st[1]}`);
        return new Response(r.body, { status: r.status, headers: { ...H, "content-type": st[1].endsWith(".ts") ? "video/mp2t" : "application/vnd.apple.mpegurl" } });
      }
      if (url.pathname === "/lgtest/seg") {
        const su = url.searchParams.get("u");
        if (!su || !allowed(su)) return new Response("bad\n", { status: 400 });
        const r = await fetch(su, { headers: { "User-Agent": UA } });
        return new Response(r.body, { status: r.status, headers: { ...H, "content-type": "video/mp2t" } });
      }
      const lv = url.pathname.match(/^\/lgtest\/vevo\/([PQ])\.m3u8$/);
      if (lv) {
        const m = await fetch(VEVO, { headers: { "User-Agent": UA }, redirect: "follow" });
        const vurl = bestQuality(await m.text(), m.url || VEVO).split("\n").filter((l) => l && !l.startsWith("#")).pop();
        const v = await fetch(vurl, { headers: { "User-Agent": UA } });
        let lines = absolutize(await v.text(), v.url || vurl).split("\n");
        if (lv[1] === "P") {
          lines = lines.map((l) => (l && !l.startsWith("#") ? `${url.origin}/lgtest/seg?u=${encodeURIComponent(l)}` : l));
        } else {
          // Q: позначаємо межі між кліпами (#EXT-X-DISCONTINUITY), версія 3, без дат
          const out = []; let prev = null;
          for (const l of lines) {
            if (/^#EXT-X-PROGRAM-DATE-TIME/.test(l)) continue;
            if (l && !l.startsWith("#")) {
              const asset = (l.match(/\/v8\/([^/]+)\/([^/]+)\//) || []).slice(1).join("/");
              if (prev !== null && asset !== prev) { const last = out.pop(); out.push("#EXT-X-DISCONTINUITY", last); }
              prev = asset;
            }
            out.push(l.replace(/^#EXT-X-VERSION:\d+/, "#EXT-X-VERSION:3"));
          }
          lines = out;
        }
        return new Response(lines.join("\n"), { headers: { ...H, "content-type": "application/vnd.apple.mpegurl" } });
      }
      if (url.pathname === "/lgtest/probe") {
        const rep = [`colo ${request.cf && request.cf.colo} country ${request.cf && request.cf.country}`];
        try {
          const m = await fetch(VEVO, { headers: { "User-Agent": UA }, redirect: "follow" });
          const mt = await m.text(); rep.push(`master ${m.status}`);
          const vurl = bestQuality(mt, m.url || VEVO).split("\n").filter((l) => l && !l.startsWith("#")).pop();
          const v = await fetch(vurl, { headers: { "User-Agent": UA } }); const vt = await v.text(); rep.push(`variant ${v.status}`);
          const seg = absolutize(vt, v.url || vurl).split("\n").filter((l) => l && !l.startsWith("#")).pop();
          const sg = await fetch(seg, { headers: { "User-Agent": UA } }); rep.push(`segment ${sg.status} ${sg.headers.get("content-length")}`);
        } catch (e) { rep.push("error " + e.message); }
        return new Response(rep.join("\n") + "\n", { headers: { ...H, "content-type": "text/plain; charset=utf-8" } });
      }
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
    if (isSamsung(src)) return liveMedia(src, maxH);

    let resp;
    try {
      resp = await fetch(src, { headers: { "User-Agent": UA }, redirect: "follow" });
    } catch (e) {
      return Response.redirect(src, 302); // джерело недоступне з воркера — нехай плеєр пробує сам
    }
    if (!resp.ok) return Response.redirect(src, 302);

    const finalUrl = resp.url || src;
    const text = await resp.text();
    const out = text.includes("#EXT-X-STREAM-INF") ? bestQuality(text, finalUrl, maxH) : null;

    if (!out) {
      // Не master-плейлист: віддаємо як є, але з абсолютними шляхами
      return new Response(absolutize(text, finalUrl), {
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
