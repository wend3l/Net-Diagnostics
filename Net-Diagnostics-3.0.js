// Variables used by Scriptable.
// These must be at the very top of the file. Do not edit.
// icon-color: orange; icon-glyph: sf:wand.and.stars;
/**
 * Net Diagnostics 3.0 — Kit de Diagnóstico de Red + Generador DNS (.mobileconfig) — Scriptable 1.8+
 * ---------------------------------------------------------------------------
 * Herramienta completa de red para iOS (App WebView + Widget):
 * - IP Pública, ISP, ASN, ciudad/región, zona horaria y detección IPv4/IPv6.
 * - Consultas DNS-over-HTTPS (DoH) vía Cloudflare 1.1.1.1 (respaldo Google 8.8.8.8):
 *   A, AAAA, MX, TXT, NS, CNAME, SOA o consulta simultánea (ALL).
 * - Latencia HTTP/HTTPS (5 muestras): Min / Promedio / Máx / Jitter, gráfica en vivo
 *   e inspector de cabeceras HTTP y seguridad (HSTS, Server, CDN, Cache, Redirects).
 * - Consultas RDAP / WHOIS para dominios e IPs (registrador, fechas, estados y nameservers).
 * - NUEVO: Pestaña "🛡️ Perfil DNS" — Probador de velocidad DNS en vivo + Generador de
 *   perfiles oficiales de Apple (.mobileconfig) con DNS cifrado (DoH / DoT) para configurar
 *   DNS en redes compatibles (Wi-Fi y 5G/LTE), con exclusión opcional de redes Wi-Fi.
 * - Hosts fijados (favoritos) + historial sincronizado en iCloud (net_diagnostics_state.json).
 * - Widget para la pantalla de inicio (Small / Medium) con IP pública y estado en vivo.
 *
 * Nota iOS: Todas las peticiones usan la API nativa `Request` de Scriptable (sin bloqueos CORS).
 */

const STATE_FILE = "net_diagnostics_state.json";
const PROFILES_DIR = "DNS_Profiles";

const DEFAULT_STATE = {
  pinned: [
    { label: "Cloudflare", host: "cloudflare.com" },
    { label: "Google", host: "google.com" },
    { label: "GitHub", host: "github.com" },
    { label: "Apple", host: "apple.com" }
  ],
  history: [],
  lastIpInfo: null,
  lastUpdated: null
};

const DNS_TYPES = {
  1: "A",
  2: "NS",
  5: "CNAME",
  6: "SOA",
  15: "MX",
  16: "TXT",
  28: "AAAA"
};

const DNS_PRESETS = [
  {
    id: "cloudflare",
    name: "Cloudflare (1.1.1.1)",
    desc: "Resolvedor público sin filtro de contenido",
    doh: "https://cloudflare-dns.com/dns-query",
    dot: "one.one.one.one",
    ips: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
    benchUrl: "https://cloudflare-dns.com/dns-query?name=apple.com&type=A",
    benchAccept: "application/dns-json"
  },
  {
    id: "cloudflare_sec",
    name: "Cloudflare Seguridad",
    desc: "Bloquea malware y sitios de phishing",
    doh: "https://security.cloudflare-dns.com/dns-query",
    dot: "security.cloudflare-dns.com",
    ips: ["1.1.1.2", "1.0.0.2", "2606:4700:4700::1112", "2606:4700:4700::1002"],
    benchUrl: "https://security.cloudflare-dns.com/dns-query?name=apple.com&type=A",
    benchAccept: "application/dns-json"
  },
  {
    id: "adguard",
    name: "AdGuard DNS (Bloqueo Ads)",
    desc: "Filtra dominios de anuncios y rastreadores",
    doh: "https://dns.adguard-dns.com/dns-query",
    dot: "dns.adguard-dns.com",
    ips: ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"],
    benchUrl: "https://dns.adguard-dns.com/resolve?name=apple.com&type=A",
    benchAccept: "application/json"
  },
  {
    id: "quad9",
    name: "Quad9 (Seguridad)",
    desc: "Resolvedor con bloqueo de dominios maliciosos",
    doh: "https://dns.quad9.net/dns-query",
    dot: "dns.quad9.net",
    ips: ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
    benchUrl: "https://dns.quad9.net/dns-query",
    benchAccept: "application/dns-json"
  },
  {
    id: "google",
    name: "Google Public DNS (8.8.8.8)",
    desc: "Alta disponibilidad y estabilidad global",
    doh: "https://dns.google/dns-query",
    dot: "dns.google",
    ips: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
    benchUrl: "https://dns.google/resolve?name=apple.com&type=A",
    benchAccept: "application/json"
  },
  {
    id: "nextdns",
    name: "NextDNS (Tu ID personal)",
    desc: "DNS personalizable con filtros y analíticas",
    doh: "https://dns.nextdns.io/TU_ID",
    dot: "TU_ID.dns.nextdns.io",
    ips: ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"],
    needsId: true
  },
  {
    id: "custom",
    name: "Personalizado (DoH / DoT)",
    desc: "Usa tu propio servidor DNS cifrado",
    doh: "https://tu-servidor-dns.com/dns-query",
    dot: "dns.tu-servidor.com",
    ips: [],
    isCustom: true
  }
];

// ============================================================================
// 1. PERSISTENCIA EN iCLOUD / LOCAL
// ============================================================================
function getFM() {
  try {
    return FileManager.iCloud();
  } catch (_) {
    return FileManager.local();
  }
}

function getStatePath(fm) {
  return fm.joinPath(fm.documentsDirectory(), STATE_FILE);
}

async function loadState() {
  const fm = getFM();
  const path = getStatePath(fm);
  try {
    if (fm.fileExists(path)) {
      if (fm.isFileStoredIniCloud && fm.isFileStoredIniCloud(path)) {
        await fm.downloadFileFromiCloud(path);
      }
      const raw = fm.readString(path);
      const parsed = JSON.parse(raw);
      return {
        pinned: Array.isArray(parsed.pinned) ? parsed.pinned.filter(p => p && typeof p.host === "string") : DEFAULT_STATE.pinned,
        history: Array.isArray(parsed.history) ? parsed.history.slice(0, 30) : [],
        lastIpInfo: parsed.lastIpInfo || null,
        lastUpdated: parsed.lastUpdated || null
      };
    }
  } catch (_) {}
  return JSON.parse(JSON.stringify(DEFAULT_STATE));
}

function saveState(state) {
  try {
    const fm = getFM();
    const path = getStatePath(fm);
    fm.writeString(path, JSON.stringify(state, null, 2));
  } catch (err) { console.log("No se pudo guardar el estado: " + err); }
}

function addHistory(state, type, target, summary) {
  const item = {
    id: Date.now().toString(36) + Math.random().toString(36).slice(2, 5),
    ts: new Date().toISOString(),
    type,
    target,
    summary
  };
  state.history = [item, ...(state.history || [])].slice(0, 30);
  saveState(state);
}

// ============================================================================
// 2. UTILIDADES DE RED NATIVAS (SIN CORS)
// ============================================================================
function cleanHost(input) {
  let s = String(input || "").trim();
  s = s.replace(/^https?:\/\//i, "");
  s = s.split("/")[0].split("?")[0].split("#")[0];
  return s.trim();
}

function normalizeUrl(input) {
  let s = String(input || "").trim();
  if (!s) return "";
  if (!/^https?:\/\//i.test(s)) s = "https://" + s;
  return s;
}

function isIP(str) {
  const v4 = /^(\d{1,3}\.){3}\d{1,3}$/;
  const v6 = /^[0-9a-fA-F:]+$/;
  return v4.test(str) || (str.includes(":") && v6.test(str));
}

async function fetchJsonNative(url, headers = {}, timeout = 8) {
  const req = new Request(url);
  req.method = "GET";
  req.timeoutInterval = timeout;
  req.headers = headers;
  const data = await req.loadJSON();
  return { data, response: req.response || {} };
}

// --- A. IP Pública, ISP, ASN y Geolocalización ---
async function fetchPublicIpInfo() {
  const t0 = Date.now();
  try {
    const { data } = await fetchJsonNative("https://ipwho.is/", { "User-Agent": "NetDiagKit/1.2" }, 8);
    if (data && data.success !== false && data.ip) {
      return {
        ok: true,
        source: "ipwho.is",
        latencyMs: Date.now() - t0,
        ip: data.ip,
        type: data.type || (data.ip.includes(":") ? "IPv6" : "IPv4"),
        city: data.city || "—",
        region: data.region || "",
        country: data.country || "—",
        countryCode: data.country_code || "",
        flag: (data.flag && data.flag.emoji) ? data.flag.emoji : "🌐",
        isp: (data.connection && data.connection.isp) || "—",
        org: (data.connection && data.connection.org) || "",
        asn: (data.connection && data.connection.asn) ? `AS${data.connection.asn}` : "—",
        domain: (data.connection && data.connection.domain) || "",
        timezone: (data.timezone && data.timezone.id) || "—",
        utcOffset: (data.timezone && data.timezone.utc) || ""
      };
    }
  } catch (_) {}

  try {
    const { data } = await fetchJsonNative("https://ipapi.co/json/", { "User-Agent": "NetDiagKit/1.2" }, 8);
    if (data && data.ip && !data.error) {
      return {
        ok: true,
        source: "ipapi.co",
        latencyMs: Date.now() - t0,
        ip: data.ip,
        type: data.version || (data.ip.includes(":") ? "IPv6" : "IPv4"),
        city: data.city || "—",
        region: data.region || "",
        country: data.country_name || "—",
        countryCode: data.country_code || "",
        flag: "🌐",
        isp: data.org || "—",
        org: data.org || "",
        asn: data.asn || "—",
        domain: "",
        timezone: data.timezone || "—",
        utcOffset: data.utc_offset || ""
      };
    }
  } catch (_) {}

  try {
    const { data } = await fetchJsonNative("https://api.ipify.org?format=json", {}, 6);
    if (data && data.ip) {
      return {
        ok: true,
        source: "ipify.org",
        latencyMs: Date.now() - t0,
        ip: data.ip,
        type: data.ip.includes(":") ? "IPv6" : "IPv4",
        city: "—",
        region: "",
        country: "—",
        countryCode: "",
        flag: "🌐",
        isp: "No disponible (modo respaldo)",
        org: "",
        asn: "—",
        domain: "",
        timezone: "—",
        utcOffset: ""
      };
    }
  } catch (_) {
    return { ok: false, error: "Sin conexión o los servidores de IP no respondieron." };
  }
  return { ok: false, error: "No se pudo obtener la IP pública." };
}

// --- B. DNS-over-HTTPS (Cloudflare 1.1.1.1 + Respaldo Google 8.8.8.8) ---
async function querySingleDoH(domain, recordType) {
  const encName = encodeURIComponent(domain);
  const encType = encodeURIComponent(recordType);
  const providers = [
    {
      name: "Cloudflare 1.1.1.1",
      url: `https://cloudflare-dns.com/dns-query?name=${encName}&type=${encType}`,
      headers: { Accept: "application/dns-json" }
    },
    {
      name: "Google 8.8.8.8",
      url: `https://dns.google/resolve?name=${encName}&type=${encType}`,
      headers: { Accept: "application/json" }
    }
  ];

  for (const p of providers) {
    try {
      const t0 = Date.now();
      const { data, response } = await fetchJsonNative(p.url, p.headers, 7);
      if (!data || !Number.isInteger(data.Status) || (response.statusCode && response.statusCode >= 400)) continue;
      const ms = Date.now() - t0;
      const answers = Array.isArray(data.Answer) ? data.Answer : [];
      const authority = Array.isArray(data.Authority) ? data.Authority : [];
      return {
        ok: data.Status === 0 || data.Status === 3,
        error: data.Status === 0 || data.Status === 3 ? "" : "DNS devolvió código " + data.Status,
        provider: p.name,
        latencyMs: ms,
        status: data.Status,
        ad: Boolean(data.AD),
        records: answers.map(a => ({
          name: a.name,
          type: DNS_TYPES[a.type] || String(a.type),
          ttl: a.TTL,
          data: a.data
        })),
        authority: authority.slice(0, 3).map(a => ({
          name: a.name,
          type: DNS_TYPES[a.type] || String(a.type),
          ttl: a.TTL,
          data: a.data
        }))
      };
    } catch (_) {}
  }
  return { ok: false, error: `Error consultando DNS (${recordType}) para ${domain}.`, records: [] };
}

async function runDnsLookup(rawTarget, recordType) {
  const domain = cleanHost(rawTarget);
  if (!domain) return { ok: false, error: "Ingresa un dominio válido (ej. cloudflare.com)." };

  if (recordType === "ALL") {
    const types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"];
    const results = await Promise.all(types.map(t => querySingleDoH(domain, t)));
    const good = results.filter(r => r.ok);
    const records = good.flatMap(r => r.records);
    const unique = records.filter((r,i) => records.findIndex(x => x.name === r.name && x.type === r.type && x.data === r.data) === i);
    return { ok: good.length > 0, domain, recordType: "ALL", provider: [...new Set(good.map(r=>r.provider))].join(" / "),
      latencyMs: good.length ? Math.max(...good.map(r=>r.latencyMs)) : 0,
      dnssec: good.length === results.length && good.every(r=>r.ad), records: unique,
      outcomes: types.map((type,i)=>({type,ok:results[i].ok,status:results[i].status,provider:results[i].provider||"—",ad:!!results[i].ad})),
      error: good.length ? "" : "Ningún resolvedor respondió correctamente." };

  } else {
    const r = await querySingleDoH(domain, recordType);
    return {
      ...r,
      domain,
      recordType,
      dnssec: Boolean(r.ad)
    };
  }
}

// --- C. Latencia HTTP (5 muestras + Jitter) e Inspector de Cabeceras ---
async function singleHttpProbe(url, method = "HEAD") {
  const t0 = Date.now();
  try {
    const req = new Request(url);
    req.method = method;
    req.timeoutInterval = 8;
    req.headers = {
      "Cache-Control": "no-cache",
      "User-Agent": "NetDiagKit/1.2"
    };
    await req.loadString();
    const ms = Date.now() - t0;
    const resp = req.response || {};
    return {
      ok: true,
      ms,
      statusCode: resp.statusCode || 0,
      finalUrl: resp.url || url,
      headers: resp.headers || {}
    };
  } catch (err) {
    return {
      ok: false,
      ms: Date.now() - t0,
      statusCode: 0,
      error: String(err && err.message ? err.message : err)
    };
  }
}

function computeLatencyStats(samples) {
  const okSamples = samples.filter(s => s.ok).map(s => s.ms);
  if (!okSamples.length) {
    return { min: 0, avg: 0, max: 0, jitter: 0, lossPct: 100 };
  }
  const min = Math.min(...okSamples);
  const max = Math.max(...okSamples);
  const avg = Math.round(okSamples.reduce((a, b) => a + b, 0) / okSamples.length);
  let jitterSum = 0;
  for (let i = 1; i < okSamples.length; i++) {
    jitterSum += Math.abs(okSamples[i] - okSamples[i - 1]);
  }
  const jitter = okSamples.length > 1 ? Math.round(jitterSum / (okSamples.length - 1)) : 0;
  const lossPct = Math.round(((samples.length - okSamples.length) / samples.length) * 100);
  return { min, avg, max, jitter, lossPct };
}

async function runHttpPing(rawTarget, count = 5) {
  const url = normalizeUrl(rawTarget);
  if (!url) return { ok: false, error: "Ingresa una URL o dominio válido." };

  const samples = [];
  let first = await singleHttpProbe(url, "HEAD");
  let useMethod = "HEAD";
  if (first.ok && (first.statusCode === 405 || first.statusCode === 501)) { useMethod = "GET"; first = await singleHttpProbe(url, useMethod); }
  samples.push({ idx: 1, ok: first.ok, ms: first.ms, statusCode: first.statusCode, error: first.error || "" });

  for (let i = 2; i <= count; i++) {
    let p = await singleHttpProbe(url, useMethod);

    samples.push({ idx: i, ok: p.ok, ms: p.ms, statusCode: p.statusCode, error: p.error || "" });
  }

  const stats = computeLatencyStats(samples);
  const hdrs = first.headers || {};
  const lowerHdrs = {};
  Object.keys(hdrs).forEach(k => {
    lowerHdrs[k.toLowerCase()] = hdrs[k];
  });

  const security = {
    https: String(first.finalUrl || url).startsWith("https://"),
    hsts: Boolean(lowerHdrs["strict-transport-security"]),
    csp: Boolean(lowerHdrs["content-security-policy"]),
    xFrame: Boolean(lowerHdrs["x-frame-options"]),
    server: lowerHdrs["server"] || "Oculto / No declarado",
    cdn: lowerHdrs["cf-ray"] ? "Cloudflare" :
         lowerHdrs["x-amz-cf-id"] ? "AWS CloudFront" :
         lowerHdrs["x-served-by"] && String(lowerHdrs["x-served-by"]).includes("cache") ? "Fastly" :
         lowerHdrs["x-vercel-id"] ? "Vercel Edge" :
         lowerHdrs["via"] || "Directo / No detectado",
    contentType: lowerHdrs["content-type"] || "—"
  };

  return {
    ok: stats.lossPct < 100,
    url,
    finalUrl: first.finalUrl || url,
    statusCode: first.statusCode || 0,
    samples,
    method: useMethod,
    stats,
    security,
    headers: hdrs,
    error: stats.lossPct === 100 ? (first.error || "Sin respuesta del servidor.") : ""
  };
}

// --- D. RDAP / WHOIS (Dominios e IPs) ---
function parseRdapData(data, query, isIpQuery) {
  const events = {};
  if (Array.isArray(data.events)) {
    for (const ev of data.events) {
      if (ev.eventAction && ev.eventDate) {
        events[ev.eventAction] = String(ev.eventDate).slice(0, 10);
      }
    }
  }

  let registrar = "—";
  if (Array.isArray(data.entities)) {
    for (const ent of data.entities) {
      const roles = Array.isArray(ent.roles) ? ent.roles : [];
      if (roles.includes("registrar") || roles.includes("registrant") || roles.includes("abuse")) {
        if (ent.vcardArray && Array.isArray(ent.vcardArray[1])) {
          const fn = ent.vcardArray[1].find(v => v[0] === "fn");
          if (fn && fn[3]) {
            if (roles.includes("registrar")) {
              registrar = fn[3];
              break;
            }
            if (registrar === "—") registrar = fn[3];
          }
        }
        if (registrar === "—" && ent.handle) registrar = ent.handle;
      }
    }
  }

  const nameservers = Array.isArray(data.nameservers)
    ? data.nameservers.map(ns => ns.ldhName || ns.unicodeName).filter(Boolean)
    : [];

  const statuses = Array.isArray(data.status) ? data.status : [];

  return {
    ok: true,
    query,
    kind: isIpQuery ? "IP" : "Dominio",
    name: data.ldhName || data.name || data.handle || query,
    handle: data.handle || "—",
    registrar,
    country: data.country || "—",
    cidr: data.startAddress && data.endAddress ? `${data.startAddress} - ${data.endAddress}` : "—",
    created: events["registration"] || "—",
    updated: events["last changed"] || events["last update of RDAP database"] || "—",
    expires: events["expiration"] || "—",
    dnssec: Boolean(data.secureDNS && data.secureDNS.delegationSigned),
    statuses,
    nameservers
  };
}

async function runRdapLookup(rawTarget) {
  const target = cleanHost(rawTarget);
  if (!target) return { ok: false, error: "Ingresa un dominio o IP (ej. subaru.com o 1.1.1.1)." };
  const ipMode = isIP(target);
  const url = ipMode
    ? `https://rdap.org/ip/${encodeURIComponent(target)}`
    : `https://rdap.org/domain/${encodeURIComponent(target)}`;

  try {
    const t0 = Date.now();
    const { data, response } = await fetchJsonNative(url, { Accept: "application/rdap+json, application/json" }, 9);
    if (response.statusCode && response.statusCode >= 400) {
      return { ok: false, error: `RDAP devolvió HTTP ${response.statusCode} para "${target}".` };
    }
    const parsed = parseRdapData(data, target, ipMode);
    parsed.latencyMs = Date.now() - t0;
    return parsed;
  } catch (_) {
    return { ok: false, error: `No se encontraron datos RDAP/WHOIS para "${target}".` };
  }
}

// --- E. Ping rápido para Hosts Fijados / Widget ---
async function pingPinnedHosts(pinnedList) {
  const list = (pinnedList || []).slice(0, 30);
  return await Promise.all(
    list.map(async item => {
      const p = await singleHttpProbe(normalizeUrl(item.host), "HEAD");
      return {
        label: item.label || item.host,
        host: item.host,
        ok: p.ok && p.statusCode > 0 && p.statusCode < 500,
        statusCode: p.statusCode,
        ms: p.ms
      };
    })
  );
}

// ============================================================================
// 2B. PROBADOR DE VELOCIDAD DNS + GENERADOR .MOBILECONFIG (iOS 14+)
// ============================================================================
function makeUUID() {
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, c => {
    const r = (Math.random() * 16) | 0;
    const v = c === "x" ? r : (r & 0x3) | 0x8;
    return v.toString(16).toUpperCase();
  });
}

function xmlEsc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function buildMobileConfigXml(cfg) {
  const profileName = String(cfg.profileName || "Mi DNS Cifrado").trim();
  const protocol = cfg.protocol === "TLS" ? "TLS" : "HTTPS";
  const serverUrl = String(cfg.serverUrl || "").trim();
  const serverName = String(cfg.serverName || "").trim();
  const ips = (Array.isArray(cfg.ips) ? cfg.ips : [])
    .map(s => String(s).trim())
    .filter(Boolean);
  const scope = cfg.scope || "all"; // "all" | "wifi" | "cellular"
  const excludedSsids = (Array.isArray(cfg.excludedSsids) ? cfg.excludedSsids : [])
    .map(s => String(s).trim())
    .filter(Boolean);

  if (protocol === "HTTPS" && (!/^https:\/\/[^\s/]+/i.test(serverUrl) || /TU_ID|tu-servidor/i.test(serverUrl))) throw new Error("Introduce una URL HTTPS de un servidor DNS real.");
  if (protocol === "TLS" && (!/^[a-z0-9.-]+$/i.test(serverName) || /TU_ID|tu-servidor/i.test(serverName))) throw new Error("Introduce un nombre DoT válido.");
  if (ips.some(ip => !isIP(ip) || (ip.includes(".") && ip.split(".").some(n => +n > 255)))) throw new Error("Revisa las direcciones IP del servidor.");
  const outerUuid = makeUUID();
  const innerUuid = makeUUID();
  const slug = profileName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "custom-dns";
  const baseId = `com.netdiagkit.dns.${slug}.${Date.now().toString(36)}`;

  let dnsDict = `        <key>DNSProtocol</key>\n        <string>${protocol}</string>\n`;
  if (protocol === "HTTPS") {
    dnsDict += `        <key>ServerURL</key>\n        <string>${xmlEsc(serverUrl)}</string>\n`;
  } else {
    dnsDict += `        <key>ServerName</key>\n        <string>${xmlEsc(serverName)}</string>\n`;
  }
  if (ips.length) {
    dnsDict += `        <key>ServerAddresses</key>\n        <array>\n` +
      ips.map(ip => `          <string>${xmlEsc(ip)}</string>`).join("\n") +
      `\n        </array>\n`;
  }

  let onDemandXml = "";
  const rules = [];
  if (excludedSsids.length) {
    rules.push(
      `        <dict>\n` +
      `          <key>Action</key>\n          <string>Disconnect</string>\n` +
      `          <key>InterfaceTypeMatch</key>\n          <string>WiFi</string>\n` +
      `          <key>SSIDMatch</key>\n          <array>\n` +
      excludedSsids.map(s => `            <string>${xmlEsc(s)}</string>`).join("\n") +
      `\n          </array>\n` +
      `        </dict>`
    );
  }
  if (scope === "wifi") {
    rules.push(
      `        <dict>\n          <key>Action</key>\n          <string>Connect</string>\n          <key>InterfaceTypeMatch</key>\n          <string>WiFi</string>\n        </dict>`,
      `        <dict>\n          <key>Action</key>\n          <string>Disconnect</string>\n        </dict>`
    );
  } else if (scope === "cellular") {
    rules.push(
      `        <dict>\n          <key>Action</key>\n          <string>Connect</string>\n          <key>InterfaceTypeMatch</key>\n          <string>Cellular</string>\n        </dict>`,
      `        <dict>\n          <key>Action</key>\n          <string>Disconnect</string>\n        </dict>`
    );
  } else if (excludedSsids.length) {
    rules.push(
      `        <dict>\n          <key>Action</key>\n          <string>Connect</string>\n        </dict>`
    );
  }

  if (rules.length) {
    onDemandXml = `      <key>OnDemandRules</key>\n      <array>\n${rules.join("\n")}\n      </array>\n`;
  }

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
${dnsDict.trimEnd()}
      </dict>
${onDemandXml}      <key>PayloadDescription</key>
      <string>Configura ${xmlEsc(profileName)} usando DNS cifrado (${protocol})</string>
      <key>PayloadDisplayName</key>
      <string>${xmlEsc(profileName)}</string>
      <key>PayloadIdentifier</key>
      <string>${xmlEsc(baseId)}.settings</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>${innerUuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Perfil de DNS cifrado (${protocol}) generado con Net Diagnostics Kit para iOS.</string>
  <key>PayloadDisplayName</key>
  <string>${xmlEsc(profileName)}</string>
  <key>PayloadIdentifier</key>
  <string>${xmlEsc(baseId)}</string>
  <key>PayloadOrganization</key>
  <string>Net Diagnostics Kit</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>${outerUuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`;
  return { xml, filename: `${slug}.mobileconfig` };
}

async function runDnsBenchmark() {
  const targets = DNS_PRESETS.filter(p => p.benchUrl);
  const results = await Promise.all(targets.map(async p => {
    const times = [];
    for (let i = 0; i < 3; i++) {
      const t0 = Date.now();
      try {
        const req = new Request(p.doh);
        req.method = "POST";
        req.timeoutInterval = 6;
        req.headers = { Accept: "application/dns-message", "Content-Type": "application/dns-message", "Cache-Control": "no-cache" };
        req.body = Data.fromBytes([0,0,1,0,0,1,0,0,0,0,0,0,5,97,112,112,108,101,3,99,111,109,0,0,1,0,1]);
        const bytes = (await req.load()).getBytes();
        const code = (req.response || {}).statusCode;
        if (code === 200 && bytes.length >= 12 && bytes[0] === 0 && bytes[1] === 0 && (bytes[2] & 128) && !(bytes[2] & 2) && (bytes[3] & 15) === 0 && (bytes[6] * 256 + bytes[7]) > 0) times.push(Date.now() - t0);
      } catch (_) {}
    }
    return { id:p.id, name:p.name, ok:times.length>0, bestMs:times.length?Math.min(...times):null, avgMs:times.length?Math.round(times.reduce((a,b)=>a+b,0)/times.length):null, successful:times.length };
  }));
  results.sort((a,b)=>(b.successful-a.successful)||((a.avgMs??Infinity)-(b.avgMs??Infinity)));
  return {ok:results.some(r=>r.ok),results};
}

function saveMobileConfigFile(xml, filename) {
  const fm = getFM();
  const dir = fm.joinPath(fm.documentsDirectory(), PROFILES_DIR);
  if (!fm.fileExists(dir)) {
    fm.createDirectory(dir, true);
  }
  const fullPath = fm.joinPath(dir, filename);
  fm.writeString(fullPath, xml);
  const isCloud = (() => {
    try { return fm.isFileStoredIniCloud(fullPath); } catch (_) { return false; }
  })();
  return {
    fullPath,
    filename,
    locationLabel: `${isCloud ? "iCloud Drive" : "En mi iPhone"} → Scriptable → ${PROFILES_DIR} → ${filename}`
  };
}

// ============================================================================
// 3. WIDGET DE PANTALLA DE INICIO (SMALL / MEDIUM)
// ============================================================================
async function buildWidget(state) {
  const w = new ListWidget();
  const grad = new LinearGradient();
  grad.locations = [0, 1];
  grad.colors = [new Color("#070B12"), new Color("#0E1726")];
  w.backgroundGradient = grad;
  w.setPadding(12, 14, 12, 14);

  const ipInfo = await fetchPublicIpInfo();
  const topHosts = await pingPinnedHosts(state.pinned.slice(0, 3));

  if (ipInfo.ok) {
    state.lastIpInfo = ipInfo;
    state.lastUpdated = new Date().toISOString();
    saveState(state);
  }

  const topRow = w.addStack();
  topRow.centerAlignContent();
  const title = topRow.addText("NET DIAGNOSTICS");
  title.font = Font.boldMonospacedSystemFont(10);
  title.textColor = new Color("#22D3EE");

  topRow.addSpacer();
  const now = new Date();
  const ts = topRow.addText(now.toTimeString().slice(0, 5));
  ts.font = Font.monospacedSystemFont(10);
  ts.textColor = new Color("#64748B");

  w.addSpacer(6);

  const ipVal = ipInfo.ok ? ipInfo.ip : (state.lastIpInfo ? state.lastIpInfo.ip : (state.prefs?.language==='en'?'Offline':'Sin conexión'));
  const ipText = w.addText(ipVal);
  ipText.font = Font.boldMonospacedSystemFont(16);
  ipText.textColor = new Color("#F8FAFC");
  ipText.minimumScaleFactor = 0.7;
  ipText.lineLimit = 1;

  const subInfo = ipInfo.ok
    ? `${ipInfo.flag} ${ipInfo.city}, ${ipInfo.countryCode} • ${ipInfo.asn}`
    : (state.prefs?.language==='en'?'Offline / cached':'Modo offline / caché');
  const subText = w.addText(subInfo);
  subText.font = Font.systemFont(11);
  subText.textColor = new Color("#94A3B8");
  subText.lineLimit = 1;

  w.addSpacer(8);

  for (const h of topHosts) {
    const row = w.addStack();
    row.centerAlignContent();

    const dotColor = !h.ok ? "#F43F5E" : (h.ms < 180 ? "#10B981" : "#F59E0B");
    const dot = row.addText("● ");
    dot.font = Font.systemFont(10);
    dot.textColor = new Color(dotColor);

    const name = row.addText(h.label);
    name.font = Font.mediumSystemFont(11);
    name.textColor = new Color("#E2E8F0");
    name.lineLimit = 1;

    row.addSpacer();

    const lat = row.addText(h.ok ? `${h.ms} ms` : "ERR");
    lat.font = Font.boldMonospacedSystemFont(11);
    lat.textColor = new Color(dotColor);

    w.addSpacer(3);
  }

  return w;
}

// ============================================================================
// 4. INTERFAZ WEBVIEW (NOC / CYBER TERMINAL DARK MODE)
// ============================================================================

const PREF_DEFAULT={language:'en',theme:'system',accent:'#007aff',advanced:false,samples:5,speedMB:2,auto:false};
function prefs(p){p=p&&typeof p==='object'?p:{};return {language:p.language==='es'?'es':'en',theme:['system','light','dark'].includes(p.theme)?p.theme:'system',accent:['#007aff','#34c759','#af52de','#ff9500','#ff2d55','#00a5b5'].includes(p.accent)?p.accent:'#007aff',advanced:!!p.advanced,samples:[3,5,10].includes(+p.samples)?+p.samples:5,speedMB:[1,2,5].includes(+p.speedMB)?+p.speedMB:2,auto:!!p.auto};}
async function loadExtended(){const s=await loadState();const fm=getFM(),path=getStatePath(fm);let raw={};try{if(fm.fileExists(path))raw=JSON.parse(fm.readString(path))||{};}catch(_){};s.prefs=prefs(raw.prefs||{language:'es'});s.metrics=Array.isArray(raw.metrics)?raw.metrics.filter(x=>x&&x.ts&&x.type).slice(0,200):[];s.lastPrivacy=raw.lastPrivacy||null;return s;}
function metric(s,type,values){s.metrics=[{type,ts:new Date().toISOString(),...values},...s.metrics].slice(0,200);saveState(s);}
async function ipFamily(url,family){try{const {data,response}=await fetchJsonNative(url,{},6);if(data&&typeof data.ip==='string'&&(!response.statusCode||response.statusCode===200)&&isIP(data.ip)&&(data.ip.includes(':')===(family===6)))return {ok:true,ip:data.ip};}catch(_){}return {ok:false};}
async function privacy(s){const [v4,v6]=await Promise.all([ipFamily('https://api.ipify.org?format=json',4),ipFamily('https://api6.ipify.org?format=json',6)]);const old=s.lastPrivacy;const result={v4,v6,previous:old,changed:!!(old&&((v4.ok&&old.v4&&old.v4.ok&&v4.ip!==old.v4.ip)||(v6.ok&&old.v6&&old.v6.ok&&v6.ip!==old.v6.ip))),ts:new Date().toISOString()};s.lastPrivacy={v4,v6,ts:result.ts};metric(s,'privacy',{v4:v4.ip||null,v6:v6.ip||null,changed:result.changed});return result;}
async function diagnostics(s){const [ip,dns,http,priv]=await Promise.all([fetchPublicIpInfo(),runDnsLookup('example.com','A'),runHttpPing('https://example.com',3),privacy(s)]);if(ip.ok){s.lastIpInfo=ip;s.lastUpdated=new Date().toISOString();}metric(s,'diagnostics',{target:'example.com',avg:http.ok?http.stats.avg:null,dns:dns.ok?dns.latencyMs:null,failed:http.stats?http.stats.lossPct:null});return {ip,dns,http,priv};}
async function speed(s,p){const mb=s.prefs.speedMB,n=mb*1000000,up=Math.min(n,2000000),token=String(p.token||'').trim();const headers={'Cache-Control':'no-cache','Accept-Encoding':'identity'};if(token)headers.Authorization='Bearer '+token;async function transfer(upload){const size=upload?up:n;try{const r=new Request('https://speed.cloudflare.com/'+(upload?'__up':'__down')+'?bytes='+size+'&r='+Date.now());r.method=upload?'POST':'GET';r.timeoutInterval=25;r.headers={...headers,...(upload?{'Content-Type':'application/octet-stream'}:{})};if(upload)r.body=Data.fromBytes(new Array(size).fill(0));const t=Date.now(),data=await r.load(),ms=Math.max(1,Date.now()-t),status=(r.response||{}).statusCode;if(status!==200)return {ok:false,status};const actual=upload?size:data.getBytes().length;if(actual!==size)return {ok:false,status,short:true};return {ok:true,mbps:Math.round(actual*8/ms/100)/10,ms,bytes:actual};}catch(_){return {ok:false};}}const down=await transfer(false),upload=await transfer(true);metric(s,'speed',{down:down.ok?down.mbps:null,up:upload.ok?upload.mbps:null});return {down,upload};}
function profileFiles(){const fm=getFM(),dir=fm.joinPath(fm.documentsDirectory(),PROFILES_DIR);if(!fm.fileExists(dir))return [];return fm.listContents(dir).filter(n=>/^[a-zA-Z0-9_.-]+\.mobileconfig$/.test(n)).sort();}
function profilePath(name){if(!/^[a-zA-Z0-9_.-]+\.mobileconfig$/.test(name)||!profileFiles().includes(name))throw Error('Invalid profile');const fm=getFM();return fm.joinPath(fm.joinPath(fm.documentsDirectory(),PROFILES_DIR),name);}
async function dispatch(s,a,p){p=p||{};let d;switch(a){case 'prefs':s.prefs=prefs(p);saveState(s);return s.prefs;case 'ip':d=await fetchPublicIpInfo();if(d.ok){s.lastIpInfo=d;s.lastUpdated=new Date().toISOString();addHistory(s,'IP',d.ip,d.isp+' • '+d.asn);metric(s,'ip',{ip:d.ip});}return d;case 'pins':return await pingPinnedHosts(s.pinned);case 'addPin':{const h=cleanHost(p.host);if(!h||!/^([a-z0-9._:-]+)$/i.test(h))throw Error('Invalid host');if(!s.pinned.some(x=>x.host===h)&&s.pinned.length<30){s.pinned.push({host:h,label:h});saveState(s);}return await pingPinnedHosts(s.pinned);}case 'removePin':s.pinned=s.pinned.filter(x=>x.host!==p.host);saveState(s);return await pingPinnedHosts(s.pinned);case 'dns':d=await runDnsLookup(p.target,p.type);addHistory(s,'DNS '+p.type,p.target,d.ok?d.records.length+' records · '+d.latencyMs+' ms':'Error');metric(s,'dns',{target:p.target,avg:d.ok?d.latencyMs:null});return d;case 'http':d=await runHttpPing(p.target,s.prefs.samples);addHistory(s,'HTTP',p.target,d.ok?'HTTP '+d.statusCode+' · '+d.stats.avg+' ms':'Error');metric(s,'http',{target:p.target,avg:d.ok?d.stats.avg:null,failed:d.stats?d.stats.lossPct:null});return d;case 'rdap':d=await runRdapLookup(p.target);addHistory(s,'RDAP',p.target,d.ok?d.name:'Error');return d;case 'bench':d=await runDnsBenchmark();metric(s,'benchmark',{providers:d.results});return d;case 'diagnostics':return await diagnostics(s);case 'privacy':return await privacy(s);case 'speed':return await speed(s,p);case 'profiles':return profileFiles();case 'generate':{const v=buildMobileConfigXml(p);const out=saveMobileConfigFile(v.xml,v.filename);addHistory(s,'DNS profile',p.profileName,v.filename);return {...out,xml:v.xml,files:profileFiles()};}case 'exportProfile':{const path=profilePath(p.name);const fm=getFM();if(fm.isFileStoredIniCloud(path))await fm.downloadFileFromiCloud(path);await ShareSheet.present([path]);return true;}case 'deleteProfile':getFM().remove(profilePath(p.name));return profileFiles();case 'clear':s.history=[];s.metrics=[];saveState(s);return true;case 'copy':Pasteboard.copy(String(p.text||''));return true;case 'widget':{const w=await buildWidget(s);await w.presentMedium();return true;}case 'open':{const urls={speed:'https://speed.cloudflare.com/',dns:'https://www.dnsleaktest.com/',cf:'https://1.1.1.1/help',apple:'https://support.apple.com/en-us/102400'};if(urls[p.id])await Safari.openInApp(urls[p.id],false);return true;}default:throw Error('Unknown action');}}
async function main(){const s=await loadExtended();if(config.runsInWidget){Script.setWidget(await buildWidget(s));return;}const w=new WebView();let closed=false,chain=Promise.resolve();w.shouldAllowRequest=req=>{const url=req.url||'';if(!url.startsWith('netkit://req?d='))return true;chain=chain.then(async()=>{let q;try{q=JSON.parse(decodeURIComponent(url.slice('netkit://req?d='.length)));const data=await dispatch(s,q.action,q.payload);if(!closed)await w.evaluateJavaScript('window.receive('+safeJSON({id:q.id,action:q.action,data,state:s})+')',false);}catch(e){if(!closed)try{await w.evaluateJavaScript('window.receive('+safeJSON({id:q&&q.id,action:q&&q.action,error:String(e.message||e),state:s})+')',false);}catch(_){};}});return false;};await w.loadHTML(buildHtml(s));try{const ok=await w.evaluateJavaScript('Boolean(window.receive && document.getElementById("app"))',false);if(!ok)throw Error('Interface initialization failed');await w.present(false);}finally{closed=true;}}
function safeJSON(x){return JSON.stringify(x).replace(/</g,'\\u003c').replace(/\u2028/g,'\\u2028').replace(/\u2029/g,'\\u2029');}

const UI="<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\"><style>\n:root{color-scheme:light dark;--bg:#f2f2f7;--card:#fff;--fg:#17171b;--muted:#666670;--line:#dedee5;--accent:#007aff} @media(prefers-color-scheme:dark){:root{--bg:#101014;--card:#1d1d23;--fg:#f5f5fa;--muted:#aaaab5;--line:#34343c}} :root[data-theme=dark]{color-scheme:dark;--bg:#101014;--card:#1d1d23;--fg:#f5f5fa;--muted:#aaaab5;--line:#34343c}:root[data-theme=light]{color-scheme:light;--bg:#f2f2f7;--card:#fff;--fg:#17171b;--muted:#666670;--line:#dedee5}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px -apple-system,BlinkMacSystemFont,sans-serif}header{position:sticky;top:0;z-index:5;background:var(--bg);padding:12px 18px 8px;display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid var(--line)}header b{font-size:18px}main{max-width:720px;margin:auto;padding:18px 16px 105px}h1{font-size:34px;letter-spacing:-1.3px;margin:0 0 7px}h2{font-size:20px;margin:0 0 10px}h3{font-size:17px;margin:0 0 6px}p{margin:7px 0 12px;line-height:1.45}.muted,small{color:var(--muted);font-size:14px;line-height:1.45}.card{background:var(--card);border-radius:20px;padding:16px;margin:12px 0}.row{display:flex;align-items:center;justify-content:space-between;gap:10px;min-width:0}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:9px}.tile{background:var(--bg);padding:12px;border-radius:13px;overflow-wrap:anywhere}.value{font-size:23px;font-weight:700;letter-spacing:-.5px;overflow-wrap:anywhere}.hero{font-size:29px;font-weight:750;overflow-wrap:anywhere;letter-spacing:-.6px}.item{padding:12px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}.item:last-child{border:0}button,input,select,textarea{font:inherit}button{border:0;border-radius:12px;background:var(--bg);color:var(--accent);padding:11px 13px;font-weight:650;min-height:44px;cursor:pointer}button.primary{background:var(--accent);color:#fff;width:100%;margin:8px 0}button:disabled{opacity:.5}button.link{background:transparent;padding:5px 8px}input,select,textarea{width:100%;min-height:44px;border:1px solid var(--line);border-radius:12px;background:var(--bg);color:var(--fg);padding:10px;margin:5px 0 12px;font-size:16px}label{display:block;color:var(--muted);font-size:14px}details{margin-top:12px;border-top:1px solid var(--line);padding-top:12px}summary{color:var(--accent);cursor:pointer;font-weight:600}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}nav{position:fixed;bottom:0;left:0;right:0;display:flex;justify-content:space-around;background:var(--card);border-top:1px solid var(--line);padding:5px 3px calc(8px + env(safe-area-inset-bottom));z-index:9}nav button{background:transparent;color:var(--muted);font-size:11px;padding:6px 3px;flex:1}nav span{display:block;font-size:23px;line-height:1.3}nav button.active{color:var(--accent)}.good{color:#229a59}.warn{color:#df8b19}.bad{color:#ef5050}.bar{height:9px;border-radius:9px;background:var(--accent);min-width:2px;margin:5px 0}.chips{display:flex;gap:6px;flex-wrap:wrap}.chips button{font-size:13px}.notice{padding:12px;background:var(--bg);border-radius:12px;margin:10px 0}.status{font-size:13px;color:var(--muted);padding:0 18px}#toast{position:fixed;bottom:88px;left:16px;right:16px;background:var(--card);border:1px solid var(--line);padding:13px;border-radius:15px;z-index:20;display:none} .color{width:40px;height:40px;border-radius:50%;padding:0;min-height:40px}.tool{width:100%;text-align:left;background:var(--card);color:var(--fg);margin:6px 0;padding:16px;border-radius:18px}.tool strong{display:block;font-size:18px}.tool small{display:block;margin-top:4px}svg{width:100%;height:auto}a{color:var(--accent)}\n</style></head><body><header><b>◈ Net Diagnostics</b><button class=\"link\" onclick=\"go('settings')\" aria-label=\"Settings / Ajustes\">⚙</button></header><div id=\"status\" class=\"status\" role=\"status\"></div><main id=\"app\"></main><nav id=\"nav\"></nav><div id=\"toast\" role=\"alert\"></div><script>\nlet S=__STATE__,P=__PRESETS__,page='home',tool='dns',R={},busy=false,seq=0,pending=null,toastTimer;const $=id=>document.getElementById(id), T=(en,es)=>S.prefs.language==='es'?es:en, E=x=>String(x??'—').replace(/[&<>\"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','\"':'&quot;',\"'\":'&#39;'}[c])), L=(en,es)=>E(T(en,es));const B=(label,code,primary=false)=>'<button '+(primary?'class=\"primary\" ':'')+'onclick=\"'+E(code)+'\">'+E(label)+'</button>', field=(id,label,val='',type='text')=>'<label for=\"'+id+'\">'+E(label)+'</label><input id=\"'+id+'\" type=\"'+type+'\" value=\"'+E(val)+'\" autocapitalize=\"none\" autocorrect=\"off\">', select=(id,label,options,val)=>'<label for=\"'+id+'\">'+E(label)+'</label><select id=\"'+id+'\">'+options.map(([v,l])=>'<option value=\"'+E(v)+'\" '+(v==val?'selected':'')+'>'+E(l)+'</option>').join('')+'</select>', card=(title,html)=>'<section class=\"card\"><h2>'+E(title)+'</h2>'+html+'</section>', help=(en,es)=>'<details><summary>'+L('What does this mean?','¿Qué significa?')+'</summary><p class=\"muted\">'+L(en,es)+'</p></details>', raw=x=>'<details '+(S.prefs.advanced?'open':'')+'><summary>'+L('Advanced details','Detalles avanzados')+'</summary><pre>'+E(JSON.stringify(x,null,2))+'</pre></details>', tile=(k,v)=>'<div class=\"tile\"><small>'+E(k)+'</small><div class=\"value\">'+E(v)+'</div></div>', grid=(...xs)=>'<div class=\"grid\">'+xs.join('')+'</div>', item=(k,v)=>'<div class=\"item\"><small>'+E(k)+'</small><div>'+E(v)+'</div></div>', desc=(en,es)=>'<p class=\"muted\">'+L(en,es)+'</p>', value=id=>$(id)?.value||'', ms=n=>Number.isFinite(n)?n+' ms':'—', date=x=>x?new Date(x).toLocaleString(S.prefs.language):'—', flag=(ok)=>'<span class=\"'+(ok?'good':'warn')+'\">'+(ok?L('Responded','Respondió'):L('Not confirmed','No confirmado'))+'</span>';function notify(s){$('toast').textContent=s;$('toast').style.display='block';clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('toast').style.display='none',4500)}\nfunction send(action,payload={},after){if(busy){notify(T('A request is running.','Hay una solicitud en curso.'));return}busy=true;const id=++seq;pending={id,action,after};$('status').textContent=T('Working… You can keep browsing.','Procesando… Puedes seguir navegando.');window.location.href='netkit://req?d='+encodeURIComponent(JSON.stringify({id,action,payload}));}\nwindow.receive=m=>{if(!pending||m.id!==pending.id)return;const q=pending;pending=null;busy=false; $('status').textContent='';if(m.state)S=m.state;if(m.error){notify(T('Action failed. See details in the result.','La acción falló. Consulta los detalles.'));R[q.action]={failure:m.error};}else{R[q.action]=m.data;if(q.action==='addPin'||q.action==='removePin')R.pins=m.data;if(q.action==='generate'||q.action==='deleteProfile')R.profiles=q.action==='generate'?m.data.files:m.data;if(q.action==='clear')R={};if(q.action==='copy'||q.action==='exportProfile')notify(T('Done','Listo'));}if(q.after&&!m.error)q.after(m.data);render();};\nfunction go(p,t){page=p;if(t)tool=t;render();window.scrollTo(0,0)}function apply(){document.documentElement.lang=S.prefs.language;document.documentElement.dataset.theme=S.prefs.theme;document.documentElement.style.setProperty('--accent',S.prefs.accent)}function render(){apply();$('nav').innerHTML=[['home','⌂',T('Overview','Inicio')],['tools','⌘',T('Tools','Herramientas')],['history','◷',T('History','Historial')],['guide','ⓘ',T('Guide','Guía')],['settings','⚙',T('Settings','Ajustes')]].map(([p,i,l])=>'<button class=\"'+(page===p?'active':'')+'\" onclick=\"go(\\''+p+'\\')\"><span>'+i+'</span>'+E(l)+'</button>').join('');$('app').innerHTML=({home,tools,history,guide,settings}[page]||home)();}\nfunction heading(en,es,de,ds){return '<h1>'+L(en,es)+'</h1>'+desc(de,ds)}function fail(d){return d&&(d.failure||d.ok===false)?'<div class=\"notice warn\">'+L('The request did not complete successfully.','La solicitud no se completó correctamente.')+raw(d)+'</div>':''}function ipInfo(d){if(!d||!d.ok)return desc('No current public IP result.','No hay resultados actuales de IP pública.')+fail(d);return '<div class=\"hero\">'+E(d.ip)+'</div>'+desc('Public internet address, not your exact location.','Dirección pública de internet, no tu ubicación exacta.')+grid(tile(T('Provider','Proveedor'),d.isp),tile('ASN',d.asn),tile(T('IP version','Versión IP'),d.type),tile(T('Approximate region','Región aproximada'),[d.city,d.region,d.country].filter(Boolean).join(', ')))+raw(d)}\nfunction home(){let d=R.ip||S.lastIpInfo;let pins=R.pins||S.pinned.map(x=>({...x,pending:true}));return heading('Overview','Resumen','Understand your connection at a glance.','Entiende tu conexión de un vistazo.')+card(T('Network check','Diagnóstico de red'),desc('Test HTTPS, encrypted DNS and public IP connectivity in one pass.','Prueba HTTPS, DNS cifrado y conectividad IP pública en un solo paso.')+B(T('Run diagnostics','Iniciar diagnóstico'),\"send('diagnostics')\",true)+diagnosticResult(R.diagnostics))+card(T('Public IP','IP pública'),'<small>'+E(R.ip&&R.ip.ok?T('Live result','Resultado actual'):S.lastIpInfo?T('Saved result · ','Resultado guardado · ')+date(S.lastUpdated):T('Not tested','Sin probar'))+'</small>'+ipInfo(d)+B(T('Refresh IP','Actualizar IP'),\"send('ip')\"))+card(T('Pinned hosts','Favoritos'),pins.map(x=>'<div class=\"item row\"><div><strong>'+E(x.label||x.host)+'</strong><br><small>'+E(x.pending?T('Not tested','Sin probar'):x.statusCode?'HTTP '+x.statusCode+' · '+ms(x.ms):T('No response','Sin respuesta'))+'</small></div>'+B('×','removePin('+JSON.stringify(x.host)+')')+'</div>').join('')+field('pin',T('New host','Nuevo host'))+'<div class=\"row\">'+B(T('Add','Añadir'),\"send('addPin',{host:value('pin')})\")+B(T('Test hosts','Probar favoritos'),\"send('pins')\")+'</div>'+help('HTTP response time is not ICMP ping. A server may reject requests while still being reachable.','El tiempo HTTP no es ping ICMP. Un servidor puede rechazar solicitudes y seguir accesible.'));}function removePin(h){if(confirm(T('Remove this favorite?','¿Eliminar este favorito?')))send('removePin',{host:h})}\nfunction diagnosticResult(d){if(!d)return '';if(d.failure)return fail(d);return '<div class=\"item\">'+T('Public IP','IP pública')+' · '+flag(d.ip.ok)+'</div><div class=\"item\">DNS · '+flag(d.dns.ok&&d.dns.records.length>0)+'</div><div class=\"item\">HTTPS · '+flag(d.http.ok)+' '+E(d.http.statusCode||'')+' '+E(ms(d.http.ok?d.http.stats.avg:null))+'</div>'+privacyResult(d.priv)+desc('A failed check can mean an endpoint is blocked or unavailable, not that your internet is down.','Una prueba fallida puede indicar un servidor bloqueado o no disponible, no necesariamente falta de internet.');}\nconst toolDefs=[['dns','DNS lookup','Consulta DNS','Find addresses, mail and DNS records.','Busca direcciones, correo y registros DNS.'],['http','Website inspector','Inspector web','Response times, status, headers and HTTPS.','Tiempos de respuesta, estado, cabeceras y HTTPS.'],['speed','Speed test','Prueba de velocidad','Download and upload throughput.','Velocidad de descarga y subida.'],['privacy','Privacy check','Privacidad','Public IPv4, IPv6 and IP changes.','IPv4, IPv6 públicas y cambios de IP.'],['rdap','Domain & IP registration','Registro de dominio e IP','Public registration records.','Datos públicos de registro.'],['bench','DNS comparison','Comparar DNS','Compare encrypted resolver response times.','Compara tiempos de resolvedores cifrados.'],['profiles','DNS profiles','Perfiles DNS','Create, manage and share encrypted DNS profiles.','Crea, administra y comparte perfiles DNS cifrados.']];\nfunction tools(){const chosen=toolDefs.find(x=>x[0]===tool)||toolDefs[0];return heading('Tools','Herramientas','Choose a diagnostic.','Elige un diagnóstico.')+toolDefs.map(x=>'<button class=\"tool\" onclick=\"selectTool(\\''+x[0]+'\\')\"><strong>'+L(x[1],x[2])+(tool===x[0]?'  ·':'')+'</strong><small>'+L(x[3],x[4])+'</small></button>').join('')+'<div id=\"toolpanel\">'+card(T(chosen[1],chosen[2]),({dns:dnsPage,http:httpPage,speed:speedPage,privacy:privacyPage,rdap:rdapPage,bench:benchPage,profiles:profilesPage}[tool]||dnsPage)())+'</div>';}function selectTool(t){tool=t;render();$('toolpanel').scrollIntoView({block:'start'});if(t==='profiles'&&!R.profiles&&!busy)send('profiles')}\nconst recordHelp={A:['IPv4 address','Dirección IPv4'],AAAA:['IPv6 address','Dirección IPv6'],MX:['Mail server','Servidor de correo'],TXT:['Text and verification data','Texto y verificación'],NS:['Authoritative nameserver','Servidor DNS autoritativo'],CNAME:['Alias for another name','Alias de otro nombre'],SOA:['Zone administration and timing','Administración y tiempos de zona']};\nfunction dnsPage(){const d=R.dns;return desc('Queries Cloudflare with Google fallback, not the system DNS.','Consulta Cloudflare con respaldo de Google, no el DNS del sistema.')+field('target',T('Domain','Dominio'),d?.domain||'example.com')+select('dtype',T('Record type','Tipo de registro'),[['ALL',T('All records','Todos los registros')],...Object.entries(recordHelp).map(([k,v])=>[k,k+' — '+T(...v)])],d?.recordType||'ALL')+B(T('Look up','Consultar'),\"send('dns',{target:value('target'),type:value('dtype')})\",true)+fail(d)+(d?.records?grid(tile(T('Records','Registros'),d.records.length),tile(T('Response time','Tiempo de respuesta'),ms(d.latencyMs)))+item(T('Resolver','Resolvedor'),d.provider)+item(T('DNSSEC validation','Validación DNSSEC'),d.dnssec?T('Authenticated','Autenticado'):T('Not confirmed','No confirmado'))+d.records.map(x=>'<div class=\"item\"><strong>'+E(x.type)+' · '+E(recordHelp[x.type]?T(...recordHelp[x.type]):'')+'</strong><p>'+E(x.data)+'</p><small>TTL '+E(x.ttl)+' s · '+E(x.name)+'</small></div>').join('')+raw(d):'')+help('DNS maps names to records. TTL is cache duration. DNSSEC authenticates signed data; it does not encrypt traffic. NXDOMAIN means the queried name does not exist.','DNS traduce nombres a registros. TTL es la duración de caché. DNSSEC autentica datos firmados, no cifra tráfico. NXDOMAIN indica que el nombre no existe.');}\nfunction httpPage(){const d=R.http;let out='';if(d?.stats){const h=d.security||{},status=d.statusCode||0;out=grid(tile(T('Average','Promedio'),ms(d.ok?d.stats.avg:null)),tile(T('Variation','Variación'),ms(d.ok?d.stats.jitter:null)),tile(T('Minimum','Mínimo'),ms(d.ok?d.stats.min:null)),tile(T('Maximum','Máximo'),ms(d.ok?d.stats.max:null)))+item(T('Failed requests','Solicitudes fallidas'),d.stats.lossPct+'%')+item(T('HTTP status','Estado HTTP'),status+' · '+(status>=500?T('Server error','Error del servidor'):status>=400?T('Client error / blocked','Error del cliente / bloqueo'):status>=300?T('Redirect','Redirección'):status>=200?T('Success','Éxito'):T('No response','Sin respuesta')))+item(T('Final URL','URL final'),d.finalUrl)+item(T('Request method','Método'),d.method)+d.samples.map(x=>'<div class=\"item\"><small>#'+x.idx+' · '+E(x.ok?ms(x.ms):T('Failed','Falló'))+'</small><div class=\"bar\" style=\"width:'+Math.min(100,x.ms/Math.max(1,...d.samples.map(y=>y.ms))*100)+'%\"></div></div>').join('')+['https','hsts','csp','xFrame'].map(k=>item(({https:'HTTPS',hsts:'HSTS',csp:'CSP',xFrame:'X-Frame-Options'})[k],h[k]?T('Observed','Detectado'):T('Not observed','No detectado'))).join('')+item(T('Server','Servidor'),h.server)+item('CDN',h.cdn)+raw(d.headers)+desc('Header presence is not a security audit. Redirect history and certificate details are unavailable; only the final URL is shown.','La presencia de cabeceras no es una auditoría. No hay historial de redirecciones ni detalles del certificado; solo se muestra la URL final.');}return field('target',T('Website URL','URL del sitio'),d?.url||'https://example.com')+B(T('Measure','Medir'),\"send('http',{target:value('target')})\",true)+fail(d)+out+help('Latency includes DNS, TLS, server processing and transport when applicable. Variation is the mean difference between successful samples, not packet jitter.','La latencia incluye DNS, TLS, procesamiento y transporte según corresponda. Variación es la diferencia media entre muestras exitosas, no jitter de paquetes.');}\nfunction speedPage(){const d=R.speed;return desc('Small HTTPS transfers estimate throughput; not maximum line speed. Uses up to '+(S.prefs.speedMB+Math.min(2,S.prefs.speedMB))+' MB per run, plus overhead.','Transferencias HTTPS pequeñas estiman rendimiento, no velocidad máxima. Usa hasta '+(S.prefs.speedMB+Math.min(2,S.prefs.speedMB))+' MB por prueba, más sobrecarga.')+field('token',T('Optional Cloudflare measurement token (not saved)','Token opcional de Cloudflare (no se guarda)'),'','password')+B(T('Run transfer test','Iniciar transferencia'),\"send('speed',{token:value('token')})\",true)+(d?.down?grid(tile(T('Download','Descarga'),d.down.ok?d.down.mbps+' Mbps':'—'),tile(T('Upload','Subida'),d.upload.ok?d.upload.mbps+' Mbps':'—'))+(!d.down.ok||!d.upload.ok?desc('A transfer failed or the endpoint requires authorization. Use the browser test below.','Falló una transferencia o el servidor requiere autorización. Usa la prueba en el navegador.'): '')+raw(d):fail(d))+B(T('Open full Cloudflare test','Abrir prueba completa de Cloudflare'),\"send('open',{id:'speed'})\")+help('Mbps means millions of bits per second. Small transfers include connection overhead. Results vary by server, signal and network load.','Mbps significa millones de bits por segundo. Las transferencias pequeñas incluyen sobrecarga. Los resultados dependen del servidor, señal y tráfico.');}\nfunction privacyResult(d){if(!d)return '';if(d.failure)return fail(d);return item('IPv4',d.v4?.ok?d.v4.ip:T('Not confirmed','No confirmado'))+item('IPv6',d.v6?.ok?d.v6.ip:T('Not confirmed','No confirmado'))+item(T('Change since previous check','Cambio desde prueba anterior'),d.changed?T('Address changed','La dirección cambió'):T('No change confirmed','Sin cambio confirmado'))+desc('An IP change alone does not prove VPN use or a leak.','Un cambio de IP no prueba el uso de VPN ni una fuga.');}function privacyPage(){return desc('Check the public IPs seen by external services. These services receive your IP.','Comprueba las IP públicas vistas por servicios externos. Estos reciben tu IP.')+B(T('Check privacy','Comprobar privacidad'),\"send('privacy')\",true)+privacyResult(R.privacy||S.lastPrivacy)+desc('System DNS and VPN tunnel status cannot be verified directly by Scriptable. Use an independent browser check; browser results can differ from other apps.','Scriptable no verifica directamente el DNS del sistema ni el túnel VPN. Usa una prueba independiente; el navegador puede diferir de otras apps.')+B(T('DNS leak test','Prueba de fugas DNS'),\"send('open',{id:'dns'})\")+' '+B(T('Cloudflare resolver check','Comprobar resolvedor Cloudflare'),\"send('open',{id:'cf'})\");}\nfunction rdapPage(){const d=R.rdap;return field('target',T('Domain or IP','Dominio o IP'),d?.query||'example.com')+B(T('Look up registration','Consultar registro'),\"send('rdap',{target:value('target')})\",true)+fail(d)+(d?.ok?item(T('Name','Nombre'),d.name)+item(T('Registrar / entity','Registrador / entidad'),d.registrar)+item(T('Registered','Registrado'),d.created)+item(T('Expires','Vence'),d.expires)+item(T('Updated','Actualizado'),d.updated)+item(T('IP range','Rango IP'),d.cidr)+item(T('Country','País'),d.country)+item(T('Nameservers','Servidores DNS'),d.nameservers.join(', '))+item(T('Status','Estado'),d.statuses.join(', '))+raw(d):'')+help('RDAP returns public registration data, often redacted. IP ownership does not reveal an individual or exact location.','RDAP devuelve datos públicos, a menudo censurados. La titularidad de IP no revela una persona ni ubicación exacta.');}\nfunction benchPage(){const d=R.bench;return desc('Three binary DoH requests per provider. Ranked by successful responses, then mean time.','Tres solicitudes DoH binarias por proveedor. Ordenadas por éxito y luego tiempo medio.')+B(T('Compare providers','Comparar proveedores'),\"send('bench')\",true)+fail(d)+(d?.results?d.results.map(x=>'<div class=\"item\"><strong>'+E(providerName(x.id))+'</strong><div class=\"row\"><small>'+x.successful+'/3 '+L('responses','respuestas')+'</small><b>'+E(ms(x.avgMs))+'</b></div></div>').join(''):'')+help('This measures HTTPS DNS round trips, not the speed of the resolver currently configured in iOS. Filtering and privacy policies also matter.','Mide tiempos DNS por HTTPS, no el resolvedor configurado en iOS. También importan los filtros y políticas de privacidad.');}\nconst providerText={cloudflare:['Cloudflare','Cloudflare','Unfiltered public resolver.','Resolvedor público sin filtros.'],cloudflare_sec:['Cloudflare Security','Cloudflare Seguridad','Filters known malicious domains.','Filtra dominios maliciosos conocidos.'],adguard:['AdGuard DNS','AdGuard DNS','Filters ad and tracker domains.','Filtra dominios de anuncios y rastreadores.'],quad9:['Quad9 Security','Quad9 Seguridad','Filters known malicious domains.','Filtra dominios maliciosos conocidos.'],google:['Google Public DNS','Google Public DNS','Unfiltered public resolver.','Resolvedor público sin filtros.'],nextdns:['NextDNS','NextDNS','Requires your own configuration ID.','Requiere tu ID de configuración.'],custom:['Custom','Personalizado','Your own trusted resolver.','Tu propio resolvedor de confianza.']};function providerName(id){let p=providerText[id];return p?T(p[0],p[1]):id}let chosenProvider='cloudflare';function setProvider(id){chosenProvider=id;render()}function profilesPage(){const d=R.generate,p=P.find(x=>x.id===chosenProvider)||P[0],files=R.profiles||[];return desc('Encrypted DNS profiles change how compatible system DNS requests are handled. They do not install automatically.','Los perfiles DNS cifrados cambian cómo se gestionan las consultas DNS compatibles. No se instalan automáticamente.')+select('provider',T('DNS provider','Proveedor DNS'),P.map(x=>[x.id,providerName(x.id)]),p.id).replace('<select ','<select onchange=\"setProvider(this.value)\" ')+desc(providerText[p.id][2],providerText[p.id][3])+field('pname',T('Profile name','Nombre del perfil'),providerName(p.id))+select('proto',T('Protocol','Protocolo'),[['HTTPS','DNS-over-HTTPS (DoH)'],['TLS','DNS-over-TLS (DoT)']],'HTTPS')+(p.needsId?field('nextid',T('NextDNS configuration ID','ID de configuración NextDNS')):'')+field('doh','DoH URL',p.isCustom?'':p.doh)+field('dot','DoT hostname',p.isCustom?'':p.dot)+field('ips',T('Server IPs (optional, comma separated)','IP del servidor (opcional, separadas por comas)'),p.ips.join(', '))+select('scope',T('Network scope','Ámbito de red'),[['all',T('All networks','Todas las redes')],['wifi','Wi-Fi'],['cellular',T('Cellular','Datos móviles')]],'all')+field('exclude',T('Excluded Wi-Fi names (comma separated)','Redes Wi-Fi excluidas (separadas por comas)'))+B(T('Generate profile','Generar perfil'),\"generateProfile()\",true)+fail(d)+(d?.filename?'<div class=\"notice good\">'+L('Saved: ','Guardado: ')+E(d.filename)+'</div>'+B(T('Share configuration','Compartir configuración'),'send(\"exportProfile\",{name:'+JSON.stringify(d.filename)+'})')+' '+B(T('Copy XML','Copiar XML'),\"send('copy',{text:R.generate.xml})\"):'')+'<details><summary>'+L('Install or remove a profile','Instalar o eliminar un perfil')+'</summary><p>'+L('Share the file to Files, then open it. If iOS offers Profile Downloaded, go to Settings and review the unsigned profile before installing. Remove installed profiles under Settings → General → VPN & Device Management. Deleting a file here does not remove an installed profile.','Comparte el archivo a Archivos y ábrelo. Si iOS muestra Perfil descargado, entra en Ajustes y revisa el perfil sin firma antes de instalarlo. Elimina perfiles instalados en Ajustes → General → VPN y gestión de dispositivos. Borrar el archivo aquí no desinstala el perfil.')+'</p>'+B(T('Apple instructions','Instrucciones de Apple'),\"send('open',{id:'apple'})\")+'</details><h3 style=\"margin-top:20px\">'+L('Saved files','Archivos guardados')+'</h3>'+B(T('Refresh list','Actualizar lista'),\"send('profiles')\")+(Array.isArray(files)?files.map(n=>'<div class=\"item\"><strong>'+E(n)+'</strong><div class=\"row\">'+B(T('Share','Compartir'),'send(\"exportProfile\",{name:'+JSON.stringify(n)+'})')+B(T('Delete file','Borrar archivo'),'deleteProfile('+JSON.stringify(n)+')')+'</div></div>').join(''):'')+help('DoH uses HTTPS; DoT uses TLS. A trusted DNS provider can still see your queries. Filtering does not block every ad or threat. iOS and VPN policies can override or limit the profile.','DoH usa HTTPS y DoT usa TLS. Un proveedor DNS de confianza aún puede ver consultas. Los filtros no bloquean todos los anuncios ni amenazas. iOS y las VPN pueden limitar o anular el perfil.');}\nfunction generateProfile(){let p=P.find(x=>x.id===chosenProvider)||P[0],id=value('nextid'),url=value('doh'),host=value('dot');if(p.needsId){if(!/^[a-z0-9]+$/i.test(id)){notify(T('Enter your NextDNS ID.','Introduce tu ID de NextDNS.'));return}url=url.replace('TU_ID',id);host=host.replace('TU_ID',id)}send('generate',{profileName:value('pname')||providerName(p.id),protocol:value('proto'),serverUrl:url,serverName:host,ips:value('ips').split(',').map(x=>x.trim()).filter(Boolean),scope:value('scope'),excludedSsids:value('exclude').split(',').map(x=>x.trim()).filter(Boolean)})}function deleteProfile(n){if(confirm(T('Delete this saved file? This does not uninstall it.','¿Borrar el archivo? No se desinstalará el perfil.')))send('deleteProfile',{name:n})}\nfunction chart(metrics,key,label){const v=metrics.filter(x=>Number.isFinite(x[key])).slice(0,20).reverse();if(!v.length)return desc('No measurements yet.','Aún no hay mediciones.');const max=Math.max(1,...v.map(x=>x[key]));return '<h3>'+E(label)+'</h3>'+v.map(x=>'<div class=\"item\"><div class=\"row\"><small>'+E(date(x.ts))+'</small><b>'+E(x[key])+(key==='down'||key==='up'?' Mbps':' ms')+'</b></div><div class=\"bar\" style=\"width:'+Math.max(1,x[key]/max*100)+'%\"></div></div>').join('')}\nfunction history(){let m=S.metrics||[],h=S.history||[];return heading('History','Historial','Review past tests and changes.','Revisa pruebas y cambios anteriores.')+card(T('HTTP response times','Tiempos HTTP'),chart(m.filter(x=>x.type==='http'||x.type==='diagnostics'),'avg',T('Last 20 results','Últimos 20 resultados')))+card(T('DNS response times','Tiempos DNS'),chart(m.filter(x=>x.type==='dns'),'avg',T('Last 20 lookups','Últimas 20 consultas')))+card(T('Transfer history','Historial de transferencia'),chart(m.filter(x=>x.type==='speed'),'down',T('Download','Descarga'))+chart(m.filter(x=>x.type==='speed'),'up',T('Upload','Subida')))+card(T('DNS comparisons','Comparaciones DNS'),m.filter(x=>x.type==='benchmark').slice(0,10).map(x=>'<div class=\"item\"><small>'+E(date(x.ts))+'</small>'+x.providers.map(y=>item(providerName(y.id),ms(y.avgMs))).join('')+'</div>').join('')||desc('No comparisons yet.','Sin comparaciones.'))+card(T('IP changes & failed requests','Cambios IP y solicitudes fallidas'),m.filter(x=>['ip','privacy','http','diagnostics'].includes(x.type)).slice(0,20).map(x=>'<div class=\"item\"><small>'+E(date(x.ts))+'</small><div>'+E(x.ip||x.v4||x.v6||x.target||'—')+'</div><small>'+E(x.changed?T('IP changed','IP cambió'):x.failed!=null?T('Failed requests: ','Solicitudes fallidas: ')+x.failed+'%':'')+'</small></div>').join('')||desc('No results yet.','Sin resultados.'))+card(T('Activity log','Registro de actividad'),h.map(x=>'<div class=\"item\"><small>'+E(date(x.ts))+' · '+E(x.type)+'</small><strong style=\"display:block\">'+E(x.target)+'</strong><small>'+E(x.summary)+'</small></div>').join('')||desc('No history yet.','Sin historial.'))+B(T('Copy report','Copiar informe'),\"send('copy',{text:JSON.stringify({history:S.history,metrics:S.metrics,lastIp:S.lastIpInfo,results:R},null,2)})\")+' '+B(T('Clear history','Borrar historial'),\"clearHistory()\")+desc('Reports can contain IP addresses, hostnames and DNS configuration details. Review before sharing.','Los informes pueden contener IP, dominios y datos DNS. Revisa antes de compartir.');}function clearHistory(){if(confirm(T('Clear all recorded tests and charts?','¿Borrar todas las pruebas y gráficas?')))send('clear')}\nconst glossary=[['Public IP','IP pública','The address visible to external services. It may be shared or belong to a VPN.','Dirección visible a servicios externos. Puede ser compartida o pertenecer a una VPN.'],['ISP / ASN','ISP / ASN','Internet provider and routing network identifier.','Proveedor de internet e identificador de red de enrutamiento.'],['IPv4 / IPv6','IPv4 / IPv6','Two versions of the Internet Protocol. IPv6 has a much larger address space.','Dos versiones del protocolo de internet. IPv6 tiene un espacio de direcciones mucho mayor.'],['DNS','DNS','Translates names into addresses and other records.','Traduce nombres a direcciones y otros registros.'],['DoH / DoT','DoH / DoT','Encrypted DNS over HTTPS or TLS. Not a VPN.','DNS cifrado mediante HTTPS o TLS. No es una VPN.'],['DNSSEC / TTL','DNSSEC / TTL','Signed DNS authentication and how long a record may be cached.','Autenticación DNS firmada y tiempo de caché de un registro.'],['HTTP latency','Latencia HTTP','End-to-end request time, including overhead; not ICMP ping.','Tiempo total de solicitud, con sobrecarga; no es ping ICMP.'],['Jitter / variation','Jitter / variación','How much consecutive response times differ.','Cuánto varían los tiempos de respuesta consecutivos.'],['HTTP status','Estado HTTP','2xx success, 3xx redirect, 4xx client error, 5xx server error.','2xx éxito, 3xx redirección, 4xx error del cliente, 5xx error del servidor.'],['HSTS / CSP / X-Frame-Options','HSTS / CSP / X-Frame-Options','Headers that help enforce HTTPS, restrict resources and prevent framing. Missing headers alone do not prove a vulnerability.','Cabeceras que ayudan a exigir HTTPS, restringir recursos y evitar marcos. Su ausencia no demuestra una vulnerabilidad.'],['CDN','CDN','Distributed servers used to deliver content.','Servidores distribuidos que entregan contenido.'],['RDAP','RDAP','Public registration information for domains and IP networks.','Información pública de registro de dominios y redes IP.'],['Mbps','Mbps','Millions of bits per second, not megabytes.','Millones de bits por segundo, no megabytes.'],['VPN / DNS leak','VPN / fuga DNS','A VPN routes traffic through a tunnel. A DNS leak is DNS traffic outside the intended resolver or tunnel. This app cannot directly inspect the tunnel.','Una VPN enruta tráfico por un túnel. Una fuga DNS es tráfico DNS fuera del resolvedor o túnel previsto. La app no inspecciona el túnel.'],['Configuration profiles','Perfiles de configuración','Apple settings files that must be reviewed and installed manually.','Archivos de ajustes de Apple que deben revisarse e instalarse manualmente.']];function guide(){return heading('Guide','Guía','Networking, explained in plain language.','Redes explicadas en lenguaje sencillo.')+card(T('Glossary','Glosario'),glossary.map(x=>'<details><summary>'+L(x[0],x[1])+'</summary><p>'+L(x[2],x[3])+'</p></details>').join(''))+card(T('DNS record types','Tipos de registros DNS'),Object.entries(recordHelp).map(([k,v])=>item(k,T(...v))).join(''))+card(T('Limits','Limitaciones'),desc('No raw packet capture, ICMP, traceroute, certificate inspection or guaranteed background monitoring. Results are observations from selected HTTP services.','No hay captura de paquetes, ICMP, traceroute, inspección de certificados ni monitorización garantizada en segundo plano. Son observaciones de servicios HTTP seleccionados.'));}\nfunction settings(){const p=S.prefs;return heading('Settings','Ajustes','Make Net Diagnostics yours.','Personaliza Net Diagnostics.')+card(T('Appearance','Apariencia'),select('language',T('Language','Idioma'),[['en','English'],['es','Español']],p.language)+select('theme',T('Theme','Tema'),[['system',T('System','Sistema')],['light',T('Light','Claro')],['dark',T('Dark','Oscuro')]],p.theme)+select('advanced',T('Technical details','Detalles técnicos'),[['false',T('Beginner / collapsed','Principiante / contraídos')],['true',T('Advanced / expanded','Avanzado / expandidos')]],String(p.advanced))+'<div class=\"chips\">'+['#007aff','#34c759','#af52de','#ff9500','#ff2d55','#00a5b5'].map(c=>'<button class=\"color\" aria-label=\"'+c+'\" style=\"background:'+c+';border:'+(p.accent===c?'3px solid var(--fg)':'0')+'\" onclick=\"setAccent(\\''+c+'\\')\"></button>').join('')+'</div>')+card(T('Test preferences','Preferencias de pruebas'),select('samples',T('HTTP samples','Muestras HTTP'),[3,5,10].map(n=>[n,String(n)]),p.samples)+select('speedMB',T('Download sample size','Tamaño de descarga'),[1,2,5].map(n=>[n,n+' MB']),p.speedMB)+select('auto',T('Refresh public IP on launch','Actualizar IP al abrir'),[['false',T('Off','No')],['true',T('On','Sí')]],String(p.auto))+B(T('Save settings','Guardar ajustes'),\"savePrefs()\",true))+card(T('What’s new in 3.0','Novedades de 3.0'),desc('Bilingual interface, network diagnostics, transfer test, privacy tools, historical charts, DNS profile manager and custom themes.','Interfaz bilingüe, diagnóstico de red, prueba de transferencia, privacidad, gráficas históricas, gestor de perfiles DNS y temas personalizados.')+B(T('Preview widget','Vista previa del widget'),\"send('widget')\"))+card(T('Privacy & storage','Privacidad y almacenamiento'),desc('The existing history and DNS profiles are retained. Diagnostic providers receive requests and your public IP. Settings and history use the original Scriptable storage file, which may sync via iCloud.','Se conservan el historial y los perfiles DNS. Los proveedores reciben solicitudes y tu IP pública. Ajustes e historial usan el archivo original de Scriptable, que puede sincronizarse por iCloud.'));}let draftAccent=null;function setAccent(c){draftAccent=c;document.documentElement.style.setProperty('--accent',c);document.querySelectorAll('.color').forEach(b=>b.style.border=b.getAttribute('aria-label')===c?'3px solid var(--fg)':'0')}function savePrefs(){send('prefs',{language:value('language'),theme:value('theme'),advanced:value('advanced')==='true',accent:draftAccent||S.prefs.accent,samples:+value('samples'),speedMB:+value('speedMB'),auto:value('auto')==='true'});draftAccent=null}render();if(S.prefs.auto)setTimeout(()=>send('ip'),1000);\n</script></body></html>\n";
function buildHtml(s){return UI.replace("__STATE__",()=>safeJSON(s)).replace("__PRESETS__",()=>safeJSON(DNS_PRESETS));}
try{await main();}catch(e){const a=new Alert();a.title="Net Diagnostics";a.message=String(e.message||e);a.addAction("OK");await a.presentAlert();}finally{Script.complete();}
