const fs = require("fs");
const path = require("path");
const zlib = require("zlib");
const crypto = require("crypto");
const { sanearUrl, urlParaVisitar } = require("./privacidad");
const { SHARED_HOSTING_DOMAINS, SOLO_URL_DOMAINS, ESPACIOS_DE_EMPRESA, SHORTENERS, matchSufijo, dominioRegistrable, esSufijoPublico, trustedDomainMatch, sharedHostingMatch, soloUrlHost, runHeuristics, extractHost } = require("./heuristica");
const revisionIA = require("./revision-ia");
const CFG = JSON.parse(fs.readFileSync(path.join(__dirname, "consenso.config.json"), "utf8"));
const GITHUB_TOKEN = process.env.GITHUB_TOKEN;
const [OWNER, REPO] = (process.env.GITHUB_REPOSITORY || "").split("/");
const VT_KEY = process.env.VIRUSTOTAL_API_KEY || "";
const URLSCAN_KEY = process.env.URLSCAN_API_KEY || "";
const URLHAUS_KEY = process.env.URLHAUS_AUTH_KEY || "";
const PHISHTANK_KEY = /^[A-Za-z0-9]{20,80}$/.test(process.env.PHISHTANK_APP_KEY || "") ? process.env.PHISHTANK_APP_KEY : "";
const PHISHSTATS_KEY = /^[A-Za-z0-9_-]{12,200}$/.test(process.env.PHISHSTATS_API_KEY || "") ? process.env.PHISHSTATS_API_KEY : "";
const GSB_KEY = process.env.GOOGLE_SAFE_BROWSING_KEY || "";
const SOLO_ISSUE = /^[1-9]\d{0,8}$/.test(process.env.SOLO_ISSUE_NUMERO || "") ? process.env.SOLO_ISSUE_NUMERO : "";
const GH_API = "https://api.github.com";
const esDominioDeConfianza = (domain) => trustedDomainMatch(domain);
const esHostingCompartido = (domain) => sharedHostingMatch(domain);
function dominioExcluidoPorPolitica(domain) {
  if (/\.do$/i.test(domain)) return "un dominio .do (República Dominicana)";
  if (/\.gov$/i.test(domain)) return "un dominio gubernamental (.gov)";
  if (/\.(gob|gov)\.[a-z]{2,}$/i.test(domain)) return "un dominio gubernamental";
  return null;
}
function esHostSoloUrl(domain) {
  return ipPublica(domain) || soloUrlHost(domain);
}
const REGEX_DOMINIO = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+(xn--[a-z0-9-]{1,59}|[a-z]{2,63})$/;
function dominioValido(d) {
  return typeof d === "string" && REGEX_DOMINIO.test(d);
}
const REGEX_IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const RANGOS_NO_PUBLICOS = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4]
];
const ipANumero = (ip) => ip.split(".").reduce((a, o) => a * 256 + Number(o), 0);
function ipPublica(ip) {
  if (typeof ip !== "string" || !REGEX_IPV4.test(ip)) return false;
  const n = ipANumero(ip);
  return !RANGOS_NO_PUBLICOS.some(([base, bits]) => Math.floor(n / 2 ** (32 - bits)) === Math.floor(ipANumero(base) / 2 ** (32 - bits)));
}
function hostValido(h) {
  return dominioValido(h) || ipPublica(h);
}
function urlValida(u, dominioEsperado) {
  if (typeof u !== "string" || u.length > 2048 || /[\s"'`<>\\;]/.test(u)) return false;
  try {
    const x = new URL(u);
    if (!["http:", "https:"].includes(x.protocol)) return false;
    const h = x.hostname.toLowerCase().replace(/\.$/, "");
    return hostValido(h) && (!dominioEsperado || h === dominioEsperado);
  } catch (e) {
    return false;
  }
}
const SUPABASE_URL = process.env.SUPABASE_URL || "";
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || "";
const cabecerasSupabase = () => ({
  "apikey": SUPABASE_SERVICE_ROLE_KEY,
  ...SUPABASE_SERVICE_ROLE_KEY.startsWith("sb_") ? {} : { "Authorization": `Bearer ${SUPABASE_SERVICE_ROLE_KEY}` }
});
const VALIDAR_TODO = process.env.VALIDAR_PENDIENTES === "si";
const GUARDADOS = Object.assign({ minutosPorPasada: 6, minutosManual: 35, horasEntreRevisiones: 24, maxRevisiones: 7 }, CFG.pendientesGuardados || {});
const GUARDADOS_FILE = "estado/pendientes-guardados.json";
async function leerPendientesGuardados() {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return null;
  const filas = [];
  try {
    for (let desde = 0; desde < 2e4; desde += 1000) {
      const r = await fetch(`${SUPABASE_URL}/rest/v1/reports?select=id,host,full_url,estado_confirmacion,created_at&estado_confirmacion=in.(revision,revision-alta,confirmado)&order=id.asc&limit=1000&offset=${desde}`, { headers: cabecerasSupabase(), signal: AbortSignal.timeout(3e4) });
      if (!r.ok) {
        console.error(`Supabase respondió ${r.status} al leer los pendientes`);
        return null;
      }
      const lote = await r.json();
      if (!Array.isArray(lote)) return null;
      filas.push(...lote);
      if (lote.length < 1000) break;
    }
  } catch (e) {
    console.error("No se pudieron leer los pendientes guardados");
    return null;
  }
  return filas;
}
function elegirPendientes(filas, { dominios, urls, abiertos, historial, ahora, todo }) {
  const vistos = new Set(abiertos), porValidar = [], yaPublicados = [];
  for (const f of filas) {
    const id = String(f && f.id), host = String(f && f.host || "").trim().toLowerCase().replace(/\.$/, "");
    if (!/^[0-9a-f-]{1,36}$/i.test(id) || !hostValido(host) || esDominioDeConfianza(host) || dominioExcluidoPorPolitica(host)) continue;
    const soloUrl = esHostSoloUrl(host);
    const s = f.full_url && urlValida(f.full_url, host) ? sanearUrl(f.full_url) : null;
    const url = s && urlValida(s.url, host) ? s.url : null;
    if (soloUrl && (!url || urlDemasiadoAmplia(url))) continue;
    const clave = soloUrl ? url : host;
    if (vistos.has(clave)) continue;
    vistos.add(clave);
    const porPagina = soloUrl || !dominios.has(host) && !!url && urls.has(url);
    if (porPagina ? urls.has(url) : dominios.has(host)) {
      if (f.estado_confirmacion !== "confirmado") yaPublicados.push(porPagina ? `full_url=eq.${encodeURIComponent(url)}` : `host=eq.${encodeURIComponent(host)}`);
      continue;
    }
    if (ahora - (Date.parse(f.created_at || "") || 0) < 30 * 6e4) continue;
    const h = historial[id] || { ultima: 0, veces: 0 };
    if (!todo && (h.veces >= GUARDADOS.maxRevisiones || ahora - h.ultima < GUARDADOS.horasEntreRevisiones * 36e5)) continue;
    porValidar.push({ number: `g${id}`, id, guardado: true, ultima: h.ultima, state: "open", labels: [{ name: "reporte-dominio" }], body: `Dominio: ${host}\nURL analizada: ${url || ""}\n` });
  }
  porValidar.sort((a, b) => a.ultima - b.ultima);
  return { porValidar, yaPublicados };
}
function leerHistorial() {
  try {
    const e = JSON.parse(fs.readFileSync(GUARDADOS_FILE, "utf8"));
    return e && typeof e === "object" && !Array.isArray(e) ? e : {};
  } catch (e) {
    return {};
  }
}
async function sincronizarSupabase(filtroQuery, cambios) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) return;
  try {
    const r = await fetch(`${SUPABASE_URL}/rest/v1/reports?${filtroQuery}`, {
      method: "PATCH",
      headers: {
        "apikey": SUPABASE_SERVICE_ROLE_KEY,
        ...SUPABASE_SERVICE_ROLE_KEY.startsWith("sb_") ? {} : { "Authorization": `Bearer ${SUPABASE_SERVICE_ROLE_KEY}` },
        "Content-Type": "application/json",
        "Prefer": "return=minimal"
      },
      body: JSON.stringify(cambios)
    });
    if (!r.ok) console.error(`Supabase respondió ${r.status} al sincronizar (${filtroQuery})`);
  } catch (e) {
    console.error(`No se pudo sincronizar con Supabase (${filtroQuery}):`, e.message);
  }
}
function ghHeaders() {
  return {
    "Authorization": `Bearer ${GITHUB_TOKEN}`,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28"
  };
}
async function listaDeIssuesReportados() {
  if (SOLO_ISSUE) {
    const r = await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues/${SOLO_ISSUE}`, { headers: ghHeaders() });
    if (!r.ok) return [];
    const issue = await r.json();
    const etiquetas = (issue.labels || []).map((l) => typeof l === "string" ? l : l.name);
    return issue.state === "open" && !issue.pull_request && etiquetas.includes("reporte-dominio") ? [issue] : [];
  }
  const todos = [];
  for (let page = 1; page <= 10; page++) {
    const r = await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues?labels=reporte-dominio&state=open&per_page=100&page=${page}`, { headers: ghHeaders() });
    if (!r.ok) break;
    const lote = await r.json();
    todos.push(...lote.filter((i) => !i.pull_request));
    if (lote.length < 100) break;
  }
  return todos;
}
async function listaDeIssuesFalsosPositivos() {
  if (SOLO_ISSUE) {
    const r = await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues/${SOLO_ISSUE}`, { headers: ghHeaders() });
    if (!r.ok) return [];
    const issue = await r.json();
    const etiquetas = (issue.labels || []).map((l) => typeof l === "string" ? l : l.name);
    return issue.state === "open" && !issue.pull_request && etiquetas.includes("falso-positivo") ? [issue] : [];
  }
  const todos = [];
  for (let page = 1; page <= 5; page++) {
    const r = await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues?labels=falso-positivo&state=open&per_page=100&page=${page}`, { headers: ghHeaders() });
    if (!r.ok) break;
    const lote = await r.json();
    todos.push(...lote.filter((i) => !i.pull_request));
    if (lote.length < 100) break;
  }
  return todos;
}
function tieneEtiqueta(issue, nombre) {
  return (issue.labels || []).some((l) => (typeof l === "string" ? l : l.name) === nombre);
}
const FUENTES = [
  [/urlscan(\.io)? visitó la página en un entorno aislado/gi, "Un análisis en entorno aislado visitó la página"],
  [/VirusTotal\s*\(([^)]{1,40})\)\s*:/gi, "Motores antivirus ($1):"],
  [/VirusTotal\s*:/gi, "Motores antivirus:"],
  [/URLhaus\s*:/gi, "Base de datos de malware:"],
  [/Phishing[.\s-]?Database\s*:/gi, "Lista pública de phishing:"],
  [/PhishDestroy\s*:/gi, "Lista curada de phishing:"],
  [/PhishStats\s*:/gi, "Reportes recientes de phishing:"],
  [/urlscan(\.io)?/gi, "un análisis en entorno aislado"],
  [/Google\s*Safe\s*Browsing\s*:/gi, "Navegación segura:"],
  [/\b(VirusTotal|URLhaus|ThreatFox|abuse\.ch|Phishing[.\s-]?Database|PhishDestroy|destroy\.tools|OpenPhish|PhishTank|PhishStats|crt\.sh|CERT[\s.-]?Polska|OpenRouter|Nemotron|NVIDIA|Qwen|Gemma|cert\.pl|Google\s*Safe\s*Browsing|Safe\s*Browsing)\b/gi, "una fuente externa"]
];
function sinFuentes(texto) {
  return FUENTES.reduce((t, [re, por]) => t.replace(re, por), String(texto == null ? "" : texto));
}
async function comentarIssue(numero, cuerpo) {
  await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues/${numero}/comments`, {
    method: "POST",
    headers: ghHeaders(),
    body: JSON.stringify({ body: sinFuentes(cuerpo) })
  });
}
async function actualizarIssue(numero, cambios) {
  await fetch(`${GH_API}/repos/${OWNER}/${REPO}/issues/${numero}`, {
    method: "PATCH",
    headers: ghHeaders(),
    body: JSON.stringify(cambios)
  });
}
function extraerDominio(body) {
  const m = /Dominio:\s*([^\s]+)/i.exec(body || "");
  if (!m) return null;
  const d = m[1].trim().toLowerCase().replace(/[.,;]+$/, "");
  return hostValido(d) ? d : null;
}
function extraerUrlCompleta(body) {
  const m = /URL analizada:\s*([^\s]+)/i.exec(body || "");
  if (!m) return null;
  const u = m[1].trim();
  const d = extraerDominio(body);
  return urlValida(u, d) ? u : null;
}
function esSoloUrl(body) {
  return /Alcance del bloqueo:\s*solo-url/i.test(body || "");
}
function tieneAprobacionManual(issue) {
  const nombres = (issue.labels || []).map((l) => typeof l === "string" ? l : l.name);
  return nombres.includes("aprobado-manual") || nombres.includes("confirmado");
}
function detectadoPorServidor(issue) {
  return tieneEtiqueta(issue, "confirmado-automatico");
}
const detectadoPorIA = (issue) => detectadoPorServidor(issue) && tieneEtiqueta(issue, "confirmado-ia");
const conDeteccion = (issue) => [...detectadoPorServidor(issue) ? ["confirmado-automatico"] : [], ...detectadoPorIA(issue) ? ["confirmado-ia"] : []];
const origenDeteccion = (issue) => detectadoPorIA(issue) ? "ia" : detectadoPorServidor(issue) ? "externa" : "";
const motivoServidor = (origen) => origen === "ia" ? "la revisión con IA del analizador vio la página y la considera maliciosa" : "el analizador comprobó una detección externa";
const VT = Object.assign({ minMotoresMaliciosos: 3, porMinuto: 1, porDia: 150, porEjecucion: 15, reservaFalsosPositivos: 5, horasMemoria: 8 }, CFG.virusTotal || {});
const VT_FILE = "estado/antivirus.json";
const VT_TEMPORAL = process.env.RUNNER_TEMP ? path.join(process.env.RUNNER_TEMP, "antivirus.json") : null;
const huellaVt = (ruta) => crypto.createHash("sha256").update(ruta).digest("hex").slice(0, 16);
let vtEstado = null, vtTurnos = [], vtRechazos = 0;
function estadoVt() {
  const hoy = new Date().toISOString().slice(0, 10);
  if (!vtEstado) {
    vtEstado = { dia: hoy, usadas: 0, vistas: {}, enEjecucion: 0 };
    for (const archivo of [VT_FILE, VT_TEMPORAL].filter(Boolean)) {
      try {
        const d = JSON.parse(fs.readFileSync(archivo, "utf8"));
        if (d.dia === hoy) vtEstado.usadas = Math.max(vtEstado.usadas, Number(d.usadas) || 0);
        if (archivo === VT_TEMPORAL) vtEstado.enEjecucion = Number(d.enEjecucion) || 0;
        for (const [k, v] of Object.entries(d.vistas || {})) if (v && Date.now() - v.t < VT.horasMemoria * 36e5) vtEstado.vistas[k] = v;
      } catch (e) {
      }
    }
  }
  if (vtEstado.dia !== hoy) Object.assign(vtEstado, { dia: hoy, usadas: 0 });
  return vtEstado;
}
function guardarVt() {
  const { dia, usadas, vistas, enEjecucion } = vtEstado;
  fs.mkdirSync(path.dirname(VT_FILE), { recursive: true });
  fs.writeFileSync(VT_FILE, JSON.stringify({ dia, usadas, vistas }, null, 1) + "\n");
  if (VT_TEMPORAL) fs.writeFileSync(VT_TEMPORAL, JSON.stringify({ dia, usadas, vistas, enEjecucion }));
}
const SIN_CUPO_VT = { disponible: false, sinCupo: true };
async function consultarVtRuta(ruta, { falsoPositivo = false } = {}) {
  if (!VT_KEY) return { disponible: false };
  const e = estadoVt(), clave = huellaVt(ruta), previa = e.vistas[clave];
  if (previa && Date.now() - previa.t < (falsoPositivo ? 6e5 : VT.horasMemoria * 36e5)) return { disponible: true, malicious: previa.m, suspicious: previa.s, total: previa.n, sinAnalisis: !previa.n };
  const reserva = falsoPositivo ? 0 : VT.reservaFalsosPositivos;
  const tope = VT.porEjecucion * (VALIDAR_TODO ? 2 : 1) + (falsoPositivo ? VT.reservaFalsosPositivos : 0);
  if (vtRechazos >= 2 || e.usadas >= VT.porDia - reserva || e.enEjecucion >= tope) return SIN_CUPO_VT;
  const ahora = Date.now();
  vtTurnos = vtTurnos.filter((t) => ahora - t < 6e4);
  const cuando = vtTurnos.length < VT.porMinuto ? ahora : vtTurnos[vtTurnos.length - VT.porMinuto] + 6e4;
  vtTurnos.push(cuando);
  e.usadas++;
  e.enEjecucion++;
  guardarVt();
  if (cuando > ahora) await new Promise((r) => setTimeout(r, cuando - ahora));
  try {
    const r = await fetch(`https://www.virustotal.com/api/v3/${ruta}`, { headers: { "x-apikey": VT_KEY }, signal: AbortSignal.timeout(2e4) });
    if (r.status === 429) {
      vtRechazos++;
      return SIN_CUPO_VT;
    }
    if (r.status !== 404 && !r.ok) return { disponible: false };
    const data = r.status === 404 ? {} : await r.json();
    const stats = data.data && data.data.attributes && data.data.attributes.last_analysis_stats || {};
    const x = { t: Date.now(), m: Number(stats.malicious) || 0, s: Number(stats.suspicious) || 0, n: Object.values(stats).reduce((a, b) => a + (Number(b) || 0), 0) };
    e.vistas[clave] = x;
    guardarVt();
    return { disponible: true, malicious: x.m, suspicious: x.s, total: x.n, sinAnalisis: !x.n };
  } catch (err) {
    return { disponible: false };
  }
}
async function consultarVirusTotal(domain, opciones) {
  const r = await consultarVtRuta(`domains/${encodeURIComponent(domain)}`, opciones);
  if (r.sinAnalisis) return { disponible: false, sinAnalisis: true };
  return r.disponible ? Object.assign(r, { flagged: r.malicious >= VT.minMotoresMaliciosos }) : r;
}
const VT_OMITIDO = { disponible: false, omitido: true };
const textoVt = (vt) => vt.sinAnalisis ? "sin análisis previo" : vt.disponible ? `${vt.malicious}/${vt.total} lo marcan malicioso` : vt.omitido ? "no hizo falta" : vt.sinCupo ? "queda para la próxima pasada" : "no disponible";
const EXT_BINARIO = /\.(exe|scr|msi|apk|sh|bin|elf|mips|mipsel|mpsl|arm[4-7]?|x86(_64)?|i[3-6]86|m68k|ppc|sh4|spc|dll|ps1|vbs|hta|jar|bat|cmd|lnk|iso|img)$/i;
function senalLocal(urlCompleta, esIp) {
  try {
    const u = new URL(urlCompleta);
    if (EXT_BINARIO.test(u.pathname)) return "apunta a un archivo ejecutable o binario";
    if (esIp && u.port && !["80", "443"].includes(u.port)) return `servidor por IP en el puerto ${u.port}`;
  } catch (e) {
  }
  return null;
}
function reglaSoloUrl({ esIp, host, url, listasUrl, urlscan, urlhaus, vtUrl, vtIp, gsb, servidor, ia, reportes }) {
  const R = Object.assign({ minVotos: 2, vtUrlMinMotores: 3, vtUrlMotoresPorSiSolos: 4, vtIpMinMotores: 5 }, CFG.soloUrl || {});
  const votos = [], apoyo = [];
  const nUrl = listasUrl ? Number(listasUrl.urlesExactas) || (listasUrl.urlExacta ? 1 : 0) : 0;
  if (nUrl >= 1) votos.push("figura en una lista pública de URLs de phishing o malware");
  if (nUrl >= 2) votos.push("una base de indicadores de amenazas la tiene registrada con confianza alta");
  if (urlscan && urlscan.flagged) votos.push("un análisis en entorno aislado la clasificó como maliciosa");
  if (urlhaus && urlhaus.flagged) votos.push("está registrada en una base de datos de distribución de malware");
  if (vtUrl && vtUrl.disponible && vtUrl.malicious >= R.vtUrlMinMotores) votos.push(`${vtUrl.malicious} motores antivirus marcan la URL exacta`);
  if (gsb && gsb.flagged) votos.push("un servicio de navegación segura la marca como peligrosa");
  const local = url ? senalLocal(url, esIp) : null;
  if (local) apoyo.push(local);
  if (esIp && vtIp && vtIp.disponible && vtIp.malicious >= R.vtIpMinMotores) apoyo.push(`la IP tiene mala reputación (${vtIp.malicious} motores)`);
  if (reportes && reportes.apoya) apoyo.push(TEXTO_REPORTES);
  const dominicano = /\.do$/.test(host);
  const vtDebil = !!(vtUrl && vtUrl.disponible && vtUrl.malicious >= R.vtUrlMinMotores && vtUrl.malicious < R.vtUrlMotoresPorSiSolos);
  const fuertes = votos.length - (vtDebil ? 1 : 0);
  if (servidor) votos.push(motivoServidor(servidor));
  if (ia && ia.apoya) (ia.bloquea ? votos : apoyo).push("la revisión con IA la considera maliciosa");
  const confirma = !dominicano && (!!servidor || !!(ia && ia.bloquea) || fuertes >= 1 || votos.length >= R.minVotos || votos.length === 1 && apoyo.length >= 1);
  return { confirma, votos, apoyo };
}
function mismoSitio(pagina, domain) {
  const d = String(pagina || "").toLowerCase().replace(/\.$/, "");
  return d === domain || d === "www." + domain || "www." + d === domain;
}
async function buscarUrlscanExistente(domain, dias = 30) {
  if (!dominioValido(domain)) return null;
  try {
    const headers = URLSCAN_KEY ? { "API-Key": URLSCAN_KEY } : {};
    const consulta = encodeURIComponent(`page.domain:"${domain}" AND date:>now-${dias}d`);
    const r = await fetch(`https://urlscan.io/api/v1/search/?q=${consulta}&size=5`, { headers });
    if (!r.ok) return null;
    const data = await r.json();
    return (Array.isArray(data.results) ? data.results : []).find((x) => x && x.page && mismoSitio(x.page.domain, domain) && x.verdicts && x.verdicts.overall) || null;
  } catch (e) {
    return null;
  }
}
async function enviarNuevoUrlscan(domain, urlCompleta, visibilidad = process.env.URLSCAN_VISIBILIDAD === "unlisted" ? "unlisted" : "private") {
  if (!URLSCAN_KEY) return null;
  try {
    const submit = await fetch("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": URLSCAN_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ url: urlCompleta && urlParaVisitar(urlCompleta) || `http://${domain}`, visibility: visibilidad })
    });
    if (!submit.ok) {
      if (visibilidad === "private" && submit.status !== 429 && process.env.URLSCAN_RESPALDO_NO_LISTADO !== "no") return enviarNuevoUrlscan(domain, urlCompleta, "unlisted");
      return null;
    }
    const { api } = await submit.json();
    if (typeof api !== "string" || !api.startsWith("https://urlscan.io/api/")) return null;
    for (let i = 0; i < 6; i++) {
      await new Promise((res) => setTimeout(res, 8e3));
      const r = await fetch(api, { headers: { "API-Key": URLSCAN_KEY } });
      if (r.ok) return r.json();
    }
    return null;
  } catch (e) {
    return null;
  }
}
async function consultarUrlscan(domain, urlCompleta, dias) {
  let resultado = urlCompleta ? null : await buscarUrlscanExistente(domain, dias);
  if (!resultado) resultado = await enviarNuevoUrlscan(domain, urlCompleta);
  if (!resultado) return { disponible: false };
  const overall = resultado.verdicts && resultado.verdicts.overall;
  if (!overall) return { disponible: false };
  if (!resultado.page || !mismoSitio(resultado.page.domain, domain)) return { disponible: true, malicious: false, score: 0, flagged: false, redirigido: true };
  const escaneo = { id: String(resultado.task && resultado.task.uuid || resultado._id || ""), titulo: String(resultado.page.title || "") };
  return { escaneo, disponible: true, malicious: !!overall.malicious, score: overall.score || 0, flagged: !!overall.malicious };
}
async function consultarUrlhaus(urlCompleta) {
  if (!URLHAUS_KEY || !urlCompleta) return { disponible: false };
  try {
    const r = await fetch("https://urlhaus-api.abuse.ch/v1/url/", {
      method: "POST",
      headers: { "Auth-Key": URLHAUS_KEY, "Content-Type": "application/x-www-form-urlencoded" },
      body: `url=${encodeURIComponent(urlCompleta)}`
    });
    if (!r.ok) return { disponible: false };
    const data = await r.json();
    if (data.query_status !== "ok") return { disponible: true, malicious: false, flagged: false, encontrado: false };
    const enLinea = data.url_status === "online";
    return { disponible: true, malicious: true, flagged: true, encontrado: true, enLinea, amenaza: data.threat || "malware" };
  } catch (e) {
    return { disponible: false };
  }
}
async function consultarGoogleSafeBrowsing(urlCompleta) {
  if (!GSB_KEY || !urlCompleta) return { disponible: false };
  try {
    const r = await fetch("https://safebrowsing.googleapis.com/v4/threatMatches:find", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Goog-Api-Key": GSB_KEY },
      body: JSON.stringify({
        client: { clientId: "antiphishingrd", clientVersion: "1.0" },
        threatInfo: {
          threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
          platformTypes: ["ANY_PLATFORM"],
          threatEntryTypes: ["URL"],
          threatEntries: [{ url: urlCompleta }]
        }
      })
    });
    if (!r.ok) return { disponible: false };
    const data = await r.json();
    const matches = Array.isArray(data.matches) ? data.matches : [];
    return { disponible: true, malicious: matches.length > 0, flagged: matches.length > 0, amenazas: matches.map((m) => String(m.threatType || "")).slice(0, 4) };
  } catch (e) {
    return { disponible: false };
  }
}
const LP = CFG.listasPublicas || {};
const RAW_PDB = "https://phish.co.za/latest/";
const RAW_PD = "https://raw.githubusercontent.com/phishdestroy/destroylist/main/";
let listasCache = null;
let urlsPdbCache = null;
async function descargarTexto(url, maxBytes) {
  const r = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(18e4) });
  if (!r.ok) throw new Error(`HTTP ${r.status} en ${url}`);
  const t = await r.text();
  if (t.length > maxBytes) throw new Error(`demasiado grande: ${url}`);
  return t;
}
function conjuntoDeDominios(texto, minimo) {
  const set = new Set();
  for (const l of texto.split("\n")) {
    const d = l.trim().split(/\s+/).pop().toLowerCase().replace(/\.$/, "");
    if (d && !d.startsWith("#") && dominioValido(d)) set.add(d);
  }
  if (set.size < minimo) throw new Error(`lista incompleta (${set.size} entradas)`);
  return set;
}
function claveUrl(valor) {
  try {
    const u = new URL(String(valor).trim());
    if (!["http:", "https:"].includes(u.protocol)) return null;
    const h = u.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostValido(h)) return null;
    return `${h}${u.port ? ":" + u.port : ""}${u.pathname === "/" ? "" : u.pathname}${u.search}`;
  } catch (e) {
    return null;
  }
}
async function cargarListas() {
  if (listasCache) return listasCache;
  listasCache = { pdb: null, pd: null, cert: null, op: null, pt: null, permitidos: new Set() };
  if (LP.habilitadas === false) return listasCache;
  const intentar = async (nombre, fn) => {
    try {
      return await fn();
    } catch (e) {
      console.log(`  Lista ${nombre} no disponible`);
      return null;
    }
  };
  listasCache.pdb = await intentar("de phishing A", async () => conjuntoDeDominios(await descargarTexto(RAW_PDB + "phishing-domains-ACTIVE.txt", 1e8), 5e4));
  listasCache.pd = await intentar("de phishing B", async () => conjuntoDeDominios(await descargarTexto(RAW_PD + "list.txt", 5e7), 2e4));
  listasCache.cert = await intentar("de phishing C", async () => conjuntoDeDominios(await descargarTexto("https://hole.cert.pl/domains/v2/domains.txt", 5e7), 1e3));
  listasCache.op = await intentar("de URLs de phishing B", async () => urlsYHosts((await descargarTexto("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", 2e7)).split("\n"), 50));
  if (PHISHTANK_KEY) listasCache.pt = await intentar("de URLs de phishing C", async () => urlsYHosts(await descargarCsvGz(`https://data.phishtank.com/data/${PHISHTANK_KEY}/online-valid.csv.gz`), 1e3));
  const permitidos = await intentar("de sitios permitidos", async () => JSON.parse(await descargarTexto(RAW_PD + "allow/allowlist.json", 1e7)));
  if (Array.isArray(permitidos)) permitidos.forEach((x) => {
    if (typeof x === "string") listasCache.permitidos.add(x.trim().toLowerCase());
  });
  return listasCache;
}
function urlsYHosts(lineas, minimo) {
  const urls = new Set(), hosts = new Set();
  for (const l of lineas) {
    const k = claveUrl(l);
    if (!k) continue;
    urls.add(k);
    const h = new URL(String(l).trim()).hostname.toLowerCase().replace(/\.$/, "");
    if (dominioValido(h) && !esHostSoloUrl(h)) hosts.add(h);
  }
  if (urls.size < minimo) throw new Error(`lista incompleta (${urls.size} entradas)`);
  return { urls, hosts };
}
async function descargarCsvGz(url) {
  const r = await fetch(url, { redirect: "follow", headers: { "User-Agent": "phishtank/antiphishingrd" }, signal: AbortSignal.timeout(18e4) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const texto = zlib.gunzipSync(Buffer.from(await r.arrayBuffer()), { maxOutputLength: 3e8 }).toString("utf8");
  return texto.split("\n").slice(1).map((l) => {
    const m = /^\d+,("(?:[^"]|"")*"|[^,]*)/.exec(l);
    return m ? m[1].replace(/^"|"$/g, "").replace(/""/g, '"') : "";
  });
}
async function consultarThreatFox(termino) {
  if (!URLHAUS_KEY || !termino || LP.indicadores === false) return { disponible: false, flagged: false };
  try {
    const r = await fetch("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      redirect: "error",
      headers: { "Auth-Key": URLHAUS_KEY, "Content-Type": "application/json" },
      body: JSON.stringify({ query: "search_ioc", search_term: termino, exact_match: true }),
      signal: AbortSignal.timeout(15e3)
    });
    if (!r.ok) return { disponible: false, flagged: false };
    const d = await r.json();
    if (d.query_status === "no_result") return { disponible: true, flagged: false };
    if (d.query_status !== "ok" || !Array.isArray(d.data)) return { disponible: false, flagged: false };
    const fuertes = d.data.filter((x) => x && String(x.ioc).toLowerCase() === String(termino).toLowerCase() && Number(x.confidence_level) >= 75);
    return { disponible: true, flagged: fuertes.length > 0 };
  } catch (e) {
    return { disponible: false, flagged: false };
  }
}
const TEXTO_REPORTES = "tiene reportes de phishing de los últimos 30 días en otra base";
let reportesRestantes = 10;
async function consultarReportesRecientes(domain, urlCompleta) {
  if (!PHISHSTATS_KEY || LP.reportesRecientes === false || reportesRestantes <= 0 || !hostValido(domain)) return { disponible: false, apoya: false };
  reportesRestantes--;
  const otro = domain.startsWith("www.") ? domain.slice(4) : `www.${domain}`;
  const filtro = ipPublica(domain) ? `(ip,eq,${domain})` : `(host,eq,${domain})~or(host,eq,${otro})`;
  try {
    const r = await fetch(`https://api.phishstats.info/api/phishing?_where=${filtro}&_sort=-id&_size=100`, {
      redirect: "error",
      headers: { "Accept": "application/json", "X-API-Key": PHISHSTATS_KEY },
      signal: AbortSignal.timeout(3e4)
    });
    if ([401, 403, 429].includes(r.status)) reportesRestantes = 0;
    if (!r.ok) return { disponible: false, apoya: false };
    const filas = await r.json();
    if (!Array.isArray(filas)) return { disponible: false, apoya: false };
    const sinWww = (h) => h.replace(/^www\./, "");
    const clave = urlCompleta ? claveUrl(urlCompleta) : null;
    const apoya = filas.some((f) => {
      const k = f && claveUrl(f.url);
      if (!k || !(Number(f.score) >= 5) || !(Date.now() - Date.parse(f.date) <= 30 * 864e5)) return false;
      return urlCompleta ? k === clave : sinWww(k.split(/[:/?]/)[0]) === sinWww(domain);
    });
    return { disponible: true, apoya };
  } catch (e) {
    return { disponible: false, apoya: false };
  }
}
async function cargarUrlsPdb() {
  if (urlsPdbCache !== null) return urlsPdbCache;
  urlsPdbCache = false;
  if (LP.habilitadas === false) return urlsPdbCache;
  try {
    const set = new Set();
    for (const l of (await descargarTexto(RAW_PDB + "phishing-links-ACTIVE.txt", 3e8)).split("\n")) {
      const k = claveUrl(l);
      if (k) set.add(k);
    }
    if (set.size >= 2e4) urlsPdbCache = set;
  } catch (e) {
    console.log("  Lista de URLs de phishing no disponible");
  }
  return urlsPdbCache;
}
const RANGO_SOLO_MANUAL = Number((CFG.sitiosMuyVisitados || {}).soloManualHastaRango) || 1e5;
let visitadosCache = null;
async function cargarVisitados() {
  if (visitadosCache !== null) return visitadosCache;
  visitadosCache = false;
  try {
    const r = await fetch("https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz", { redirect: "error", signal: AbortSignal.timeout(12e4) });
    if (!r.ok) throw new Error("sin respuesta");
    const texto = zlib.gunzipSync(Buffer.from(await r.arrayBuffer()), { maxOutputLength: 15e7 }).toString("utf8");
    const mapa = new Map();
    for (const l of texto.split("\n")) {
      const m = /^https?:\/\/([^,\/:]+)[^,]*,(\d+)/.exec(l);
      if (!m) continue;
      const h = m[1].toLowerCase().replace(/^www\./, "");
      const rango = Number(m[2]);
      if (!mapa.has(h) || mapa.get(h) > rango) mapa.set(h, rango);
    }
    if (mapa.size >= 3e5) visitadosCache = mapa;
  } catch (e) {
    console.log("  Lista de sitios más visitados no disponible");
  }
  return visitadosCache;
}
let visitadosRdCache = null;
async function cargarVisitadosRD() {
  if (visitadosRdCache !== null) return visitadosRdCache;
  visitadosRdCache = false;
  const hoy = new Date();
  for (const n of [1, 2, 3]) {
    const mes = new Date(Date.UTC(hoy.getUTCFullYear(), hoy.getUTCMonth() - n, 1)).toISOString().slice(0, 7).replace("-", "");
    try {
      const r = await fetch(`https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/country/do/${mes}.csv.gz`, { redirect: "error", signal: AbortSignal.timeout(6e4) });
      if (r.status === 404) continue;
      if (!r.ok) break;
      const texto = zlib.gunzipSync(Buffer.from(await r.arrayBuffer()), { maxOutputLength: 5e7 }).toString("utf8");
      const set = new Set(texto.split("\n").map((l) => (/^https?:\/\/(?:www\.)?([^,\/:]+)/.exec(l) || [])[1]).filter(Boolean));
      if (set.size >= 5e3) visitadosRdCache = set;
      break;
    } catch (e) {
      break;
    }
  }
  if (!visitadosRdCache) console.log("  Lista de sitios más visitados en el país no disponible");
  return visitadosRdCache;
}
async function rangoDeVisitas(domain) {
  const [mapa, setRd] = await Promise.all([cargarVisitados(), cargarVisitadosRD()]);
  const enRd = !!setRd && setRd.has(domain.replace(/^www\./, ""));
  if (!mapa) return { disponible: false, rango: null, enRd };
  const cadena = esHostingCompartido(domain) ? [domain] : cadenaDeDominio(domain);
  const candidatos = [domain.replace(/^www\./, ""), cadena[cadena.length - 1]].map((d) => mapa.get(d)).filter(Boolean);
  return { disponible: true, rango: candidatos.length ? Math.min(...candidatos) : null, enRd };
}
// ---- sitio legítimo vulnerado ----
// Fecha de registro por RDAP, con el directorio oficial de IANA. Sin dato
// devuelve null, que nunca equivale a "dominio antiguo".
let rdapCache = null;
const edades = new Map();
async function pedirJson(url) {
  const r = await fetch(url, { redirect: "error", headers: { "Accept": "application/rdap+json, application/json" }, signal: AbortSignal.timeout(1e4) });
  if (!r.ok) throw new Error(`http_${r.status}`);
  return r.json();
}
// En una plataforma la fecha es la de la plataforma, no la de quien creó el
// subdominio: no dice nada de él.
async function diasDeRegistro(domain) {
  if (esHostingCompartido(domain)) return null;
  const reg = dominioRegistrable(domain);
  if (edades.has(reg)) return edades.get(reg);
  let dias = null;
  try {
    if (!rdapCache) rdapCache = (await pedirJson("https://data.iana.org/rdap/dns.json")).services;
    const servicio = rdapCache.find((s) => Array.isArray(s) && Array.isArray(s[0]) && s[0].includes(reg.split(".").pop()));
    const base = servicio && servicio[1].find((b) => /^https:\/\/[a-z0-9.-]+\/[\w./-]*$/i.test(b));
    if (base) {
      const d = await pedirJson(`${base.replace(/\/?$/, "/")}domain/${encodeURIComponent(reg)}`);
      const alta = Date.parse((Array.isArray(d.events) && d.events.find((e) => e && e.eventAction === "registration") || {}).eventDate || "");
      if (alta > Date.UTC(1985, 0, 1) && alta <= Date.now()) dias = Math.floor((Date.now() - alta) / 864e5);
    }
  } catch (e) {
    console.log("  Fecha de registro no disponible");
  }
  edades.set(reg, dias);
  return dias;
}
const carpetaDe = (u) => new URL(u).pathname.replace(/[^/]*$/, "");
const DIAS_VULNERADO = 365;
// Un negocio con años de registrado y una sola página falsa adentro casi
// siempre fue hackeado: se bloquea esa página y el resto sigue abierto. Se
// bloquea completo si el nombre imita a alguien, si lo malo es la portada, si
// una fuente que revisa dominios lo señala o si ya hay otra carpeta con phishing.
function soloLaPagina({ domain, url, dias, listas, vt, urls }) {
  if (!url || new URL(url).pathname === "/" || !(dias > DIAS_VULNERADO)) return false;
  if (listas && (listas.phishdestroy || listas.certpl || listas.threatfox)) return false;
  if (vt && vt.disponible && vt.malicious >= 8) return false;
  const nombre = runHeuristics(extractHost(`http://${domain}/`));
  if (nombre.score >= 20 || nombre.paraRevision) return false;
  return ![...urls].some((u) => new URL(u).hostname === domain && carpetaDe(u) !== carpetaDe(url));
}
function reglaDominio({ vt, urlscan, gsb, listas, visitas, servidor, ia, reportes }) {
  const R = Object.assign({ minMotoresAntivirus: 3, motoresParaConfirmarConUnaFuente: 4 }, CFG.dominio || {});
  const motores = [];
  if (vt && vt.disponible && vt.malicious >= R.minMotoresAntivirus) motores.push(`${vt.malicious} motores antivirus lo marcan`);
  if (urlscan && urlscan.flagged) motores.push("un análisis en entorno aislado lo clasificó como malicioso");
  if (gsb && gsb.flagged) motores.push("un servicio de navegación segura lo marca como peligroso");
  if (listas && listas.threatfox && !listas.permitido) motores.push("una base de indicadores de amenazas lo tiene registrado con confianza alta");
  const enListas = listas && !listas.permitido && !listas.dominicano ? listas.deAcuerdo : 0;
  const fuerte = !!(vt && vt.disponible && vt.malicious >= R.motoresParaConfirmarConUnaFuente) || !!(gsb && gsb.flagged);
  const rango = visitas && visitas.rango;
  if (listas && listas.permitido) return { confirma: false, motores, freno: "figura en una lista de sitios reconocidos" };
  if (rango && rango <= RANGO_SOLO_MANUAL) return { confirma: false, motores, freno: "es uno de los sitios más visitados del mundo" };
  if (rango) return { confirma: motores.length >= 2, motores, freno: motores.length >= 2 ? null : "es un sitio muy visitado" };
  const sinVisitas = !!visitas && visitas.disponible === false;
  // Sin saber si es muy visitado, dos listas que se copian entre ellas no
  // alcanzan: tiene que verlo también algo que revisó la página.
  if (sinVisitas && !motores.length) return { confirma: false, motores, freno: "no se pudo comprobar si es un sitio muy visitado" };
  const varias = motores.length >= 2 || motores.length === 1 && enListas >= 1 || enListas >= 2;
  const indicador = !!(listas && listas.threatfox);
  const respaldo = !!(reportes && reportes.apoya) && (motores.length >= 1 || !!(ia && ia.apoya));
  const listaFirme = enListas >= 1 && !!listas.firme;
  const una = !!servidor || fuerte || !!(urlscan && urlscan.flagged) || indicador || listaFirme || !!(ia && (ia.bloquea || ia.apoya && (motores.length || enListas))) || respaldo;
  if (!varias && una && sinVisitas) return { confirma: false, motores, freno: "no se pudo comprobar si es un sitio muy visitado" };
  if (!varias && una && visitas && visitas.enRd && !fuerte) return { confirma: false, motores, freno: "se visita mucho desde el país y solo una fuente lo marca" };
  if (servidor && !motores.length && !enListas) motores.push(motivoServidor(servidor));
  if (ia && ia.apoya) motores.push("la revisión con IA lo considera malicioso");
  if (respaldo) motores.push(TEXTO_REPORTES);
  return { confirma: varias || una, motores, freno: null };
}
function cadenaDeDominio(domain) {
  const p = domain.split("."), out = [];
  for (let i = 0; i < p.length - 1; i++) {
    const d = p.slice(i).join(".");
    if (i > 0 && (esSufijoPublico(d) || SHARED_HOSTING_DOMAINS.includes(d))) break;
    out.push(d);
    if (esSufijoPublico(p.slice(i + 1).join("."))) break;
  }
  return out;
}
async function consultarPhishDestroyApi(domain) {
  if (LP.apiPhishDestroy === false) return null;
  try {
    const r = await fetch(`https://api.destroy.tools/v1/check?domain=${encodeURIComponent(domain)}`, { redirect: "error", signal: AbortSignal.timeout(1e4) });
    if (!r.ok) return null;
    const d = await r.json();
    if (!d || typeof d !== "object") return null;
    const listed = typeof d.listed_in === "string" ? d.listed_in : "";
    return { amenaza: d.threat === true && (listed === "confirmed" || listed === "confirmed_and_community"), permitido: d.whitelisted === true };
  } catch (e) {
    return null;
  }
}
async function consultarListasPublicas(domain, urlCompleta) {
  const L = await cargarListas();
  const dominicano = /\.do$/.test(domain);
  const k = urlCompleta ? claveUrl(urlCompleta) : null;
  const urlsPdb = urlCompleta ? await cargarUrlsPdb() : null;
  const tfUrl = urlCompleta ? await consultarThreatFox(urlCompleta) : null;
  const enAgregadas = !!k && (!!(urlsPdb && urlsPdb.has(k)) || !!(L.op && L.op.urls.has(k)) || !!(L.pt && L.pt.urls.has(k)));
  const urlesExactas = (enAgregadas ? 1 : 0) + (tfUrl && tfUrl.flagged ? 1 : 0);
  const base = { dominicano, permitido: false, phishingdb: false, phishdestroy: false, certpl: false, openphish: false, phishtank: false, threatfox: false, urlExacta: urlesExactas > 0, urlesExactas };
  if (ipPublica(domain)) {
    base.deAcuerdo = 0;
    return base;
  }
  const permitido = L.permitidos.has(domain);
  const cadena = esHostingCompartido(domain) ? [domain] : cadenaDeDominio(domain);
  const api = permitido ? null : await consultarPhishDestroyApi(domain);
  const res = Object.assign(base, { permitido: permitido || !!(api && api.permitido) });
  if (!res.permitido) {
    res.phishingdb = !!(L.pdb && cadena.some((d) => L.pdb.has(d)));
    res.phishdestroy = !!(L.pd && cadena.some((d) => L.pd.has(d)) || api && api.amenaza);
    res.certpl = !!(L.cert && cadena.some((d) => L.cert.has(d)));
    res.openphish = !!(L.op && L.op.hosts.has(domain));
    res.phishtank = !!(L.pt && L.pt.hosts.has(domain));
    if (!esHostSoloUrl(domain)) res.threatfox = (await consultarThreatFox(domain)).flagged;
  }
  res.firme = !!(L.pdb && L.pdb.has(domain)) || res.phishdestroy || res.certpl || res.openphish || res.phishtank;
  res.deAcuerdo = (res.phishingdb || res.openphish || res.phishtank ? 1 : 0) + (res.phishdestroy ? 1 : 0) + (res.certpl ? 1 : 0);
  return res;
}
function textoListas(l) {
  const n = [];
  if (l.phishingdb) n.push("lista pública de dominios de phishing");
  if (l.phishdestroy) n.push("lista curada de dominios de phishing");
  if (l.certpl) n.push("lista de un equipo nacional de respuesta a incidentes");
  if (l.openphish || l.phishtank) n.push(`lista pública de páginas de phishing activas${l.openphish && l.phishtank ? " (2)" : ""}`);
  if (l.threatfox) n.push("base de indicadores de amenazas");
  if (l.urlExacta) n.push(`lista de URLs de phishing o malware (URL exacta${l.urlesExactas > 1 ? `, ${l.urlesExactas} listas` : ""})`);
  return n.length ? n.join(", ") : "ninguna";
}
function leerLista(nombreArchivo) {
  try {
    return fs.readFileSync(nombreArchivo, "utf8").split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  } catch (e) {
    if (e.code === "ENOENT") return [];
    throw e;
  }
}
function asegurarCarpeta(nombreArchivo) {
  const dir = path.dirname(nombreArchivo);
  if (dir && dir !== ".") fs.mkdirSync(dir, { recursive: true });
}
const PLATAFORMAS_RAIZ = new Set([...SHARED_HOSTING_DOMAINS, ...SOLO_URL_DOMAINS, ...SHORTENERS]);
const RUTA_COMUN = /^(?:[a-z]{2}(?:[-_][a-z]{2})?|\d|u|d|e|r|s|g|file|files|folder|folders|drive|forms?|documents?|spreadsheets?|presentation|macros|view|viewform|edit|open|home|index(?:\.\w+)?|login|signin|signup|web|site|sites|app|pages?|personal|teams?|_layouts|share)$/i;
const NUBE_DE_TODOS = /^(?:s3|s3-website|s3-accelerate|execute-api|elb|ec2|lambda|dynamodb|sqs|sns|sts|monitoring|logs)[.-](?:[a-z0-9.-]+\.)?amazonaws\.com$|^s3\.amazonaws\.com$/;
// Una "URL exacta" que en realidad es la portada o una sección general de una
// plataforma (docs.google.com/forms, empresa.sharepoint.com) bloquearía a todos
// los que la usan: los firewall tratan cada entrada como el comienzo de la ruta.
function urlDemasiadoAmplia(u) {
  const x = new URL(u);
  const host = x.hostname.toLowerCase().replace(/\.$/, "").replace(/^www\./, "");
  if (x.search.length > 1) return false;
  const deTodos = PLATAFORMAS_RAIZ.has(host) || esSufijoPublico(host) || NUBE_DE_TODOS.test(host) || !!matchSufijo(host, ESPACIOS_DE_EMPRESA);
  return deTodos && x.pathname.split("/").filter(Boolean).every((t) => RUTA_COMUN.test(t));
}
function motivoParaRetirar(host, esUrl) {
  if (!hostValido(host)) return "formato inválido";
  if (dominioExcluidoPorPolitica(host)) return "excluido por política";
  if (esDominioDeConfianza(host)) return "proveedor reconocido";
  if (!esUrl && esHostSoloUrl(host)) return "plataforma compartida, solo se admite la URL exacta";
  return null;
}
function depurar(dominios, urls) {
  const retirados = [];
  for (const d of [...dominios]) {
    const motivo = motivoParaRetirar(d, false);
    if (motivo) {
      dominios.delete(d);
      retirados.push({ host: d, motivo });
    }
  }
  for (const u of [...urls]) {
    let host = "";
    try {
      host = new URL(u).hostname.toLowerCase();
    } catch (e) {
      host = "";
    }
    const motivo = motivoParaRetirar(host, true) || (urlDemasiadoAmplia(u) ? "portada o sección general de una plataforma compartida" : null);
    if (motivo) {
      urls.delete(u);
      retirados.push({ url: u, motivo });
    }
  }
  retirados.forEach((x) => console.log(`Se retira de las listas: ${x.host || x.url} (${x.motivo})`));
  return retirados;
}
function sinSubdominiosRepetidos(dominios) {
  const todos = new Set(dominios);
  return dominios.filter((d) => {
    const partes = d.split(".");
    for (let i = 1; i < partes.length - 1; i++) if (todos.has(partes.slice(i).join("."))) return false;
    return true;
  });
}
function urlParaFirewall(u) {
  const x = new URL(u);
  const host = x.hostname.toLowerCase().replace(/\.$/, "");
  const ruta = x.pathname + x.search;
  if (urlDemasiadoAmplia(u)) return null;
  const entrada = host + ruta;
  // "*" y "^" son comodines en PAN-OS: una URL que los traiga ampliaría el bloqueo.
  return entrada.length > 255 || /[*^]/.test(entrada) ? null : entrada;
}
function regenerarListasDerivadas(dominios, urlsCompletas) {
  const invalidos = dominios.filter((d) => !dominioValido(d));
  if (invalidos.length) console.log(`Descartados por formato inválido (no se publican): ${invalidos.length}`);
  dominios = dominios.filter(dominioValido);
  const plataformas = dominios.filter((d) => esHostSoloUrl(d));
  if (plataformas.length) console.log(`Excluidos por ser hosting compartido (solo URL exacta): ${plataformas.join(", ")}`);
  dominios = dominios.filter((d) => !esHostSoloUrl(d) && !dominioExcluidoPorPolitica(d));
  urlsCompletas = (urlsCompletas || []).filter((u) => urlValida(u) && !motivoParaRetirar(new URL(u).hostname.toLowerCase(), true) && !urlDemasiadoAmplia(u));
  const sinProtegidos = dominios.filter((d) => !esDominioDeConfianza(d));
  const excluidos = dominios.filter((d) => esDominioDeConfianza(d));
  if (excluidos.length) {
    console.log(`Excluidos por ser dominios de confianza (no se publican): ${excluidos.join(", ")}`);
  }
  const ordenados = [...new Set(sinProtegidos)].sort();
  const fecha = (new Date()).toISOString();
  asegurarCarpeta(CFG.archivos.blacklist);
  fs.writeFileSync(CFG.archivos.blacklist, ordenados.join("\n") + "\n");
  asegurarCarpeta(CFG.archivos.dnsRpz);
  const rpz = [
    `$TTL 300`,
    `@ SOA localhost. admin.localhost. (${Math.floor(Date.now() / 1e3)} 3600 600 86400 300)`,
    `  NS  localhost.`,
    `; Zona RPZ generada automaticamente por AntiPhishingRD (${fecha}). No editar a mano.`,
    ...ordenados.flatMap((d) => [`${d} CNAME .`, `*.${d} CNAME .`]),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.dnsRpz, rpz);
  asegurarCarpeta(CFG.archivos.unbound);
  const unbound = [
    `# Bloqueo nativo para Unbound (sin módulo RPZ). Generado por AntiPhishingRD (${fecha}).`,
    `# Inclúyelo en unbound.conf con: include: "/ruta/a/este/archivo"`,
    ...ordenados.map((d) => `local-zone: "${d}." always_nxdomain`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.unbound, unbound);
  asegurarCarpeta(CFG.archivos.pihole);
  const pihole = [
    `# Lista Pi-hole (formato hosts). Generado por AntiPhishingRD (${fecha}).`,
    ...ordenados.map((d) => `0.0.0.0 ${d}`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.pihole, pihole);
  asegurarCarpeta(CFG.archivos.adguard);
  const adguard = [
    `! Lista AdGuard Home (sintaxis adblock). Generado por AntiPhishingRD (${fecha}).`,
    `! Agregar en Filtros > Listas de bloqueo DNS > Agregar lista de bloqueo personalizada`,
    ...ordenados.map((d) => `||${d}^`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.adguard, adguard);
  asegurarCarpeta(CFG.archivos.dnsmasq);
  const dnsmasq = [
    `# Bloqueo para dnsmasq. Generado por AntiPhishingRD (${fecha}).`,
    `# Inclúyelo con: conf-file=/ruta/a/este/archivo (o colócalo en /etc/dnsmasq.d/)`,
    ...ordenados.map((d) => `address=/${d}/0.0.0.0`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.dnsmasq, dnsmasq);
  asegurarCarpeta(CFG.archivos.firewall);
  const fw = [
    `# Feed de dominios bloqueados para pfSense (pfBlockerNG DNSBL) y OPNsense`,
    `# (bloqueador de dominios de Unbound). Generado por AntiPhishingRD (${fecha}).`,
    ...ordenados,
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.firewall, fw);
  const archivoSubdominios = CFG.archivos.subdominios || "firewall/dominios-y-subdominios.txt";
  asegurarCarpeta(archivoSubdominios);
  fs.writeFileSync(archivoSubdominios, ordenados.flatMap((d) => [d, `*.${d}`]).join("\n") + "\n");
  asegurarCarpeta(CFG.archivos.mikrotik);
  const mikrotik = [
    `# Script RouterOS. Generado por AntiPhishingRD (${fecha}).`,
    `# Importar con: /import file-name=mikrotik-antiphishingrd.rsc`,
    `/ip dns static`,
    `remove [find comment="AntiPhishingRD"]`,
    ...ordenados.map((d) => `add name=${d} type=A address=0.0.0.0 comment="AntiPhishingRD"`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.mikrotik, mikrotik);
  asegurarCarpeta(CFG.archivos.squid);
  const squid = [
    `# ACL dstdomain para Squid. Generado por AntiPhishingRD (${fecha}).`,
    `# En squid.conf: acl antiphishingrd dstdomain "/ruta/a/este/archivo"`,
    `#                http_access deny antiphishingrd`,
    ...sinSubdominiosRepetidos(ordenados).map((d) => `.${d}`),
    ""
  ].join("\n");
  fs.writeFileSync(CFG.archivos.squid, squid);
  if (CFG.archivos.blacklistUrls) {
    const urlsOrdenadas = [...new Set(urlsCompletas || [])].sort();
    asegurarCarpeta(CFG.archivos.blacklistUrls);
    fs.writeFileSync(CFG.archivos.blacklistUrls, urlsOrdenadas.join("\n") + "\n");
    const archivoUrlsFirewall = CFG.archivos.urlsSinProtocolo || "firewall/urls-sin-protocolo.txt";
    asegurarCarpeta(archivoUrlsFirewall);
    const entradas = [...new Set(urlsOrdenadas.map(urlParaFirewall).filter(Boolean))].sort();
    fs.writeFileSync(archivoUrlsFirewall, entradas.join("\n") + "\n");
  }
}
const PLAN_FILE = path.join(require("os").tmpdir(), "antiphishingrd-plan-issues.json");
const ESTADO_FILE = "estado/revisiones-pendientes.json";
const CORREGIDOS_FILE = "corregidos.txt";
const dePublico = (issue) => tieneEtiqueta(issue, "reporte-publico");
const HORAS_ENTRE_REVISIONES = Number(CFG.revisarPendientesCadaHoras ?? CFG.horasCooldownRevision) || 4;
const DIAS_MAX_REVISION = Number(CFG.dejarDeRevisarTrasDias ?? CFG.diasParaDescartarSinConfirmar) || 7;
function leerEstado() {
  try {
    const e = JSON.parse(fs.readFileSync(ESTADO_FILE, "utf8"));
    return e && typeof e === "object" ? e : {};
  } catch (e) {
    return {};
  }
}
function guardarEstado(estado) {
  fs.mkdirSync(path.dirname(ESTADO_FILE), { recursive: true });
  const ordenado = {};
  Object.keys(estado).sort((a, b) => Number(a) - Number(b)).forEach((k) => {
    ordenado[k] = estado[k];
  });
  fs.writeFileSync(ESTADO_FILE, JSON.stringify(ordenado, null, 2) + "\n");
}
const deVigilancia = (issue) => tieneEtiqueta(issue, "vigilancia-marcas");
const horasDeEspera = (issue) => deVigilancia(issue) ? 24 : HORAS_ENTRE_REVISIONES;
function motivoParaEsperar(registro, ahora, horas = HORAS_ENTRE_REVISIONES) {
  if (!registro) return null;
  if (registro.vencido) return "vencido";
  const desde = Date.parse(registro.ultima || "") || 0;
  if (ahora - desde < horas * 36e5) return "reciente";
  return null;
}
function textoPendiente(issue) {
  return `El sistema lo vuelve a verificar solo cada ${horasDeEspera(issue)} horas mientras siga abierto (durante ${DIAS_MAX_REVISION} días), y lo publica en cuanto una fuente externa lo detecte.`;
}
const conRuta = (u) => u && new URL(u).pathname !== "/" ? u : void 0;
async function pedirIA(issue, domain, url, scan, externas, yaConfirmado) {
  if (detectadoPorIA(issue)) return null;
  try {
    const heur = runHeuristics(extractHost(url || `http://${domain}/`));
    const v = await revisionIA.revisar({ numero: issue.number, domain, url, escaneo: scan.escaneo, redirige: scan.redirigido, heur, externas, yaConfirmado: yaConfirmado || deVigilancia(issue) });
    if (v) console.log(`  ${revisionIA.describir(v)}`);
    return v;
  } catch (e) {
    console.log("  Revisión con IA: no se pudo completar");
    return null;
  }
}
const lineasIA = (ia) => ia ? ["", revisionIA.describir(ia)] : [];
const avisoDuda = (ia) => ia && ia.duda ? ["", "⚠️ La revisión con IA lo ve legítimo. Conviene mirarlo: si es un error, abre un reporte de falso positivo."] : [];
const etiquetasIA = (ia, porIA) => [...porIA ? ["confirmado-ia"] : [], ...ia && ia.duda ? ["posible-falso-positivo"] : []];
async function planificar() {
  if (!GITHUB_TOKEN || !OWNER || !REPO) {
    console.log("Faltan credenciales de GitHub en el entorno, nada que hacer.");
    return;
  }
  console.log(`Verificaciones con clave: motores antivirus ${VT_KEY ? "sí" : "NO"} · base de datos de malware ${URLHAUS_KEY ? "sí" : "NO"} · entorno aislado ${URLSCAN_KEY ? "sí" : "NO"} · navegación segura ${GSB_KEY ? "sí" : "NO"} · indicadores de amenazas ${URLHAUS_KEY ? "sí" : "NO"} · revisión con IA ${revisionIA.activa() ? "sí" : "NO"} · reportes recientes ${PHISHSTATS_KEY ? "sí" : "NO (opcional)"} · lista de phishing verificada por la comunidad ${PHISHTANK_KEY ? "sí" : "NO (opcional)"}`);
  const dominiosActuales = leerLista(CFG.archivos.blacklist);
  const setActual = new Set(dominiosActuales);
  const urlsActuales = new Set(CFG.archivos.blacklistUrls ? leerLista(CFG.archivos.blacklistUrls) : []);
  const corregidos = new Set(leerLista(CORREGIDOS_FILE));
  let cambioCorregidos = false;
  let huboCambios = false;
  let huboCambiosUrls = false;
  const acciones = [];
  const pendientesSupabase = [];
  const pasados = pasarPlataformasADominio(setActual, urlsActuales);
  if (pasados.urls) huboCambiosUrls = true;
  if (pasados.dominios) huboCambios = true;
  for (const x of depurar(setActual, urlsActuales)) {
    if (x.host) huboCambios = true;
    else huboCambiosUrls = true;
    pendientesSupabase.push([x.host ? `host=eq.${encodeURIComponent(x.host)}` : `full_url=eq.${encodeURIComponent(x.url)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
  }
  for (const id of corregidos) {
    if (setActual.delete(id)) huboCambios = true;
    if (urlsActuales.delete(id)) huboCambiosUrls = true;
  }
  const issues = (await listaDeIssuesReportados()).sort((a, b) => deVigilancia(a) - deVigilancia(b));
  console.log(`Issues de reporte a procesar: ${issues.length}`);
  const estado = leerEstado();
  const estadoAntes = JSON.stringify(estado);
  const ahora = Date.now();
  function saltarPorEstado(issue, domain, filtro) {
    if (issue.guardado) return false;
    const reg = estado[String(issue.number)];
    const motivo = motivoParaEsperar(reg, ahora, horasDeEspera(issue));
    if (motivo === "reciente") return true;
    if (motivo === "vencido") return true;
    if (reg && ahora - (Date.parse(reg.primera || "") || ahora) > DIAS_MAX_REVISION * (reg.falta ? 2 : 1) * 864e5) {
      reg.vencido = true;
      pendientesSupabase.push([filtro, { reportado_at: null }]);
      acciones.push({
        numero: issue.number,
        comentario: [
          `❌ **Descartado por falta de confirmación.** Pasaron ${DIAS_MAX_REVISION} días y ${reg.veces || 0} verificaciones sin que las fuentes externas confirmaran \`${domain}\`.`,
          "",
          `No se agregó a la blacklist. Si aparece nueva evidencia, repórtalo de nuevo o reabre este issue y agrégale la etiqueta \`aprobado-manual\` para forzar su publicación.`
        ].join("\n"),
        actualizacion: { state: "closed", title: `❌ Descartado (sin confirmar): ${domain}`, labels: ["reporte-dominio", "descartado"] }
      });
      return true;
    }
    return false;
  }
  function dejarParaLuego(issue) {
    const horas = issue.guardado ? GUARDADOS.horasEntreRevisiones : horasDeEspera(issue);
    const ultima = Date.now() - Math.max(0, horas - 1) * 36e5;
    const reg = issue.guardado ? historial[issue.id] : estado[String(issue.number)];
    if (!reg) return;
    reg.veces = Math.max(0, (Number(reg.veces) || 0) - 1);
    reg.ultima = issue.guardado ? ultima : new Date(ultima).toISOString();
    if (!issue.guardado) reg.falta = true;
  }
  function anotarVerificacion(issue, domain) {
    if (issue.guardado) {
      const h = historial[issue.id];
      historial[issue.id] = { ultima: Date.now(), veces: (h ? Number(h.veces) || 0 : 0) + 1 };
      revisados++;
      return false;
    }
    const k = String(issue.number);
    const prev = estado[k];
    estado[k] = { dominio: domain, primera: prev ? prev.primera : new Date(ahora).toISOString(), ultima: new Date(ahora).toISOString(), veces: (prev ? prev.veces || 0 : 0) + 1 };
    return !prev;
  }
  if (SOLO_ISSUE || VALIDAR_TODO) {
    for (const i of issues) {
      const r = estado[String(i.number)];
      if (r && !r.vencido) r.ultima = "1970-01-01T00:00:00.000Z";
    }
  }
  const historial = leerHistorial();
  let guardados = [], idsGuardados = null, revisados = 0;
  if (!SOLO_ISSUE) {
    const filas = await leerPendientesGuardados();
    if (!filas) console.log("Pendientes guardados: no se pudieron leer (faltan los secretos de Supabase o no respondió).");
    else {
      const abiertos = issues.flatMap((i) => [extraerDominio(i.body), extraerUrlCompleta(i.body)]).filter((x) => x && !(hostValido(x) && esHostSoloUrl(x)));
      const e = elegirPendientes(filas, { dominios: setActual, urls: urlsActuales, abiertos, historial, ahora, todo: VALIDAR_TODO });
      guardados = e.porValidar;
      idsGuardados = new Set(filas.map((f) => String(f.id)));
      for (const filtro of e.yaPublicados) pendientesSupabase.push([filtro, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
      console.log(`Pendientes guardados por validar: ${guardados.length}`);
    }
  }
  const antesGuardados = { dominios: new Set(setActual), urls: new Set(urlsActuales) };
  const limiteGuardados = (VALIDAR_TODO ? GUARDADOS.minutosManual : GUARDADOS.minutosPorPasada) * 6e4;
  let inicioGuardados = 0, ultimoGuardado = 0;
  for (const issue of [...issues, ...guardados]) {
    if (issue.guardado) {
      if (!inicioGuardados) {
        inicioGuardados = Date.now();
        antesGuardados.dominios = new Set(setActual);
        antesGuardados.urls = new Set(urlsActuales);
      }
      if (Date.now() - inicioGuardados >= limiteGuardados) break;
      const pausa = ultimoGuardado + 16e3 - Date.now();
      if (pausa > 0) await new Promise((r) => setTimeout(r, pausa));
      ultimoGuardado = Date.now();
    }
    const domain = extraerDominio(issue.body);
    if (!domain) {
      acciones.push({ numero: issue.number, comentario: 'No se pudo identificar el dominio en este reporte. Edítalo con el formato "Dominio: ejemplo.com" o ciérralo manualmente.' });
      continue;
    }
    const proveedor = esDominioDeConfianza(domain);
    if (proveedor) {
      pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
      acciones.push({
        numero: issue.number,
        comentario: [
          `🛡️ **Dominio protegido, no se procesa.** \`${domain}\` pertenece a ${proveedor}, un proveedor reconocido en la lista de exclusión.`,
          "",
          "Este dominio nunca se agrega a la blacklist automáticamente, sin importar el resultado de los motores externos. Esto protege contra reportes maliciosos que busquen bloquear un servicio legítimo. Si de verdad detectaste phishing alojado bajo este proveedor (por ejemplo, una página fraudulenta en un subdominio de hosting gratuito), repórtalo directamente al proveedor además de aquí."
        ].join("\n"),
        actualizacion: { state: "closed", title: `🛡️ Protegido: ${domain}`, labels: ["reporte-dominio", "dominio-protegido"] }
      });
      continue;
    }
    const politica = dominioExcluidoPorPolitica(domain);
    if (politica) {
      acciones.push({
        numero: issue.number,
        comentario: [
          `🛡️ **Excluido por política, no se procesa.** \`${domain}\` es ${politica}.`,
          "",
          'Por política del proyecto, este tipo de dominio nunca se agrega a la blacklist, sin importar el puntaje ni las etiquetas del issue (incluida "aprobado-manual").'
        ].join("\n"),
        actualizacion: { state: "closed", title: `🛡️ Excluido por política: ${domain}`, labels: ["reporte-dominio", "dominio-protegido"] }
      });
      continue;
    }
    const esIp = ipPublica(domain);
    const soloUrl = esHostSoloUrl(domain);
    const queEs = esIp ? "es una IP que puede alojar sitios legítimos" : "es una plataforma de hosting compartido";
    const urlBruta = extraerUrlCompleta(issue.body);
    const saneada = urlBruta ? sanearUrl(urlBruta) : null;
    const urlCompleta = saneada && urlValida(saneada.url, domain) ? saneada.url : null;
    const idCorregido = soloUrl ? urlCompleta : domain;
    if (corregidos.has(idCorregido)) {
      if (!tieneAprobacionManual(issue)) {
        pendientesSupabase.push([soloUrl ? `full_url=eq.${encodeURIComponent(urlCompleta)}` : `host=eq.${encodeURIComponent(domain)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
        acciones.push({
          numero: issue.number,
          comentario: `ℹ️ **No se bloquea.** Una persona ya revisó \`${idCorregido}\` y confirmó que era un falso positivo. Si cambió y ahora es peligroso, reabre este issue con la etiqueta \`aprobado-manual\`.`,
          actualizacion: { state: "closed", title: `ℹ️ Falso positivo confirmado: ${domain}`, labels: ["reporte-dominio", "corregido"] }
        });
        continue;
      }
      corregidos.delete(idCorregido);
      cambioCorregidos = true;
    }
    if (soloUrl && urlCompleta && urlDemasiadoAmplia(urlCompleta)) {
      pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlCompleta)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
      acciones.push({
        numero: issue.number,
        comentario: `🛡️ **No se bloquea.** \`${urlCompleta}\` es la portada o una sección general de una plataforma que usa mucha gente, no una página concreta. Si hay una página falsa ahí, repórtala con su enlace completo.`,
        actualizacion: { state: "closed", title: `🛡️ Plataforma compartida: ${domain}`, labels: ["reporte-dominio", "dominio-protegido"] }
      });
      continue;
    }
    if (tieneAprobacionManual(issue)) {
      if (soloUrl) {
        if (!urlCompleta) {
          acciones.push({ numero: issue.number, comentario: `Tiene la etiqueta \`aprobado-manual\`, pero \`${domain}\` ${queEs} y no se pudo leer la URL exacta en este reporte. Edítalo con el formato "URL analizada: https://..." para poder publicarlo.` });
          continue;
        }
        urlsActuales.add(urlCompleta);
        huboCambiosUrls = true;
        pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlCompleta)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
        acciones.push({
          numero: issue.number,
          comentario: [
            `✅ **Aprobado manualmente.** Se agrega la URL exacta \`${urlCompleta}\` a la lista de URLs bloqueadas.`,
            "",
            `⚠️ El dominio \`${domain}\` **no** se agrega a ningún archivo de DNS/firewall: ${queEs}.`
          ].join("\n"),
          actualizacion: { state: "closed", title: `✅ Confirmado: ${domain}`, labels: ["reporte-dominio", "confirmado", "solo-url", "aprobado-manual"] }
        });
      } else {
        setActual.add(domain);
        huboCambios = true;
        pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
        acciones.push({
          numero: issue.number,
          comentario: `✅ **Aprobado manualmente.** Se agrega \`${domain}\` a la blacklist pública, la zona DNS RPZ, la lista de Pi-hole y el alias de firewall.`,
          actualizacion: { state: "closed", title: `✅ Confirmado: ${domain}`, labels: ["reporte-dominio", "confirmado", "aprobado-manual"] }
        });
      }
      continue;
    }
    if (soloUrl) {
      if (!urlCompleta) {
        acciones.push({ numero: issue.number, comentario: `\`${domain}\` ${queEs}, pero no se pudo leer la URL exacta en este reporte. Edítalo con el formato "URL analizada: https://..." o ciérralo manualmente.` });
        continue;
      }
      if (urlsActuales.has(urlCompleta)) {
        pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlCompleta)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
        acciones.push({
          numero: issue.number,
          comentario: `La URL \`${urlCompleta}\` ya está publicada en la lista de URLs exactas, no se requiere ninguna acción adicional. \`${domain}\` en sí nunca se bloquea: ${queEs}.`,
          actualizacion: { state: "closed", title: `✅ Ya publicado: ${domain}`, labels: ["reporte-dominio", "ya-publicado", "solo-url"] }
        });
        continue;
      }
      if (saltarPorEstado(issue, domain, `full_url=eq.${encodeURIComponent(urlCompleta)}`)) continue;
      const primeraVezUrl = anotarVerificacion(issue, domain);
      console.log(`Verificando URL exacta ${urlCompleta} (${esIp ? "IP" : "hosting compartido"}: ${domain})…`);
      const [urlscan2, urlhaus, listasUrl, gsb2] = await Promise.all([
        consultarUrlscan(domain, urlCompleta),
        consultarUrlhaus(urlCompleta),
        consultarListasPublicas(domain, urlCompleta),
        consultarGoogleSafeBrowsing(urlCompleta)
      ]);
      console.log(`  Listas públicas: ${textoListas(listasUrl)}`);
      console.log(`  Entorno aislado: ${urlscan2.disponible ? urlscan2.malicious ? "MALICIOSO" : "sin indicios" : "no disponible"}`);
      console.log(`  Base de datos de malware: ${urlhaus.disponible ? urlhaus.encontrado ? `URL registrada${urlhaus.enLinea ? " y activa" : ""}` : "sin coincidencias" : "no disponible"}`);
      console.log(`  Navegación segura: ${gsb2.disponible ? gsb2.malicious ? "PELIGROSO" : "sin indicios" : "no disponible"}`);
      const datosUrl = { esIp, host: domain, url: urlCompleta, listasUrl, urlscan: urlscan2, urlhaus, vtUrl: VT_OMITIDO, vtIp: VT_OMITIDO, gsb: gsb2, servidor: origenDeteccion(issue) };
      let regla = reglaSoloUrl(datosUrl);
      if (!regla.confirma) regla = reglaSoloUrl(Object.assign(datosUrl, { vtUrl: await consultarVtRuta(`urls/${Buffer.from(urlCompleta).toString("base64url")}`) }));
      if (esIp && !regla.confirma && regla.votos.length === 1) regla = reglaSoloUrl(Object.assign(datosUrl, { vtIp: await consultarVtRuta(`ip_addresses/${domain}`) }));
      console.log(`  Motores antivirus (URL): ${textoVt(datosUrl.vtUrl)}`);
      if (esIp) console.log(`  Motores antivirus (IP): ${textoVt(datosUrl.vtIp)}`);
      const antesIA = regla.confirma;
      const ia = await pedirIA(issue, domain, urlCompleta, urlscan2, regla.votos.length, antesIA);
      if (ia) regla = reglaSoloUrl(Object.assign(datosUrl, { ia }));
      if (!regla.confirma && regla.votos.length === 1) regla = reglaSoloUrl(Object.assign(datosUrl, { reportes: await consultarReportesRecientes(domain, urlCompleta) }));
      const porIA = regla.confirma && (!antesIA || detectadoPorIA(issue));
      console.log(`  Regla solo URL: ${regla.votos.length} voto(s), ${regla.apoyo.length} apoyo(s) → ${regla.confirma ? "confirma" : "pendiente"}`);
      const seConfirma2 = regla.confirma;
      const incompleta2 = !seConfirma2 && !!(datosUrl.vtUrl.sinCupo || datosUrl.vtIp.sinCupo);
      if (incompleta2) dejarParaLuego(issue);
      if (seConfirma2) {
        urlsActuales.add(urlCompleta);
        huboCambiosUrls = true;
        pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlCompleta)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
        acciones.push({
          numero: issue.number,
          comentario: [
            `✅ **Confirmado automáticamente.** Se agrega la URL exacta \`${urlCompleta}\` a la lista de URLs bloqueadas.`,
            "",
            `Motivos: ${[...regla.votos, ...regla.apoyo].join("; ")}.`,
            ...lineasIA(ia),
            ...avisoDuda(ia),
            "",
            `⚠️ \`${domain}\` **no** se agrega a ningún archivo de DNS/firewall: ${queEs}, y bloquearlo completo afectaría a los demás sitios que aloja. La URL exacta solo sirve para proxies con soporte de URL completa (Squid con url_regex) o extensiones de navegador, no para DNS.`
          ].join("\n"),
          actualizacion: { state: "closed", title: `✅ Confirmado: ${domain}`, labels: ["reporte-dominio", "confirmado", "solo-url", ...etiquetasIA(ia, porIA)] }
        });
      } else if (primeraVezUrl) {
        acciones.push({
          numero: issue.number,
          comentario: [
            incompleta2 ? "⏳ **En revisión.** Se vuelve a comprobar solo." : "⏳ **Sin detección externa por ahora.** Ninguna fuente externa marca esta URL como maliciosa con fuerza suficiente.",
            ...lineasIA(ia),
            "",
            "No hace falta aprobarlo: en cuanto una fuente externa la detecte, se publica sola. Para publicarla antes, agrega la etiqueta `aprobado-manual`.",
            "",
            textoPendiente(issue)
          ].join("\n"),
          actualizacion: { title: `⏳ Pendiente de revisión: ${domain}`, labels: ["reporte-dominio", "revision-manual", "solo-url", ...conDeteccion(issue)] }
        });
      }
      continue;
    }
    if (setActual.has(domain)) {
      pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
      acciones.push({
        numero: issue.number,
        comentario: `El dominio \`${domain}\` ya está publicado en la blacklist, no se requiere ninguna acción adicional.`,
        actualizacion: { state: "closed", title: `✅ Ya publicado: ${domain}`, labels: ["reporte-dominio", "ya-publicado"] }
      });
      continue;
    }
    if (urlCompleta && urlsActuales.has(urlCompleta)) {
      pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlCompleta)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
      acciones.push({
        numero: issue.number,
        comentario: `La página \`${urlCompleta}\` ya está publicada en la lista de URLs exactas, no se requiere ninguna acción adicional.`,
        actualizacion: { state: "closed", title: `✅ Ya publicado: ${domain}`, labels: ["reporte-dominio", "ya-publicado", "solo-url"] }
      });
      continue;
    }
    if (saltarPorEstado(issue, domain, `host=eq.${encodeURIComponent(domain)}`)) continue;
    const primeraVez = anotarVerificacion(issue, domain);
    console.log(`Verificando ${domain}…`);
    const [urlscan, listasDom, gsb, visitas] = await Promise.all([
      consultarUrlscan(domain, conRuta(urlCompleta), deVigilancia(issue) ? 2 : 30),
      consultarListasPublicas(domain, null),
      consultarGoogleSafeBrowsing(`http://${domain}/`),
      rangoDeVisitas(domain)
    ]);
    console.log(`  Listas públicas: ${textoListas(listasDom)}`);
    console.log(`  Entorno aislado: ${urlscan.disponible ? urlscan.malicious ? "MALICIOSO" : "sin indicios" : "no disponible"}`);
    console.log(`  Navegación segura: ${gsb.disponible ? gsb.malicious ? "PELIGROSO" : "sin indicios" : "no disponible"}`);
    console.log(`  Visitas: ${visitas.disponible ? visitas.rango ? `entre los ${visitas.rango} más visitados` : "no figura" : "no disponible"}${visitas.enRd ? " · visitado desde el país" : ""}`);
    const datosDom = { vt: VT_OMITIDO, urlscan, gsb, listas: listasDom, visitas, servidor: origenDeteccion(issue) };
    let regla = reglaDominio(datosDom);
    if (!regla.confirma && !listasDom.permitido && !(visitas.rango && visitas.rango <= RANGO_SOLO_MANUAL)) regla = reglaDominio(Object.assign(datosDom, { vt: await consultarVirusTotal(domain) }));
    console.log(`  Motores antivirus: ${textoVt(datosDom.vt)}`);
    const antesIA = regla.confirma;
    const ia = listasDom.permitido || visitas.rango ? null : await pedirIA(issue, domain, urlCompleta, urlscan, regla.motores.length + listasDom.deAcuerdo, antesIA);
    if (ia) regla = reglaDominio(Object.assign(datosDom, { ia }));
    if (!regla.confirma && !regla.freno && !visitas.rango && (regla.motores.length || ia && ia.apoya)) regla = reglaDominio(Object.assign(datosDom, { reportes: await consultarReportesRecientes(domain, null) }));
    const porIA = regla.confirma && (!antesIA || detectadoPorIA(issue));
    console.log(`  Regla de dominio: ${regla.motores.length} motor(es), ${listasDom.deAcuerdo} lista(s) → ${regla.confirma ? "confirma" : "pendiente"}`);
    const seConfirma = regla.confirma;
    const incompleta = !seConfirma && !!datosDom.vt.sinCupo;
    if (incompleta) dejarParaLuego(issue);
    const pagina = seConfirma && conRuta(urlCompleta);
    if (pagina && !corregidos.has(pagina) && soloLaPagina({ domain, url: pagina, dias: await diasDeRegistro(domain), listas: listasDom, vt: datosDom.vt, urls: urlsActuales })) {
      console.log("  Alcance: sitio con más de un año, se bloquea solo la página.");
      urlsActuales.add(pagina);
      huboCambiosUrls = true;
      const visible = pagina.replace(/[?#].*$/, "");
      // La fila deja de ser del dominio: otra página del mismo sitio se registra aparte.
      pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}&clave=eq.${encodeURIComponent(domain)}`, { verdict: "malicious", estado_confirmacion: "confirmado", ...visible.length <= 300 ? { url_publica: visible, clave: visible } : {} }]);
      acciones.push({
        numero: issue.number,
        comentario: [
          `✅ **Confirmado automáticamente.** Se agrega la URL exacta \`${pagina}\` a la lista de URLs bloqueadas.`,
          "",
          `⚠️ \`${domain}\` **no** se bloquea completo: lleva más de un año registrado y solo se detectó una página, así que parece un sitio legítimo vulnerado. Si el sitio entero es falso, reabre este issue con la etiqueta \`aprobado-manual\`.`,
          "",
          `Motivos: ${[...regla.motores, ...listasDom.deAcuerdo ? [`figura en: ${textoListas(listasDom)}`] : []].join("; ")}.`,
          ...lineasIA(ia),
          ...avisoDuda(ia)
        ].join("\n"),
        actualizacion: { state: "closed", title: `✅ Confirmado (solo la página): ${domain}`, labels: ["reporte-dominio", "confirmado", "solo-url", ...etiquetasIA(ia, porIA)] }
      });
    } else if (seConfirma) {
      setActual.add(domain);
      huboCambios = true;
      pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}`, { verdict: "malicious", estado_confirmacion: "confirmado" }]);
      acciones.push({
        numero: issue.number,
        comentario: `✅ **Confirmado automáticamente.** Se agrega \`${domain}\` a la blacklist pública, la zona DNS RPZ, la lista de Pi-hole y el alias de firewall.\n\nMotivos: ${[...regla.motores, ...listasDom.deAcuerdo ? [`figura en: ${textoListas(listasDom)}`] : []].join("; ")}.${[...lineasIA(ia), ...avisoDuda(ia)].map((l) => "\n" + l).join("")}`,
        actualizacion: { state: "closed", title: `✅ Confirmado: ${domain}`, labels: ["reporte-dominio", "confirmado", ...etiquetasIA(ia, porIA)] }
      });
    } else if (primeraVez) {
      acciones.push({
        numero: issue.number,
        comentario: [
          incompleta && !regla.freno ? "⏳ **En revisión.** Se vuelve a comprobar solo." : `⏳ **No se publica por ahora.** ${regla.freno ? `Se detiene por precaución: ${regla.freno}.` : "Ninguna fuente externa lo marca como malicioso con fuerza suficiente."}`,
          ...lineasIA(ia),
          "",
          "No hace falta aprobarlo: se vuelve a comprobar solo y, si la detección lo permite, se publica. Para publicarlo antes, agrega la etiqueta `aprobado-manual`.",
          "",
          textoPendiente(issue)
        ].join("\n"),
        actualizacion: { title: `⏳ Pendiente de revisión: ${domain}`, labels: ["reporte-dominio", "revision-manual", ...conDeteccion(issue)] }
      });
    }
  }
  if (guardados.length) {
    const nuevos = [...[...setActual].filter((d) => !antesGuardados.dominios.has(d)), ...[...urlsActuales].filter((u) => !antesGuardados.urls.has(u))];
    const resumen = `Pendientes guardados: ${revisados} validados, ${nuevos.length} pasan a la blacklist, ${guardados.length - revisados} quedan para la siguiente pasada.`;
    console.log(resumen);
    if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${resumen}\n${nuevos.map((x) => `\n- \`${x}\``).join("")}\n\n`);
  }
  const issuesFP = await listaDeIssuesFalsosPositivos();
  if (issuesFP.length) console.log(`Reportes de falso positivo a procesar: ${issuesFP.length}`);
  for (const issue of issuesFP) {
    const domain = extraerDominio(issue.body);
    if (!domain) continue;
    const urlBruta = extraerUrlCompleta(issue.body);
    const saneada = urlBruta ? sanearUrl(urlBruta) : null;
    const urlFP = saneada && urlValida(saneada.url, domain) ? saneada.url : null;
    const esUrlExacta = (esHostSoloUrl(domain) || esSoloUrl(issue.body) && urlsActuales.has(urlFP)) && !!urlFP;
    const id = esUrlExacta ? urlFP : domain;
    const enLaLista = esUrlExacta ? urlsActuales.has(urlFP) : setActual.has(domain);
    if (!enLaLista && dePublico(issue) && !(esHostSoloUrl(domain) && !urlFP)) {
      const aprobado = tieneAprobacionManual(issue);
      if (aprobado) {
        corregidos.add(id);
        cambioCorregidos = true;
        pendientesSupabase.push([esUrlExacta ? `full_url=eq.${encodeURIComponent(urlFP)}` : `host=eq.${encodeURIComponent(domain)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
      } else if (ahora - (Date.parse(issue.created_at || "") || ahora) < DIAS_MAX_REVISION * 864e5) continue;
      acciones.push({
        numero: issue.number,
        comentario: aprobado ? `✅ **Falso positivo confirmado.** \`${id}\` no estaba en la blacklist y ya no entrará por su cuenta.` : `❌ **Descartado por falta de confirmación.** Pasaron ${DIAS_MAX_REVISION} días y nadie confirmó que \`${id}\` sea un falso positivo. No está en la blacklist.`,
        actualizacion: { state: "closed", title: aprobado ? `✅ Falso positivo confirmado: ${domain}` : `❌ Descartado: ${domain}`, labels: ["falso-positivo", aprobado ? "corregido" : "descartado"] }
      });
      continue;
    }
    if (!enLaLista) {
      acciones.push({
        numero: issue.number,
        comentario: `${esUrlExacta ? `La URL \`${urlFP}\`` : `El dominio \`${domain}\``} no está (o ya no está) en la lista: no hay nada que quitar.`,
        actualizacion: { state: "closed", title: `ℹ️ Ya no estaba en la lista: ${domain}`, labels: ["falso-positivo", "ya-resuelto"] }
      });
      continue;
    }
    let quitar = tieneAprobacionManual(issue);
    let motivo = quitar ? "✅ **Aprobado manualmente.**" : "";
    if (!quitar) {
      const creado = Date.parse(issue.created_at || "") || ahora;
      if (tieneEtiqueta(issue, "revision-manual") && ahora - creado >= DIAS_MAX_REVISION * 864e5) {
        acciones.push({
          numero: issue.number,
          comentario: [
            dePublico(issue) ? `❌ **Descartado por falta de confirmación.** Pasaron ${DIAS_MAX_REVISION} días y nadie confirmó que \`${id}\` sea un falso positivo.` : `❌ **Descartado por falta de confirmación.** Pasaron ${DIAS_MAX_REVISION} días desde este reporte de falso positivo y al menos una fuente externa sigue marcando \`${id}\` como malicioso.`,
            "",
            `Por precaución, \`${id}\` **sigue bloqueado**. Si estás seguro de que es un falso positivo, reabre este issue y agrégale la etiqueta \`aprobado-manual\` para forzar la remoción.`
          ].join("\n"),
          actualizacion: { state: "closed", title: `❌ Descartado (sigue bloqueado): ${id}`, labels: ["falso-positivo", "descartado"] }
        });
        continue;
      }
      if (dePublico(issue) && tieneEtiqueta(issue, "revision-manual")) continue;
      const actualizado = Date.parse(issue.updated_at || "") || 0;
      if (!SOLO_ISSUE && tieneEtiqueta(issue, "revision-manual") && ahora - actualizado < HORAS_ENTRE_REVISIONES * 36e5) {
        console.log(`  Falso positivo en espera (cada ${HORAS_ENTRE_REVISIONES} h).`);
        continue;
      }
      console.log(`Re-verificando falso positivo ${esUrlExacta ? "(URL exacta)" : ""}…`);
      let resultados;
      if (esUrlExacta) {
        const R = Object.assign({ vtUrlMinMotores: 3 }, CFG.soloUrl || {});
        const [urlscan, urlhaus, gsb] = await Promise.all([
          consultarUrlscan(domain, urlFP),
          consultarUrlhaus(urlFP),
          consultarGoogleSafeBrowsing(urlFP)
        ]);
        const otros = [urlscan, urlhaus, gsb];
        const vtUrl = otros.some((r) => r && r.flagged) ? VT_OMITIDO : await consultarVtRuta(`urls/${Buffer.from(urlFP).toString("base64url")}`, { falsoPositivo: true });
        resultados = [Object.assign({}, vtUrl, { flagged: vtUrl.disponible && vtUrl.malicious >= R.vtUrlMinMotores }), ...otros];
      } else {
        const otros = await Promise.all([consultarUrlscan(domain), consultarGoogleSafeBrowsing(`http://${domain}/`)]);
        resultados = [otros.some((r) => r && r.flagged) ? VT_OMITIDO : await consultarVirusTotal(domain, { falsoPositivo: true }), ...otros];
      }
      if (resultados[0].sinCupo) {
        console.log("  Falso positivo en espera: queda para la próxima pasada.");
        continue;
      }
      const disponibles = resultados.filter((r) => r && r.disponible);
      const siguen = disponibles.filter((r) => r.flagged);
      const suficiente = disponibles.length >= 2 || !!(resultados[0] && resultados[0].disponible && !resultados[0].sinAnalisis);
      if (!siguen.length && !suficiente) continue;
      if (!siguen.length && dePublico(issue)) {
        acciones.push({
          numero: issue.number,
          comentario: `🔎 **Verificado de nuevo.** ${disponibles.length === 1 ? "La fuente externa consultada ya no lo marca" : `Las ${disponibles.length} fuentes externas consultadas ya no lo marcan`} como malicioso. Lo pidió un visitante del sitio, así que falta que una persona lo confirme: agrega la etiqueta \`aprobado-manual\` para quitarlo de todas las listas.`,
          actualizacion: { title: `⏳ Falta confirmar: ${domain}`, labels: ["falso-positivo", "revision-manual"] }
        });
        continue;
      }
      if (!siguen.length) {
        quitar = true;
        motivo = `🔎 **Verificado de nuevo.** Las ${disponibles.length} fuente(s) externa(s) consultada(s) ya no lo marcan como malicioso.`;
      } else {
        acciones.push({
          numero: issue.number,
          comentario: [
            `⏳ **No se quita automáticamente todavía.** ${siguen.length} de ${disponibles.length} fuente(s) externa(s) lo siguen marcando como malicioso.`,
            "",
            "Si estás seguro de que es un falso positivo, agrega la etiqueta `aprobado-manual` (o `confirmado`) a este issue para quitarlo en la próxima ejecución."
          ].join("\n"),
          actualizacion: { title: `⏳ Pendiente de revisión: ${domain}`, labels: ["falso-positivo", "revision-manual"] }
        });
        continue;
      }
    }
    if (tieneAprobacionManual(issue)) {
      corregidos.add(id);
      cambioCorregidos = true;
    }
    if (esUrlExacta) {
      urlsActuales.delete(urlFP);
      huboCambiosUrls = true;
      pendientesSupabase.push([`full_url=eq.${encodeURIComponent(urlFP)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
      acciones.push({
        numero: issue.number,
        comentario: `${motivo} Se retira la URL exacta \`${urlFP}\` de la lista de URLs bloqueadas.`,
        actualizacion: { state: "closed", title: `✅ Removido: ${urlFP}`, labels: ["falso-positivo", "removido"] }
      });
    } else {
      setActual.delete(domain);
      huboCambios = true;
      pendientesSupabase.push([`host=eq.${encodeURIComponent(domain)}`, { verdict: "safe", estado_confirmacion: "seguro" }]);
      acciones.push({
        numero: issue.number,
        comentario: `${motivo} Se retira \`${domain}\` de la blacklist pública, la zona DNS RPZ, la lista de Pi-hole y el alias de firewall.`,
        actualizacion: { state: "closed", title: `✅ Removido: ${domain}`, labels: ["falso-positivo", "removido"] }
      });
    }
  }
  if (cambioCorregidos) fs.writeFileSync(CORREGIDOS_FILE, [...corregidos].sort().join("\n") + "\n");
  if (huboCambios || huboCambiosUrls) {
    regenerarListasDerivadas([...setActual], [...urlsActuales]);
    console.log("Listas regeneradas con los nuevos dominios/URLs confirmados.");
  } else {
    console.log("Ningún dominio ni URL nuevo fue confirmado en esta pasada.");
  }
  if (!SOLO_ISSUE) {
    const abiertos = new Set(issues.map((i) => String(i.number)));
    if (idsGuardados) {
      revisionIA.olvidarCerrados(new Set([...abiertos, ...[...idsGuardados].map((id) => `g${id}`)]));
      for (const id of Object.keys(historial)) if (!idsGuardados.has(id)) delete historial[id];
      if (Object.keys(historial).length || fs.existsSync(GUARDADOS_FILE)) {
        fs.mkdirSync(path.dirname(GUARDADOS_FILE), { recursive: true });
        fs.writeFileSync(GUARDADOS_FILE, JSON.stringify(historial, null, 1) + "\n");
      }
    }
    Object.keys(estado).forEach((k) => {
      if (!abiertos.has(k)) delete estado[k];
    });
  }
  for (let i = acciones.length - 1; i >= 0; i--) if (typeof acciones[i].numero !== "number") acciones.splice(i, 1);
  acciones.filter((a) => a.actualizacion && a.actualizacion.state === "closed").forEach((a) => {
    delete estado[String(a.numero)];
  });
  const vigilados = new Set(issues.filter(deVigilancia).map((i) => i.number));
  for (const a of acciones) if (vigilados.has(a.numero) && a.actualizacion && a.actualizacion.labels) a.actualizacion.labels.push("vigilancia-marcas");
  const publicos = new Set(issuesFP.filter(dePublico).map((i) => i.number));
  for (const a of acciones) if (publicos.has(a.numero) && a.actualizacion && a.actualizacion.labels) a.actualizacion.labels.push("reporte-publico");
  if (JSON.stringify(estado) !== estadoAntes) guardarEstado(estado);
  fs.writeFileSync(PLAN_FILE, JSON.stringify({ acciones, supabase: pendientesSupabase }, null, 2));
  console.log(`Plan de ${acciones.length} acción(es) sobre issues guardado (se aplica después de publicar).`);
}
async function aplicarPlan() {
  if (!fs.existsSync(PLAN_FILE)) {
    console.log("No hay ningún plan de acciones pendiente que aplicar.");
    return;
  }
  const plan = JSON.parse(fs.readFileSync(PLAN_FILE, "utf8"));
  const acciones = Array.isArray(plan) ? plan : plan.acciones || [];
  for (const [filtro, cambios] of plan.supabase || []) await sincronizarSupabase(filtro, cambios);
  for (const a of acciones) {
    if (a.comentario) await comentarIssue(a.numero, a.comentario);
    if (a.actualizacion) await actualizarIssue(a.numero, a.actualizacion);
  }
  fs.unlinkSync(PLAN_FILE);
  console.log(`${acciones.length} acción(es) aplicadas sobre issues de GitHub.`);
}
function pasarPlataformasADominio(dominios, urls) {
  const cambios = { dominios: 0, urls: 0 };
  for (const u of [...urls]) {
    let host;
    try {
      host = new URL(u).hostname.toLowerCase();
    } catch (e) {
      continue;
    }
    if (!esHostingCompartido(host) || esHostSoloUrl(host)) continue;
    urls.delete(u);
    cambios.urls++;
    if (!dominioValido(host) || esDominioDeConfianza(host) || dominioExcluidoPorPolitica(host)) continue;
    if (!dominios.has(host)) {
      dominios.add(host);
      cambios.dominios++;
      console.log(`Plataforma con subdominio propio: se bloquea ${host} completo (antes solo la URL).`);
    }
  }
  return cambios;
}
async function resincronizar() {
  const dominios = leerLista(CFG.archivos.blacklist);
  const urls = CFG.archivos.blacklistUrls ? leerLista(CFG.archivos.blacklistUrls) : [];
  const setDominios = new Set(dominios.map((d) => d.toLowerCase())), setUrls = new Set(urls);
  pasarPlataformasADominio(setDominios, setUrls);
  depurar(setDominios, setUrls);
  regenerarListasDerivadas([...setDominios], [...setUrls]);
  console.log(`Listas regeneradas a partir de ${dominios.length} dominio(s) y ${urls.length} URL(s) ya existentes.`);
}
const modo = process.argv[2] || "todo";
if (require.main !== module) module.exports = { regenerarListasDerivadas, sinSubdominiosRepetidos, urlParaFirewall, urlDemasiadoAmplia, soloLaPagina, reglaDominio, reglaSoloUrl, depurar, motivoParaRetirar, claveUrl, elegirPendientes, mismoSitio, sinFuentes, extraerDominio, extraerUrlCompleta, dominioValido, esHostSoloUrl, dominioExcluidoPorPolitica, leerLista };
else (async () => {
  try {
    if (modo === "planificar") await planificar();
    else if (modo === "aplicar") await aplicarPlan();
    else if (modo === "resincronizar") await resincronizar();
    else {
      await planificar();
      await aplicarPlan();
    }
  } catch (err) {
    console.error("Error:", sinFuentes(err && err.message));
    process.exit(1);
  }
})();
