const fs = require("fs");
const path = require("path");
const { BRANDS, matchSufijo, dominioRegistrable, trustedDomainMatch, extractHost, runHeuristics } = require("./heuristica");
const { dominioValido, esHostSoloUrl, dominioExcluidoPorPolitica, leerLista, extraerDominio, sinFuentes } = require("./verificar-y-actualizar");
const CFG = JSON.parse(fs.readFileSync(path.join(__dirname, "marcas-vigiladas.json"), "utf8"));
const BLACKLIST = JSON.parse(fs.readFileSync(path.join(__dirname, "consenso.config.json"), "utf8")).archivos.blacklist;
const GITHUB_TOKEN = process.env.GITHUB_TOKEN;
const [OWNER, REPO] = (process.env.GITHUB_REPOSITORY || "").split("/");
const GH_ISSUES = `https://api.github.com/repos/${OWNER}/${REPO}/issues`;
const TODO = process.env.VIGILAR_TODO === "si";
const ESTADO_FILE = "estado/vigilancia-marcas.json";
const ETIQUETA = "vigilancia-marcas";
const HORA = 36e5, DIA = 864e5;
const MAX_BYTES = 4e7, MAX_COLA = 200, MAX_POR_TERMINO = 40, DIAS_MEMORIA = 90;
const AJUSTES = {
  horasEntreBusquedas: 8,
  terminosPorPasada: 3,
  segundosEntreBusquedas: 25,
  minutosPorPasada: 3,
  diasAtras: 120,
  reportesPorPasada: 3,
  reportesPorDia: 6,
  ...Object.fromEntries(Object.entries(CFG).filter(([, v]) => Number.isFinite(v) && v >= 0))
};
const objeto = (x) => x && typeof x === "object" && !Array.isArray(x) ? x : {};
const dominios = (x) => (Array.isArray(x) ? x : []).filter(dominioValido);
function leerMarcas(cfg = CFG) {
  const vistos = new Set(), out = [];
  for (const m of Array.isArray(cfg.marcas) ? cfg.marcas : []) {
    for (const t of Array.isArray(m.buscar) ? m.buscar : []) {
      if (typeof t !== "string" || !/^[a-z0-9][a-z0-9-]{3,41}$/.test(t) || vistos.has(t)) continue;
      vistos.add(t);
      out.push({ termino: t, marca: String(m.nombre || t).replace(/[^\p{L}\p{N} ().-]/gu, "").slice(0, 60), enBorde: m.enBorde === true, conIndicio: m.conIndicio === true, oficiales: dominios(m.oficiales) });
    }
  }
  return out;
}
const OFICIALES = [...BRANDS.flatMap((b) => b.oficiales), ...leerMarcas().flatMap((m) => m.oficiales), ...dominios(CFG.ignorar)];
const NOMBRES_OFICIALES = new Set(OFICIALES.map((h) => h.split(".")[0]));
const soloCambiaTerminacion = (h) => dominioRegistrable(h) === h && NOMBRES_OFICIALES.has(h.split(".")[0]);
function leerEstado() {
  let e = {};
  try {
    e = objeto(JSON.parse(fs.readFileSync(ESTADO_FILE, "utf8")));
  } catch (err) {
    e = {};
  }
  const limpio = (o) => Object.fromEntries(Object.entries(objeto(o)).filter(([h]) => dominioValido(h)));
  return { pausaHasta: Number(e.pausaHasta) || 0, terminos: objeto(e.terminos), fallos: objeto(e.fallos), cola: limpio(e.cola), vistos: limpio(e.vistos) };
}
function guardarEstado(e) {
  const ordenar = (o) => Object.fromEntries(Object.entries(o).sort(([a], [b]) => a < b ? -1 : 1));
  fs.mkdirSync(path.dirname(ESTADO_FILE), { recursive: true });
  fs.writeFileSync(ESTADO_FILE, JSON.stringify({ pausaHasta: e.pausaHasta, terminos: ordenar(e.terminos), fallos: ordenar(e.fallos), cola: ordenar(e.cola), vistos: ordenar(e.vistos) }, null, 1) + "\n");
}
function contiene(etiqueta, { termino, enBorde }) {
  if (!enBorde) return etiqueta.includes(termino);
  return etiqueta.split("-").some((p) => p.startsWith(termino) || p.endsWith(termino)) || etiqueta === termino;
}
function sitioDe(nombre, m) {
  const h = String(nombre || "").trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
  if (!dominioValido(h)) return null;
  const partes = h.split(".");
  for (let i = partes.length - 2; i >= 0; i--) if (contiene(partes[i], m)) return partes.slice(i).join(".");
  return null;
}
function protegido(h) {
  return !!(trustedDomainMatch(h) || matchSufijo(h, OFICIALES) || dominioExcluidoPorPolitica(h) || esHostSoloUrl(h));
}
const indicio = (h) => runHeuristics(extractHost(h)).paraRevision;
function extraerSitios(certificados, m, ahora) {
  const sitios = new Map();
  for (const c of certificados) {
    if (!c || typeof c !== "object") continue;
    const crudo = String(c.not_before || "");
    const desde = Date.parse(/(Z|[+-]\d\d:?\d\d)$/.test(crudo) ? crudo : `${crudo}Z`);
    if (!Number.isFinite(desde) || ahora - desde > AJUSTES.diasAtras * DIA) continue;
    for (const n of `${c.common_name || ""}\n${c.name_value || ""}`.split("\n").slice(0, 500)) {
      const h = sitioDe(n, m);
      if (h && !protegido(h) && (!m.conIndicio || indicio(h)) && !(sitios.get(h) >= desde)) sitios.set(h, desde);
    }
  }
  return sitios;
}
async function leerConTope(r) {
  const partes = [];
  let bytes = 0;
  for await (const t of r.body) {
    bytes += t.length;
    if (bytes > MAX_BYTES) throw new Error("respuesta demasiado grande");
    partes.push(t);
  }
  return Buffer.concat(partes).toString("utf8");
}
async function buscarCertificados(termino) {
  const q = encodeURIComponent(`${termino}%`);
  const r = await fetch(`https://crt.sh/?q=${q}&output=json&exclude=expired&deduplicate=Y`, {
    redirect: "error",
    headers: { "Accept": "application/json", "User-Agent": "AntiPhishingRD-vigilancia" },
    signal: AbortSignal.timeout(75e3)
  });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  const d = JSON.parse(await leerConTope(r));
  if (!Array.isArray(d)) throw new Error("respuesta no válida");
  return d;
}
async function issuesConEtiqueta(etiqueta, estado) {
  const todos = [];
  for (let page = 1; page <= 10; page++) {
    const r = await fetch(`${GH_ISSUES}?labels=${etiqueta}&state=${estado}&sort=created&direction=desc&per_page=100&page=${page}`, { headers: cabeceras() });
    if (!r.ok) throw new Error(`GitHub respondió ${r.status}`);
    const lote = await r.json();
    todos.push(...lote.filter((i) => !i.pull_request));
    if (lote.length < 100) break;
  }
  return todos;
}
function cabeceras() {
  return { "Authorization": `Bearer ${GITHUB_TOKEN}`, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28" };
}
async function leerReportados() {
  const propios = await issuesConEtiqueta(ETIQUETA, "all");
  const abiertos = await issuesConEtiqueta("reporte-dominio", "open");
  const hosts = new Set([...propios, ...abiertos].map((i) => extraerDominio(i.body)).filter(Boolean));
  const hoy = propios.filter((i) => Date.now() - Date.parse(i.created_at || "") < DIA).length;
  return { hosts, hoy };
}
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
async function buscar() {
  if (/^[1-9]\d*$/.test(process.env.SOLO_ISSUE_NUMERO || "")) return;
  const ahora = Date.now(), hoy = new Date(ahora).toISOString().slice(0, 10);
  const marcas = leerMarcas(), estado = leerEstado(), antes = JSON.stringify(estado);
  const enLista = new Set(leerLista(BLACKLIST));
  const { hosts: reportados } = await leerReportados();
  const activos = new Set(marcas.map((m) => m.termino));
  for (const grupo of [estado.terminos, estado.fallos]) for (const t of Object.keys(grupo)) if (!activos.has(t)) delete grupo[t];
  for (const [h, dia] of Object.entries(estado.vistos)) if (!(ahora - Date.parse(dia) < DIAS_MEMORIA * DIA)) delete estado.vistos[h];
  for (const h of Object.keys(estado.cola)) {
    if (!reportados.has(h) && !enLista.has(h) && !protegido(h)) continue;
    delete estado.cola[h];
    if (!protegido(h)) estado.vistos[h] = hoy;
  }
  const ultima = (m) => Date.parse(estado.terminos[m.termino] || "") || 0;
  const intento = (m) => Math.max(ultima(m), Date.parse(estado.fallos[m.termino] || "") || 0);
  const pendientes = marcas.filter((m) => TODO || ahora - ultima(m) >= AJUSTES.horasEntreBusquedas * HORA).sort((a, b) => intento(a) - intento(b)).slice(0, TODO ? marcas.length : AJUSTES.terminosPorPasada);
  let hechos = 0, intentos = 0, fallosSeguidos = 0, nuevos = 0, masNuevo = "";
  if (!TODO && ahora < estado.pausaHasta) console.log("Vigilancia de marcas: en pausa, el registro de certificados no respondió hace poco.");
  else {
    const limite = ahora + (TODO ? 15 : AJUSTES.minutosPorPasada) * 6e4;
    for (const m of pendientes) {
      if (Date.now() >= limite) break;
      if (intentos++) await esperar(AJUSTES.segundosEntreBusquedas * 1e3);
      let sitios;
      try {
        const certificados = await buscarCertificados(m.termino);
        sitios = extraerSitios(certificados, m, ahora);
        for (const c of certificados) {
          const dia = String(c && c.not_before).slice(0, 10);
          if (/^\d{4}-\d\d-\d\d$/.test(dia) && dia > masNuevo) masNuevo = dia;
        }
      } catch (e) {
        const saturado = /HTTP 429/.test(e && e.message);
        const motivo = sinFuentes(e && e.name === "TimeoutError" ? "tardó demasiado" : e && e.message);
        if (!saturado) estado.fallos[m.termino] = new Date().toISOString();
        if (!saturado && ++fallosSeguidos < 2) {
          console.log(`Vigilancia de marcas: una búsqueda no respondió (${motivo}). Se sigue con la siguiente.`);
          continue;
        }
        estado.pausaHasta = Date.now() + (saturado ? 20 * 6e4 : HORA);
        console.log(`Vigilancia de marcas: el registro de certificados no respondió (${motivo}). Se intenta de nuevo ${saturado ? "en 20 minutos" : "en una hora"}.`);
        break;
      }
      hechos++;
      fallosSeguidos = 0;
      estado.pausaHasta = 0;
      estado.terminos[m.termino] = new Date().toISOString();
      delete estado.fallos[m.termino];
      const recientes = [...sitios].sort((a, b) => b[1] - a[1]);
      let deTermino = 0;
      for (const [h, desde] of recientes) {
        if (h in estado.vistos) {
          estado.vistos[h] = hoy;
          continue;
        }
        if (enLista.has(h) || reportados.has(h)) {
          estado.vistos[h] = hoy;
          continue;
        }
        if (h in estado.cola || deTermino >= MAX_POR_TERMINO || Object.keys(estado.cola).length >= MAX_COLA) continue;
        estado.cola[h] = { marca: m.marca, termino: m.termino, desde: new Date(desde).toISOString().slice(0, 10) };
        deTermino++;
        nuevos++;
      }
    }
  }
  if (JSON.stringify(estado) !== antes) guardarEstado(estado);
  const resumen = `Vigilancia de marcas: ${hechos} nombre(s) buscados, ${nuevos} sitio(s) nuevos, ${Object.keys(estado.cola).length} en cola.${masNuevo ? ` Certificado más reciente: ${masNuevo}.` : ""}`;
  console.log(resumen);
  if (process.env.GITHUB_STEP_SUMMARY && (hechos || nuevos)) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${resumen}\n\n`);
}
function cuerpoReporte(h, { marca, termino, desde }) {
  return [
    `Dominio: ${h}`,
    `URL analizada: https://${h}/`,
    "Alcance del bloqueo: dominio-completo",
    `Marca vigilada: ${marca}`,
    `Certificado emitido: ${desde}`,
    "",
    `El nombre contiene \`${termino}\` y no está entre los sitios oficiales conocidos. **Parecerse a una marca no prueba nada:** solo se bloquea si una fuente externa o la revisión con IA lo confirma.`,
    "",
    "_Abierto por la vigilancia de marcas de AntiPhishingRD. Nadie lo ha reportado todavía._"
  ].join("\n");
}
async function reportar() {
  if (/^[1-9]\d*$/.test(process.env.SOLO_ISSUE_NUMERO || "")) return;
  const estado = leerEstado(), enLista = new Set(leerLista(BLACKLIST));
  if (!Object.keys(estado.cola).length) return;
  const { hosts, hoy } = await leerReportados();
  const cupo = Math.max(0, Math.min(AJUSTES.reportesPorPasada, AJUSTES.reportesPorDia - hoy));
  const riesgo = (h) => runHeuristics(extractHost(`https://${h}/`)).score - (soloCambiaTerminacion(h) ? 1e3 : 0);
  const elegidos = Object.entries(estado.cola).filter(([h]) => !hosts.has(h) && !enLista.has(h) && !protegido(h)).map(([h, d]) => {
    const marca = leerMarcas().find((m) => m.termino === objeto(d).termino);
    return marca && /^\d{4}-\d{2}-\d{2}$/.test(d.desde || "") ? { h, d: { marca: marca.marca, termino: marca.termino, desde: d.desde }, r: riesgo(h) } : null;
  }).filter(Boolean).sort((a, b) => b.r - a.r || (a.d.desde < b.d.desde ? 1 : -1)).slice(0, cupo);
  let creados = 0;
  for (const { h, d } of elegidos) {
    const r = await fetch(GH_ISSUES, { method: "POST", headers: cabeceras(), body: JSON.stringify({ title: `Vigilancia: ${h}`, body: cuerpoReporte(h, d), labels: ["reporte-dominio", "revision-manual", ETIQUETA] }) });
    if (!r.ok) {
      console.log(`Vigilancia de marcas: GitHub respondió ${r.status} al abrir un reporte.`);
      break;
    }
    creados++;
  }
  console.log(`Vigilancia de marcas: ${creados} reporte(s) abiertos.`);
}
if (require.main !== module) module.exports = { leerMarcas, sitioDe, protegido, extraerSitios, cuerpoReporte };
else (async () => {
  try {
    if (!GITHUB_TOKEN || !OWNER || !REPO) throw new Error("faltan credenciales de GitHub");
    if (process.argv[2] === "buscar") await buscar();
    else if (process.argv[2] === "reportar") await reportar();
    else throw new Error("uso: buscar | reportar");
  } catch (e) {
    console.error("Vigilancia de marcas:", sinFuentes(e && e.message));
    process.exit(1);
  }
})();
