// Centinela IIoT – lógica de la consola del analista (sin dependencias externas)
const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtE = (v) => v.toExponential(2);
const fmtN = (v) => v.toLocaleString("es-PE");
const fmtX = (v) => (v >= 1000 ? v.toExponential(1) : v.toFixed(1));

let MODELO = null, DATOS = null, FILTRADAS = [], PAGINA = 0;
const POR_PAGINA = 25;

// ---------------------------------------------------------------- estado del modelo
async function cargarEstado() {
  const est = $("#estado"), txt = $("#estado-texto");
  try {
    const r = await (await fetch("/api/estado")).json();
    if (!r.ok) throw new Error(r.error);
    MODELO = r;
    est.className = "estado ok";
    txt.textContent = `Modelo cargado · ${r.motor} · τ = ${r.tau.toExponential(3)}`;
    const v = r.config.versiones || {};
    const filas = [
      ["Archivo", r.modelo], ["Motor", r.motor], ["Umbral τ", r.tau.toExponential(4)],
      ["Entrada", `${r.k} atributos · matriz ${r.n}×${r.n}`], ["Parámetros", r.config.parametros ? fmtN(r.config.parametros) : "—"],
      ["Versión", r.config.version_modelo || "—"], ["Exportado", (r.config.fecha_exportacion || "—").replace("T", " ")],
      ["Entrenado con", v.tensorflow ? `TF ${v.tensorflow} · sklearn ${v.scikit_learn}` : "—"],
    ];
    if (r.metricas_referencia && r.metricas_referencia["TFP_%"] !== undefined) filas.push(["TFP de referencia", `${r.metricas_referencia["TFP_%"]} %`]);
    filas.push(["Wireshark (tshark)", r.captura && r.captura.tshark ? "tshark " + (((r.captura.version || "").match(/\d+\.\d+\.\d+/) || ["instalado"])[0]) : "no instalado (solo CSV)"]);
    if (!r.codificador) filas.push(["Aviso", "Falta codificador.json"]);
    $("#info-modelo").innerHTML = filas.map(([a, b]) => `<dt>${esc(a)}</dt><dd>${esc(b)}</dd>`).join("");
    $("#btn-muestra").disabled = !r.muestra;
    $("#btn-analizar").disabled = !$("#archivo").files.length;
  } catch (e) {
    est.className = "estado error";
    txt.textContent = "Modelo no disponible";
    $("#info-modelo").innerHTML = `<dt>Error</dt><dd>${esc(e.message)}</dd>`;
  }
}

// ---------------------------------------------------------------- carga de archivo
const zona = $("#zona"), entrada = $("#archivo");
["dragenter", "dragover"].forEach((ev) => zona.addEventListener(ev, (e) => { e.preventDefault(); zona.classList.add("sobre"); }));
["dragleave", "drop"].forEach((ev) => zona.addEventListener(ev, (e) => { e.preventDefault(); zona.classList.remove("sobre"); }));
zona.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) { entrada.files = e.dataTransfer.files; elegido(); } });
entrada.addEventListener("change", elegido);
function elegido() {
  const f = entrada.files[0];
  if (!f) return;
  $("#zona-texto").innerHTML = `<b>${esc(f.name)}</b><br><small>${(f.size / 1e6).toFixed(2)} MB · listo para analizar</small>`;
  $("#btn-analizar").disabled = !MODELO;
}

async function enviar(url, cuerpo) {
  $("#progreso").classList.remove("oculto"); $("#mensaje").classList.add("oculto");
  $("#progreso span").textContent = url.includes("pcap") ? "Extrayendo campos con tshark y analizando paquetes…" : "Analizando flujos…";
  $("#btn-analizar").disabled = $("#btn-muestra").disabled = true;
  try {
    const r = await fetch(url, { method: "POST", body: cuerpo });
    const j = await r.json();
    if (!r.ok) throw new Error(j.detail || r.statusText);
    mostrar(j);
  } catch (e) {
    $("#mensaje").textContent = "No se pudo analizar: " + e.message; $("#mensaje").classList.remove("oculto");
  } finally {
    $("#progreso").classList.add("oculto");
    $("#btn-analizar").disabled = !entrada.files.length; $("#btn-muestra").disabled = !(MODELO && MODELO.muestra);
  }
}
$("#btn-analizar").addEventListener("click", () => {
  const f = entrada.files[0], esPcap = /\.(pcap|pcapng|cap)$/i.test(f.name);
  const fd = new FormData(); fd.append("archivo", f); fd.append("max_filas", $("#max-filas").value);
  enviar(esPcap ? "/api/analizar-pcap" : "/api/analizar", fd);
});
$("#btn-muestra").addEventListener("click", () => {
  const fd = new FormData(); fd.append("max_filas", $("#max-filas").value);
  enviar("/api/analizar-muestra", fd);
});

// ---------------------------------------------------------------- resultados
function mostrar(j) {
  DATOS = j;
  $("#resultados").classList.remove("oculto");
  const r = j.resumen;
  $("#kpis").innerHTML = `
    <div class="kpi"><div class="l">Flujos analizados</div><div class="v">${fmtN(r.flujos)}</div></div>
    <div class="kpi rojo"><div class="l">Alertas</div><div class="v">${fmtN(r.alertas)}</div></div>
    <div class="kpi"><div class="l">% de alertas</div><div class="v">${r.porcentaje.toFixed(2)} %</div></div>
    <div class="kpi"><div class="l">Severidad</div><div class="sev">
      <span style="color:var(--alta)">● ${r.severidad.Alta} alta</span><span style="color:var(--media)">● ${r.severidad.Media} media</span><span style="color:var(--baja)">● ${r.severidad.Baja} baja</span></div></div>
    <div class="kpi"><div class="l">Tiempo por flujo</div><div class="v">${r.ms_por_flujo.toFixed(3)} ms</div></div>`;
  $("#th-flujo").textContent = j.captura ? "Paquete" : "Flujo";
  const av = $("#aviso-captura");
  if (j.captura) {
    const c = j.captura, falt = c.campos_no_disponibles.length ? ` · campos que tshark no reconoce (se usan como 0): <code>${c.campos_no_disponibles.map(esc).join(", ")}</code>` : "";
    av.innerHTML = `<b>Captura de Wireshark:</b> ${fmtN(c.paquetes)} paquetes leídos con ${esc(c.tshark)}${c.recortado ? " (recortado a «Máx. flujos»)" : ""}${falt}. Cada paquete se analiza como un registro de Edge-IIoTset.<br>
      <small>El modelo aprendió el tráfico normal del laboratorio de Edge-IIoTset: en otra red es esperable un mayor número de alertas (cambio de dominio). Para usarlo en producción habría que reentrenarlo con el tráfico normal de esa red.</small>`;
    av.classList.remove("oculto");
  } else av.classList.add("oculto");
  histograma(j.histograma);
  barrasPatrones(j.patrones);
  const conReal = j.alertas.some((a) => a.etiqueta_real);
  $("#th-real").classList.toggle("oculto", !conReal);
  $("#f-patron").innerHTML = `<option value="">Todos los patrones</option>` +
    Object.keys(j.patrones).map((p) => `<option>${esc(p)}</option>`).join("");
  filtrar();
  evaluacion(j.evaluacion);
  $("#resultados").scrollIntoView({ behavior: "smooth" });
}

function histograma(h) {
  const W = 560, H = 230, m = { l: 46, r: 12, t: 12, b: 34 };
  const n = h.normal.length, max = Math.max(1, ...h.normal, ...h.alerta);
  const x0 = h.bordes[0], x1 = h.bordes[n];
  const X = (v) => m.l + ((v - x0) / (x1 - x0)) * (W - m.l - m.r);
  const Y = (v) => H - m.b - (v / max) * (H - m.t - m.b);
  const bw = (W - m.l - m.r) / n;
  let s = "";
  for (let i = 0; i < n; i++) {
    if (h.normal[i]) s += `<rect x="${X(h.bordes[i])}" y="${Y(h.normal[i])}" width="${bw - 1}" height="${Y(0) - Y(h.normal[i])}" fill="#4c78a8" opacity=".85"><title>Normal: ${h.normal[i]}</title></rect>`;
    if (h.alerta[i]) s += `<rect x="${X(h.bordes[i])}" y="${Y(h.alerta[i])}" width="${bw - 1}" height="${Y(0) - Y(h.alerta[i])}" fill="#e45756" opacity=".85"><title>Alerta: ${h.alerta[i]}</title></rect>`;
  }
  let ejes = `<line x1="${m.l}" y1="${Y(0)}" x2="${W - m.r}" y2="${Y(0)}" stroke="#c5ccd6"/>`;
  for (let t = Math.ceil(x0); t <= Math.floor(x1); t += Math.max(1, Math.round((x1 - x0) / 8)))
    ejes += `<text x="${X(t)}" y="${H - m.b + 16}" text-anchor="middle">${t}</text>`;
  for (let k = 0; k <= 4; k++) { const v = (max * k) / 4; ejes += `<text x="${m.l - 6}" y="${Y(v) + 4}" text-anchor="end">${Math.round(v)}</text>`; }
  ejes += `<text x="${(W + m.l) / 2}" y="${H - 4}" text-anchor="middle">log₁₀ E</text>`;
  const xt = X(h.log_tau);
  const tau = `<line x1="${xt}" y1="${m.t}" x2="${xt}" y2="${Y(0)}" stroke="#111" stroke-dasharray="5 4"/><text x="${xt + 5}" y="${m.t + 10}" fill="#111">τ</text>`;
  const ley = `<rect x="${W - 150}" y="${m.t}" width="10" height="10" fill="#4c78a8"/><text x="${W - 135}" y="${m.t + 9}">Normal</text>
    <rect x="${W - 80}" y="${m.t}" width="10" height="10" fill="#e45756"/><text x="${W - 65}" y="${m.t + 9}">Alerta</text>`;
  $("#g-hist").innerHTML = `<svg viewBox="0 0 ${W} ${H}">${ejes}${s}${tau}${ley}</svg>`;
}

function barrasPatrones(p) {
  const e = Object.entries(p).sort((a, b) => b[1] - a[1]);
  if (!e.length) { $("#g-patrones").innerHTML = `<p class="nota">Sin alertas.</p>`; return; }
  const W = 560, fila = 30, H = e.length * fila + 10, L = 250, max = e[0][1];
  const s = e.map(([k, v], i) => {
    const w = ((W - L - 50) * v) / max, y = 6 + i * fila;
    const corto = k.length > 40 ? k.slice(0, 38) + "…" : k;
    return `<text x="${L - 8}" y="${y + 15}" text-anchor="end"><title>${esc(k)}</title>${esc(corto)}</text>
      <rect x="${L}" y="${y + 3}" width="${Math.max(w, 2)}" height="18" rx="4" fill="#e45756"/>
      <text x="${L + w + 6}" y="${y + 16}" fill="#1f2933">${fmtN(v)}</text>`;
  }).join("");
  $("#g-patrones").innerHTML = `<svg viewBox="0 0 ${W} ${H}">${s}</svg>`;
}

// ---------------------------------------------------------------- tabla de alertas
["#f-buscar", "#f-sev", "#f-patron"].forEach((s) => $(s).addEventListener("input", filtrar));
function filtrar() {
  const q = $("#f-buscar").value.trim().toLowerCase(), sev = $("#f-sev").value, pat = $("#f-patron").value;
  FILTRADAS = DATOS.alertas.filter((a) =>
    (!sev || a.severidad === sev) && (!pat || a.patron === pat) &&
    (!q || `${a.flujo} ${a.top.map((t) => t[0]).join(" ")} ${a.patron} ${a.etiqueta_real || ""} ${a.contexto ? Object.values(a.contexto).join(" ") : ""}`.toLowerCase().includes(q)));
  PAGINA = 0; pintarTabla();
}
function pintarTabla() {
  const conReal = !$("#th-real").classList.contains("oculto");
  const ini = PAGINA * POR_PAGINA, filas = FILTRADAS.slice(ini, ini + POR_PAGINA);
  $("#tabla tbody").innerHTML = filas.map((a) => `
    <tr data-f="${a.flujo}">
      <td class="mono">#${a.contexto ? a.contexto.paquete : a.flujo}${a.contexto ? `<span class="ctx">${esc(a.contexto.origen || "—")} → ${esc(a.contexto.destino || "—")} · ${esc(a.contexto.protocolo)}</span>` : ""}</td><td><span class="sev-et ${a.severidad}">${a.severidad}</span></td>
      <td class="mono">${fmtE(a.error)}</td><td class="mono">${fmtX(a.veces_umbral)}</td>
      <td><code>${esc(a.top[0][0])}</code> ${a.top[0][1].toFixed(0)} %</td><td>${esc(a.patron)}</td>
      ${conReal ? `<td>${esc(a.etiqueta_real)}</td>` : ""}</tr>`).join("") ||
    `<tr><td colspan="7" class="nota">No hay alertas con esos filtros.</td></tr>`;
  const total = FILTRADAS.length, extra = DATOS.resumen.alertas > DATOS.alertas.length ? ` (se muestran las ${fmtN(DATOS.alertas.length)} de mayor error)` : "";
  $("#n-filtradas").textContent = fmtN(total) + extra;
  $("#pag-info").textContent = total ? `${ini + 1}–${Math.min(ini + POR_PAGINA, total)} de ${fmtN(total)}` : "";
  $("#pag-ant").disabled = PAGINA === 0; $("#pag-sig").disabled = ini + POR_PAGINA >= total;
}
$("#pag-ant").addEventListener("click", () => { PAGINA--; pintarTabla(); });
$("#pag-sig").addEventListener("click", () => { PAGINA++; pintarTabla(); });
$("#tabla tbody").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-f]"); if (!tr) return;
  abrir(DATOS.alertas.find((a) => a.flujo === +tr.dataset.f));
});

// ---------------------------------------------------------------- detalle de alerta
function colorCalor(p) { // 0–100 → blanco a rojo oscuro
  const t = Math.min(1, p / 100);
  const a = [255, 245, 240], b = [251, 106, 74], c = [103, 0, 13];
  const mix = (u, v, s) => u.map((x, i) => Math.round(x + (v[i] - x) * s));
  const rgb = t < .5 ? mix(a, b, t * 2) : mix(b, c, (t - .5) * 2);
  return `rgb(${rgb.join(",")})`;
}
function abrir(a) {
  const k = MODELO.k, n = MODELO.n, cols = MODELO.columnas;
  const maxA = Math.max(...a.aporte, 1);
  let celdas = "";
  for (let i = 0; i < n * n; i++) {
    if (i >= k) { celdas += `<div class="celda relleno">(relleno)</div>`; continue; }
    const p = a.aporte[i], fondo = colorCalor((p / maxA) * 100), oscuro = p / maxA > .55;
    celdas += `<div class="celda" style="background:${fondo};color:${oscuro ? "#fff" : "#1f2933"}" title="${esc(cols[i])}: ${p} % del error">
      ${esc(cols[i]).replace(".", ".<br>")}<b>${p.toFixed(0)} %</b></div>`;
  }
  const orden = cols.map((c, i) => i).sort((x, y) => a.aporte[y] - a.aporte[x]);
  const filas = orden.map((i) => {
    const fuera = a.normalizado[i] < 0 || a.normalizado[i] > 1;
    return `<tr><td><code>${esc(cols[i])}</code></td><td class="mono">${a.observado[i]}</td><td class="mono">${a.normalizado[i]}</td>
      <td class="mono">${a.aporte[i].toFixed(2)} %</td><td class="${fuera ? "fuera" : ""}">${fuera ? "fuera" : "normal"}</td></tr>`;
  }).join("");
  const val = a.patron_validado ? "patrón observado en la evaluación del estudio" : "patrón orientativo, no evaluado en el estudio";
  $("#panel-titulo").innerHTML = `Alerta · ${a.contexto ? "paquete Nº " + esc(a.contexto.paquete) : "flujo #" + a.flujo} <span class="sev-et ${a.severidad}">Severidad ${a.severidad}</span>`;
  $("#panel-cuerpo").innerHTML = `
    <div class="ficha"><dl>
      <dt>Decisión</dt><dd>Anomalía (posible ataque de día cero): E &gt; τ</dd>
      <dt>Error E</dt><dd class="mono">${fmtE(a.error)} · ${fmtX(a.veces_umbral)} veces τ</dd>
      <dt>Atributos responsables</dt><dd>${a.top.map((t, i) => `${i + 1}. <code>${esc(t[0])}</code> ${t[1].toFixed(1)} %`).join("<br>")}</dd>
      <dt>Causa probable</dt><dd>${esc(a.patron)}<br><small class="nota">(${val})</small></dd>
      <dt>Fuera del rango normal</dt><dd>${a.fuera_de_rango} de ${k} atributos</dd>
      ${a.etiqueta_real ? `<dt>Etiqueta real</dt><dd>${esc(a.etiqueta_real)}</dd>` : ""}
      ${a.contexto ? `<dt>Paquete</dt><dd>${a.contexto.hora ? esc(a.contexto.hora) + " · " : ""}t = ${(+a.contexto.tiempo_s || 0).toFixed(3)} s · ${esc(a.contexto.protocolo)}</dd>
      <dt>Origen → destino</dt><dd class="mono">${esc(a.contexto.origen || "—")}${a.contexto.puerto_origen ? ":" + esc(a.contexto.puerto_origen) : ""} → ${esc(a.contexto.destino || "—")}${a.contexto.puerto_destino ? ":" + esc(a.contexto.puerto_destino) : ""}</dd>` : ""}
    </dl></div>
    <div class="accion"><b>Qué revisar:</b> ${esc(a.que_revisar)}</div>
    <div><h3>Mapa de explicación ${n}×${n}</h3><div class="mapa">${celdas}</div>
      <div class="leyenda">0 %<div class="grad"></div>mayor aporte al error</div></div>
    <div><h3>Valores del flujo</h3><div class="tabla-contenedor"><table class="tabla-atrib">
      <thead><tr><th>Atributo</th><th>Observado</th><th>Normalizado</th><th>Aporte</th><th>Rango</th></tr></thead><tbody>${filas}</tbody></table></div>
      <p class="nota">Normalizado entre 0 y 1 = dentro del rango visto en el tráfico normal de entrenamiento.</p></div>`;
  $("#panel").classList.add("abierto"); $("#panel").setAttribute("aria-hidden", "false"); $("#velo").classList.add("visible");
}
function cerrar() { $("#panel").classList.remove("abierto"); $("#panel").setAttribute("aria-hidden", "true"); $("#velo").classList.remove("visible"); }
$("#panel-cerrar").addEventListener("click", cerrar); $("#velo").addEventListener("click", cerrar);
document.addEventListener("keydown", (e) => { if (e.key === "Escape") cerrar(); });

// ---------------------------------------------------------------- evaluación y exportación
function evaluacion(ev) {
  $("#tarjeta-eval").classList.toggle("oculto", !ev);
  if (!ev) return;
  const clave = Object.keys(ev[0]).find((c) => c.includes("%"));
  $("#eval").innerHTML = `<table class="eval-tabla"><thead><tr><th>Clase</th><th>Flujos</th><th>% marcados como alerta</th><th></th><th>Métrica</th></tr></thead><tbody>` +
    ev.sort((a, b) => b[clave] - a[clave]).map((r) => {
      const normal = r.clase === "Normal", v = r[clave];
      return `<tr><td>${esc(r.clase)}</td><td class="mono">${fmtN(r.flujos)}</td><td class="mono">${v.toFixed(2)} %</td>
      <td><div class="barra-mini"><div style="width:${v}%;background:${normal ? "var(--media)" : "var(--ok)"}"></div></div></td><td>${esc(r["métrica"])}</td></tr>`;
    }).join("") + `</tbody></table>`;
}
$("#btn-exportar").addEventListener("click", () => {
  const cab = ["flujo", "severidad", "error_E", "veces_tau", "atributo_1", "aporte_1", "atributo_2", "aporte_2", "atributo_3", "aporte_3", "patron", "que_revisar", "etiqueta_real", "paquete", "origen", "puerto_origen", "destino", "puerto_destino", "protocolo"];
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const filas = FILTRADAS.map((a) => [a.flujo, a.severidad, a.error, a.veces_umbral, a.top[0][0], a.top[0][1], a.top[1][0], a.top[1][1],
    a.top[2][0], a.top[2][1], a.patron, a.que_revisar, a.etiqueta_real,
    ...["paquete", "origen", "puerto_origen", "destino", "puerto_destino", "protocolo"].map((k) => (a.contexto ? a.contexto[k] : ""))].map(q).join(","));
  const blob = new Blob(["\ufeff" + [cab.join(","), ...filas].join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob), el = document.createElement("a");
  el.href = url; el.download = "reporte_alertas.csv"; el.click(); URL.revokeObjectURL(url);
});

// ---------------------------------------------------------------- monitoreo en tiempo real
let VIVO = { activo: false, desde: 0, alertas: [], timer: null };
async function cargarInterfaces() {
  const sel = $("#vivo-if"), btn = $("#btn-vivo");
  if (!(MODELO && MODELO.captura && MODELO.captura.tshark)) {
    sel.innerHTML = `<option value="">tshark no instalado</option>`; btn.disabled = true;
    $("#vivo-ayuda").innerHTML = "Para el monitoreo en tiempo real instala <b>Wireshark</b> (incluye tshark y Npcap) desde wireshark.org y reinicia el servidor.";
    return;
  }
  try {
    const r = await fetch("/api/en-vivo/interfaces"), j = await r.json();
    if (!r.ok) throw new Error(j.detail);
    sel.innerHTML = j.interfaces.map((i) => `<option value="${esc(i.id)}">${esc(i.id)}. ${esc(i.nombre)}</option>`).join("");
    const pref = j.interfaces.find((i) => /wi-?fi|ethernet|wlan|eth0|en0/i.test(i.nombre));
    if (pref) sel.value = pref.id;
    btn.disabled = false;
  } catch (e) {
    sel.innerHTML = `<option value="">Sin interfaces</option>`;
    vivoMensaje(e.message);
  }
  const est = await (await fetch("/api/en-vivo/estado?desde=0")).json();   // reanudar si ya estaba capturando
  if (est.activo) { VIVO.activo = true; pintarVivo(est); programarSondeo(); }
}
function vivoMensaje(t) { const m = $("#vivo-mensaje"); m.textContent = t || ""; m.classList.toggle("oculto", !t); }
$("#btn-vivo").addEventListener("click", async () => {
  const btn = $("#btn-vivo"); btn.disabled = true; vivoMensaje("");
  try {
    if (!VIVO.activo) {
      const fd = new FormData(); fd.append("interfaz", $("#vivo-if").value); fd.append("filtro", $("#vivo-filtro").value);
      btn.textContent = "Iniciando…";
      const r = await fetch("/api/en-vivo/iniciar", { method: "POST", body: fd }), j = await r.json();
      if (!r.ok) throw new Error(j.detail || r.statusText);
      VIVO = { activo: true, desde: 0, alertas: [], timer: null };
      pintarVivo(j); programarSondeo();
    } else {
      const j = await (await fetch("/api/en-vivo/detener", { method: "POST" })).json();
      VIVO.activo = false; clearTimeout(VIVO.timer); pintarVivo(j);
    }
  } catch (e) {
    vivoMensaje("No se pudo iniciar el monitoreo: " + e.message);
  } finally { btn.disabled = false; actualizarBotonVivo(); }
});
function actualizarBotonVivo() {
  $("#btn-vivo").textContent = VIVO.activo ? "■ Detener monitoreo" : "▶ Iniciar monitoreo";
  $("#btn-vivo").className = VIVO.activo ? "secundario" : "primario";
  $("#vivo-if").disabled = $("#vivo-filtro").disabled = VIVO.activo;
}
function programarSondeo() {
  clearTimeout(VIVO.timer);
  VIVO.timer = setTimeout(async () => {
    try {
      const j = await (await fetch(`/api/en-vivo/estado?desde=${VIVO.desde}`)).json();
      pintarVivo(j);
      if (j.activo) programarSondeo(); else { VIVO.activo = false; actualizarBotonVivo(); }
    } catch (e) { programarSondeo(); }
  }, 1000);
}
function pintarVivo(j) {
  VIVO.activo = j.activo; actualizarBotonVivo();
  $("#vivo-panel").classList.remove("oculto");
  const chip = $("#vivo-estado"), seg = Math.round(j.segundos || 0);
  const dur = `${String(Math.floor(seg / 60)).padStart(2, "0")}:${String(seg % 60).padStart(2, "0")}`;
  chip.textContent = j.activo ? `En vivo · interfaz ${j.interfaz} · ${dur}` : (j.paquetes ? `Detenido · ${dur} capturados` : "Detenido");
  chip.classList.toggle("on", j.activo);
  if (j.error) vivoMensaje(j.error);
  const nuevas = (j.nuevas || []).filter((a) => a.flujo > VIVO.desde);
  if (nuevas.length) { VIVO.desde = j.ultimo_id; VIVO.alertas = VIVO.alertas.concat(nuevas).slice(-2000); }
  const s = j.severidad || { Alta: 0, Media: 0, Baja: 0 };
  $("#vivo-kpis").innerHTML = `
    <div class="kpi"><div class="l">Paquetes analizados</div><div class="v">${fmtN(j.paquetes)}</div></div>
    <div class="kpi rojo"><div class="l">Alertas</div><div class="v">${fmtN(j.alertas)}</div></div>
    <div class="kpi"><div class="l">% de alertas</div><div class="v">${j.porcentaje.toFixed(2)} %</div></div>
    <div class="kpi"><div class="l">Severidad</div><div class="sev">
      <span style="color:var(--alta)">● ${s.Alta} alta</span><span style="color:var(--media)">● ${s.Media} media</span><span style="color:var(--baja)">● ${s.Baja} baja</span></div></div>
    <div class="kpi"><div class="l">Paquetes por segundo</div><div class="v">${fmtN(Math.round(j.paquetes_por_s))}</div></div>`;
  graficoVivo(j.serie || []);
  tablaVivo(nuevas.length);
}
function graficoVivo(serie) {
  const W = 1100, H = 190, m = { l: 46, r: 12, t: 10, b: 26 }, N = 120;
  const datos = Array(Math.max(0, N - serie.length)).fill(null).concat(serie.slice(-N));
  const max = Math.max(1, ...serie.map((d) => d.paquetes));
  const bw = (W - m.l - m.r) / N, y = (v) => H - m.b - (v / max) * (H - m.t - m.b);
  let barras = "";
  datos.forEach((d, i) => {
    if (!d) return;
    const x = m.l + i * bw;
    barras += `<rect x="${x}" y="${y(d.paquetes)}" width="${Math.max(1, bw - 1)}" height="${H - m.b - y(d.paquetes)}" fill="#7fa7d9"><title>${d.hora}: ${d.paquetes} paquetes, ${d.alertas} alertas</title></rect>`;
    if (d.alertas) barras += `<rect x="${x}" y="${y(d.alertas)}" width="${Math.max(1, bw - 1)}" height="${H - m.b - y(d.alertas)}" fill="#e5484d"/>`;
  });
  const ejes = [0, .5, 1].map((f) => `<line x1="${m.l}" x2="${W - m.r}" y1="${y(max * f)}" y2="${y(max * f)}" stroke="#e5e9f0"/><text x="${m.l - 6}" y="${y(max * f) + 4}" text-anchor="end">${Math.round(max * f)}</text>`).join("");
  const ult = serie.length ? serie[serie.length - 1].hora : "";
  $("#g-vivo").innerHTML = `<svg viewBox="0 0 ${W} ${H}">${ejes}${barras}
    <text x="${m.l}" y="${H - 6}">hace 2 min</text><text x="${W - m.r}" y="${H - 6}" text-anchor="end">${ult}</text>
    <rect x="${W - 250}" y="2" width="10" height="10" fill="#7fa7d9"/><text x="${W - 236}" y="11">paquetes</text>
    <rect x="${W - 160}" y="2" width="10" height="10" fill="#e5484d"/><text x="${W - 146}" y="11">alertas</text></svg>`;
}
function tablaVivo(nNuevas) {
  const ult = VIVO.alertas.slice(-100).reverse();
  $("#vivo-n").textContent = fmtN(VIVO.alertas.length);
  $("#tabla-vivo tbody").innerHTML = ult.map((a, i) => `
    <tr data-f="${a.flujo}" class="${i < nNuevas ? "nueva" : ""}">
      <td class="mono">${esc(a.contexto.hora || "")}</td>
      <td class="mono">#${esc(a.contexto.paquete)}<span class="ctx">${esc(a.contexto.origen || "—")} → ${esc(a.contexto.destino || "—")} · ${esc(a.contexto.protocolo)}</span></td>
      <td><span class="sev-et ${a.severidad}">${a.severidad}</span></td><td class="mono">${fmtX(a.veces_umbral)}</td>
      <td><code>${esc(a.top[0][0])}</code> ${a.top[0][1].toFixed(0)} %</td><td>${esc(a.patron)}</td></tr>`).join("") ||
    `<tr><td colspan="6" class="nota">${VIVO.activo ? "Sin alertas por ahora." : "Inicia el monitoreo para ver alertas."}</td></tr>`;
}
$("#tabla-vivo tbody").addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-f]"); if (!tr) return;
  abrir(VIVO.alertas.find((a) => a.flujo === +tr.dataset.f));
});
$("#btn-vivo-limpiar").addEventListener("click", () => { VIVO.alertas = []; tablaVivo(0); });
$("#btn-vivo-exportar").addEventListener("click", () => {
  const cab = ["hora", "paquete", "origen", "puerto_origen", "destino", "puerto_destino", "protocolo", "severidad", "error_E", "veces_tau", "atributo_1", "aporte_1", "atributo_2", "aporte_2", "atributo_3", "aporte_3", "patron", "que_revisar"];
  const q = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
  const filas = VIVO.alertas.map((a) => [a.contexto.hora, a.contexto.paquete, a.contexto.origen, a.contexto.puerto_origen, a.contexto.destino, a.contexto.puerto_destino,
    a.contexto.protocolo, a.severidad, a.error, a.veces_umbral, a.top[0][0], a.top[0][1], a.top[1][0], a.top[1][1], a.top[2][0], a.top[2][1], a.patron, a.que_revisar].map(q).join(","));
  const blob = new Blob(["\ufeff" + [cab.join(","), ...filas].join("\n")], { type: "text/csv" });
  const url = URL.createObjectURL(blob), el = document.createElement("a");
  el.href = url; el.download = "alertas_en_vivo.csv"; el.click(); URL.revokeObjectURL(url);
});

cargarEstado().then(cargarInterfaces);
