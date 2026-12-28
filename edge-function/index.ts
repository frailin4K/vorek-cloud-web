// VOREK Cloud — puente seguro cloud.vorek.lat -> TeraBox (API interna web).
// Personal y privado: solo la cuenta propietaria de VREK puede usarlo.
// La cookie ndus llega en cada petición por HTTPS, se usa y se descarta:
// nunca se guarda en base de datos, logs ni archivos.
//
// Conexión guardada: el ndus se guarda CIFRADO (AES-GCM, clave derivada de
// un secreto que solo vive en el servidor) en una tabla con RLS cerrada y
// sin políticas: ningún cliente puede leerla. Solo esta función, tras
// verificar que la sesión es la cuenta propietaria, lo descifra en memoria.
// Nunca se devuelve al navegador ni se registra en logs.
//
// Ver/descargar: el dlink crudo de TeraBox NO se le entrega al navegador
// (exige la cookie ndus y su propio User-Agent, y viene como adjunto
// application/octet-stream: por eso ni se veía ni bajaba). En su lugar el
// puente crea un enlace temporal cifrado (AES-GCM, clave del servidor) y
// transmite el archivo él mismo: tipo correcto por extensión, nombre con
// acentos, inline para ver / attachment para descargar y rangos HTTP para
// que el vídeo se pueda adelantar. La función se despliega con verify_jwt=false
// porque <img>/<video>/descarga no pueden mandar Authorization y la puerta de
// Supabase respondía 401 antes de llegar aquí; el POST sigue exigiendo la
// cuenta propietaria y el GET solo acepta el token temporal cifrado.
// El token lleva la ndus cifrada dentro,
// caduca en horas y nunca aparece en claro en la URL.
const OWNER_EMAIL = "frailincorderooficial@gmail.com";
const ALLOWED_ORIGIN = "https://cloud.vorek.lat";
const UA = "terabox;1.40.0.132;PC;PC-Windows;10.0.26100;WindowsTeraBox";
const APP = { app_id: "250528", web: "1", channel: "dubox", clienttype: "0" };

function corsHeaders(req: Request) {
  const origin = req.headers.get("origin") || "";
  const allow = origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN;
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
function json(req: Request, body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json" },
  });
}

// deno-lint-ignore no-explicit-any
type Any = any;

function cleanPath(p: unknown): string {
  let s = String(p || "/").replace(/\\/g, "/");
  if (!s.startsWith("/")) s = "/" + s;
  s = s.replace(/\/+/g, "/");
  if (s.length > 1) s = s.replace(/\/$/, "");
  if (s.split("/").includes("..")) throw new Error("Ruta no válida");
  return s;
}
function cleanName(n: unknown): string {
  const s = String(n ?? "").trim().replace(/[\\/:*?"<>|]/g, "-");
  if (!s || s === "." || s === "..") throw new Error("Nombre no válido");
  return s.slice(0, 180);
}
const errnoOf = (r: Any) => r?.errno ?? r?.error_code ?? r?.code ?? 0;
class CloudError extends Error {
  code: string;
  constructor(message: string, code = "") { super(message); this.code = code; }
}
const SESSION_MSG = "Tu sesión de TeraBox caducó. Vuelve a conectar pegando tu ndus otra vez.";
function assertOk(r: Any, fallback = "TeraBox rechazó la operación") {
  const e = errnoOf(r);
  if (e && e !== 0) {
    const raw = String(r?.errmsg || r?.msg || r?.error_msg || "");
    // -6 / mensajes de login = sesión inválida o caducada en la API interna.
    if (e === -6 || /login|bduss|ndus|session|not logged/i.test(raw)) {
      throw new CloudError(SESSION_MSG, "session_expired");
    }
    throw new Error(raw || `${fallback} (${e})`);
  }
  return r;
}
const listFrom = (r: Any) => r?.list || r?.data?.list || r?.records || r?.data?.records || [];

// TeraBox a veces devuelve el dlink como objeto ({url:...}) y no como texto.
// String(objeto) da "[object Object]" y fetch muere con Invalid URL: por eso
// toda URL que venga de TeraBox pasa por aquí y solo sale texto http(s) o "".
function urlString(v: Any, depth = 0): string {
  if (depth > 4 || v == null) return "";
  if (typeof v === "string") {
    const t = v.trim();
    if (/^https?:\/\//i.test(t)) return t;
    if (t.startsWith("//")) return "https:" + t;
    return "";
  }
  if (Array.isArray(v)) {
    for (const x of v) { const u = urlString(x, depth + 1); if (u) return u; }
    return "";
  }
  if (typeof v === "object") {
    for (const k of ["url", "dlink", "download_url", "href", "link", "src"]) {
      const u = urlString(v[k], depth + 1); if (u) return u;
    }
    for (const x of Object.values(v)) { const u = urlString(x, depth + 1); if (u) return u; }
  }
  return "";
}
const itemsFrom = (r: Any): Any[] => {
  const raw = r?.list ?? r?.data?.list ?? r?.data ?? [];
  if (Array.isArray(raw)) return raw;
  if (raw && typeof raw === "object") return Object.values(raw);
  return [];
};
const cleanErr = (m: unknown) => {
  const t = String(m || "");
  return /\[object Object\]|Invalid URL/i.test(t)
    ? "TeraBox no devolvió un enlace válido para este archivo. Inténtalo otra vez."
    : t;
};

// Firma de descarga (RC4) igual que la librería usada en escritorio.
function signDownload(s1: string, s2: string): string {
  const p = new Uint8Array(256), a = new Uint8Array(256), result: number[] = [];
  for (let i = 0; i < 256; i++) { a[i] = s1.charCodeAt(i % s1.length); p[i] = i; }
  let j = 0;
  for (let i = 0; i < 256; i++) { j = (j + p[i] + a[i]) % 256; [p[i], p[j]] = [p[j], p[i]]; }
  let i = 0; j = 0;
  for (let q = 0; q < s2.length; q++) {
    i = (i + 1) % 256; j = (j + p[i]) % 256;
    [p[i], p[j]] = [p[j], p[i]];
    result.push(s2.charCodeAt(q) ^ p[(p[i] + p[j]) % 256]);
  }
  return btoa(String.fromCharCode(...result));
}

class TeraBox {
  whost = "https://www.terabox.com";
  cookie: string;
  jsToken = "";
  accountId = 0;
  constructor(ndus: string) {
    this.cookie = "lang=en; ndus=" + ndus;
  }
  async raw(url: string, opts: RequestInit = {}, timeoutMs = 25000): Promise<Response> {
    return await fetch(url, {
      ...opts,
      headers: { "User-Agent": UA, "Cookie": this.cookie, ...(opts.headers || {}) },
      signal: AbortSignal.timeout(timeoutMs),
      redirect: "manual",
    });
  }
  async getJson(path: string, params?: Record<string, string>): Promise<Any> {
    const url = new URL(this.whost + path);
    if (params) url.search = new URLSearchParams(params).toString();
    const r = await this.raw(url.toString());
    if (!r.ok) throw new Error(`TeraBox respondió ${r.status}`);
    return await r.json();
  }
  async postForm(path: string, fields: Record<string, string>, params?: Record<string, string>, referer = false): Promise<Any> {
    const url = new URL(this.whost + path);
    if (params) url.search = new URLSearchParams(params).toString();
    const headers: Record<string, string> = { "Content-Type": "application/x-www-form-urlencoded" };
    if (referer) headers["Referer"] = this.whost;
    const r = await this.raw(url.toString(), {
      method: "POST",
      headers,
      body: new URLSearchParams(fields).toString(),
    });
    if (!r.ok) throw new Error(`TeraBox respondió ${r.status}`);
    return await r.json();
  }
  async updateAppData(): Promise<void> {
    const r = await this.raw(this.whost + "/main", {}, 30000);
    const html = await r.text();
    const m = html.match(/<script>var templateData = (.*?);<\/script>/s);
    let tdata: Any = {};
    if (m) { try { tdata = JSON.parse(m[1]); } catch { /* sigue */ } }
    if (tdata.jsToken) {
      const jm = String(tdata.jsToken).match(/%28%22(.*)%22%29/);
      this.jsToken = jm ? jm[1] : String(tdata.jsToken);
    } else {
      const jm = html.match(/window\.jsToken%20%3D%20a%7D%3Bfn%28%22(.*)%22%29/);
      if (jm) this.jsToken = jm[1];
    }
    if (tdata.uk) this.accountId = parseInt(tdata.uk) || 0;
  }
  async ensureJsToken() { if (!this.jsToken) await this.updateAppData(); }

  async checkLogin(): Promise<Any> {
    const r = await this.raw(this.whost + "/api/check/login");
    const region = r.headers.get("region-domain-prefix");
    if (region && /^[a-z0-9-]+$/i.test(region)) {
      this.whost = `https://${region}.terabox.com`;
      return await this.checkLogin();
    }
    if (!r.ok) throw new Error(`TeraBox respondió ${r.status}`);
    const data = await r.json();
    if (data.errno === 0) this.accountId = data.uk;
    return data;
  }
  async quota() { return await this.getJson("/api/quota", { checkexpire: "1", checkfree: "1" }); }
  async userInfo() {
    if (!this.accountId) await this.checkLogin();
    return await this.getJson("/api/user/getinfo", {
      user_list: JSON.stringify([this.accountId]), need_relation: "0", need_secret_info: "1",
    });
  }
  async list(dir: string) {
    return await this.postForm("/api/list", { order: "name", desc: "0", dir, num: "5000", page: "1", showempty: "0", thumb: "1" });
  }
  async search(q: string) {
    return await this.getJson("/api/search", { order: "name", desc: "0", num: "500", page: "1", recursion: "1", key: q, thumb: "1" });
  }
  async category(id: number) {
    return await this.postForm("/api/categorylist", { order: "name", desc: "0", dir: "/", num: "5000", page: "1", category: String(id), recursion: "1", thumb: "1" });
  }
  async recent() {
    return await this.getJson("/rest/recent/listall", { ...APP, version: "3.44.2" });
  }
  async trash() { return await this.getJson("/api/recycle/list", { desc: "0", num: "5000", page: "1" }); }
  async clearTrash() { return await this.getJson("/api/recycle/clear", { async: "1" }); }
  async trashRestore(ids: number[]) {
    return await this.postForm("/api/recycle/restore", { fidlist: JSON.stringify(ids) });
  }
  async trashDelete(ids: number[]) {
    return await this.postForm("/api/recycle/delete", { fidlist: JSON.stringify(ids) });
  }
  async mkdir(path: string) {
    return await this.postForm("/api/create", { path, isdir: "1", block_list: "[]" }, { a: "commit" });
  }
  async filemanager(opera: string, filelist: Any, retry = true): Promise<Any> {
    await this.ensureJsToken();
    const r = await this.postForm("/api/filemanager",
      { filelist: JSON.stringify(filelist) },
      { ...APP, jsToken: this.jsToken, onnest: "fail", opera });
    if (r.errno === 450016 && retry) { this.jsToken = ""; await this.updateAppData(); return await this.filemanager(opera, filelist, false); }
    return r;
  }
  async download(ids: number[]) {
    const home = await this.getJson("/api/home/info");
    if (home.errno !== 0) throw new Error("TeraBox no dio la firma de descarga");
    const sign = signDownload(home.data.sign3, home.data.sign1);
    return await this.postForm("/api/download", {
      fidlist: JSON.stringify(ids), type: "dlink", vip: "2",
      sign, timestamp: String(home.data.timestamp), need_speed: "1",
    });
  }
  async shares() { return await this.getJson("/share/teratransfer/sharelist", { page_size: "100", page: "1" }); }
  async shareSet(ids: number[], pass: string, period: number) {
    const okPass = /^[0-9a-z]{4}$/i.test(pass) ? pass : "";
    return await this.postForm("/share/pset", {
      schannel: okPass ? "4" : "0", channel_list: "[]", period: String(period),
      path_list: JSON.stringify(ids), pwd: okPass,
    }, undefined, true);
  }
  async shareCancel(ids: Any[]) {
    return await this.postForm("/share/cancel", { shareid_list: JSON.stringify(ids) }, undefined, true);
  }
  async remoteUpload(urls: string, dir: string) {
    return await this.postForm("/api/webmaster/remoteupload/submit", { urls, upload_to: dir });
  }
  async uploadHost(): Promise<string> {
    const r = await this.getJson("/rest/2.0/pcs/file", { method: "locateupload" });
    if (!r.errno && r.host && /^[a-z0-9.-]+\.terabox\.com$/i.test(r.host)) return "https://" + r.host;
    return "https://c-all.terabox.com";
  }
  async precreate(dir: string, name: string, size: number, hash: Any, retry = true): Promise<Any> {
    await this.ensureJsToken();
    const path = (dir === "/" ? "" : dir) + "/" + name;
    const fields: Record<string, string> = {
      path, autoinit: "1", size: String(size), file_limit_switch_v34: "true",
      block_list: JSON.stringify(hash?.chunks || []), rtype: "2",
    };
    if (hash?.file && hash?.slice) { fields["content-md5"] = hash.file; fields["slice-md5"] = hash.slice; }
    if (Number.isSafeInteger(hash?.crc32)) fields["content-crc32"] = String(hash.crc32 >>> 0);
    const r = await this.postForm("/api/precreate", fields, { ...APP, jsToken: this.jsToken });
    if (r.errno === 4000023 && retry) { this.jsToken = ""; await this.updateAppData(); return await this.precreate(dir, name, size, hash, false); }
    return r;
  }
  async uploadChunk(uhost: string, dir: string, name: string, uploadid: string, partseq: number, blob: Blob) {
    const url = new URL(uhost + "/rest/2.0/pcs/superfile2");
    url.search = new URLSearchParams({
      method: "upload", ...APP,
      path: (dir === "/" ? "" : dir) + "/" + name,
      uploadid, partseq: String(partseq),
    }).toString();
    const form = new FormData();
    form.append("file", blob, "blob");
    const r = await this.raw(url.toString(), { method: "POST", body: form }, 120000);
    if (!r.ok) throw new Error(`La subida por partes respondió ${r.status}`);
    const data = await r.json();
    if (data.error_code) throw new Error(`Falló una parte de la subida (${data.error_code})`);
    return data;
  }
  async createFile(dir: string, name: string, size: number, hash: Any, uploadid: string) {
    const fields: Record<string, string> = {
      path: (dir === "/" ? "" : dir) + "/" + name,
      size: String(size), isdir: "0",
      block_list: JSON.stringify(hash?.chunks || []),
      uploadid, rtype: "2",
    };
    if (hash?.file && hash?.slice) { fields["content-md5"] = hash.file; fields["slice-md5"] = hash.slice; }
    if (Number.isSafeInteger(hash?.crc32)) fields["content-crc32"] = String(hash.crc32 >>> 0);
    return await this.postForm("/api/create", fields);
  }
}


/* ===== Puente de transmisión (ver / descargar / miniaturas) ===== */
const MIME: Record<string, string> = {
  jpg: "image/jpeg", jpeg: "image/jpeg", png: "image/png", gif: "image/gif",
  webp: "image/webp", bmp: "image/bmp", svg: "image/svg+xml", avif: "image/avif",
  heic: "image/heic", heif: "image/heif", ico: "image/x-icon",
  mp4: "video/mp4", m4v: "video/mp4", webm: "video/webm", mov: "video/quicktime",
  mkv: "video/x-matroska", avi: "video/x-msvideo",
  mp3: "audio/mpeg", wav: "audio/wav", ogg: "audio/ogg", m4a: "audio/mp4",
  flac: "audio/flac", aac: "audio/aac", opus: "audio/opus",
  pdf: "application/pdf",
  txt: "text/plain; charset=utf-8", md: "text/plain; charset=utf-8",
  log: "text/plain; charset=utf-8", json: "text/plain; charset=utf-8",
  csv: "text/plain; charset=utf-8", xml: "text/plain; charset=utf-8",
  html: "text/plain; charset=utf-8", css: "text/plain; charset=utf-8",
  js: "text/plain; charset=utf-8", ts: "text/plain; charset=utf-8",
  zip: "application/zip", rar: "application/vnd.rar", "7z": "application/x-7z-compressed",
  doc: "application/msword",
  docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  xls: "application/vnd.ms-excel",
  xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  ppt: "application/vnd.ms-powerpoint",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
};
const mimeOf = (name: string) =>
  MIME[(name.split(".").pop() || "").toLowerCase()] || "application/octet-stream";
function disposition(kind: "inline" | "attachment", name: string): string {
  const safe = name.replace(/["\r\n]/g, "_");
  const ascii = safe.replace(/[^\x20-\x7e]/g, "_");
  return `${kind}; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(safe)}`;
}
const b64url = (buf: ArrayBuffer | Uint8Array) => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 8192) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 8192));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64url = (s: string) => {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
let cachedKey: CryptoKey | null = null;
async function tokenKey(): Promise<CryptoKey> {
  if (cachedKey) return cachedKey;
  const secret = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  if (!secret) throw new Error("El puente no tiene clave para enlaces temporales");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("vorek-cloud-stream:" + secret));
  cachedKey = await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
  return cachedKey;
}
async function makeToken(payload: Any): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = new TextEncoder().encode(JSON.stringify(payload));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await tokenKey(), data);
  return b64url(iv) + "." + b64url(ct);
}
async function readToken(token: string): Promise<Any> {
  const [ivPart, ctPart] = String(token || "").split(".");
  if (!ivPart || !ctPart) throw new CloudError("Enlace no válido", "bad_token");
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: unb64url(ivPart) }, await tokenKey(), unb64url(ctPart));
  } catch {
    throw new CloudError("Enlace no válido", "bad_token");
  }
  const payload = JSON.parse(new TextDecoder().decode(plain));
  if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) {
    throw new CloudError("Este enlace caducó. Vuelve a abrir el archivo desde tu nube.", "token_expired");
  }
  return payload;
}
async function savedKey(): Promise<CryptoKey> {
  const secret = Deno.env.get("VOREK_CLOUD_ENCRYPTION_KEY") ||
    Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  if (!secret) throw new Error("El puente no tiene clave para guardar la conexión");
  const digest = await crypto.subtle.digest(
    "SHA-256", new TextEncoder().encode("vorek-cloud-saved-ndus:" + secret));
  return await crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}
async function encryptSaved(plain: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv }, await savedKey(), new TextEncoder().encode(plain));
  return b64url(iv) + "." + b64url(ct);
}
async function decryptSaved(token: string): Promise<string> {
  const [ivPart, ctPart] = String(token || "").split(".");
  if (!ivPart || !ctPart) throw new Error("Conexión guardada no válida");
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: unb64url(ivPart) }, await savedKey(), unb64url(ctPart));
  return new TextDecoder().decode(plain);
}
function serviceHeaders() {
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || "";
  return { "apikey": key, "Authorization": "Bearer " + key, "Content-Type": "application/json" };
}
const connTableUrl = () =>
  (Deno.env.get("SUPABASE_URL") || "") + "/rest/v1/vorek_cloud_connections";
async function loadSavedNdus(): Promise<string> {
  const r = await fetch(
    connTableUrl() + "?owner_email=eq." + encodeURIComponent(OWNER_EMAIL) +
      "&select=ndus_ciphertext&limit=1",
    { headers: serviceHeaders(), signal: AbortSignal.timeout(10000) });
  if (!r.ok) return "";
  const rows = await r.json().catch(() => []);
  const cipher = rows?.[0]?.ndus_ciphertext;
  if (!cipher) return "";
  try { return await decryptSaved(cipher); } catch { return ""; }
}
async function saveNdus(ndus: string, tbName: string, userId: string): Promise<void> {
  const cipher = await encryptSaved(ndus);
  const r = await fetch(connTableUrl() + "?on_conflict=owner_email", {
    method: "POST",
    headers: { ...serviceHeaders(), "Prefer": "resolution=merge-duplicates,return=minimal" },
    body: JSON.stringify({
      owner_email: OWNER_EMAIL, user_id: userId || null,
      ndus_ciphertext: cipher, tb_name: tbName || null,
      updated_at: new Date().toISOString(),
    }),
    signal: AbortSignal.timeout(10000),
  });
  if (!r.ok) {
    const detail = await r.text().catch(() => "");
    console.error("vorek-cloud saveNdus failed", r.status, detail.slice(0, 300));
    let code = "";
    try { code = String(JSON.parse(detail)?.code || ""); } catch { /* sin código */ }
    const why = code === "42501"
      ? "el servidor no tiene permiso sobre la tabla de conexiones (código 42501)"
      : code === "42P01"
      ? "la tabla de conexiones no existe en el servidor (código 42P01)"
      : "el servidor respondió " + r.status + (code ? " (código " + code + ")" : "");
    throw new Error("No se pudo guardar la conexión en tu cuenta porque " + why +
      ". Tu sesión de TeraBox sí es válida; inténtalo otra vez y, si sigue, avísale a Vorecy con este mensaje.");
  }
}
async function deleteSavedNdus(): Promise<void> {
  await fetch(connTableUrl() + "?owner_email=eq." + encodeURIComponent(OWNER_EMAIL), {
    method: "DELETE", headers: serviceHeaders(), signal: AbortSignal.timeout(10000),
  }).catch(() => {});
}
const streamBase = () =>
  (Deno.env.get("SUPABASE_URL") || "") + "/functions/v1/vorek-cloud";

// Descarga el dlink como lo espera TeraBox: con cookie y su User-Agent,
// siguiendo redirecciones a mano y pasando el rango que pida el navegador.
async function fetchUpstream(url: Any, ndus: string, range: string | null): Promise<Response> {
  const target = urlString(url);
  if (!target) throw new CloudError("TeraBox no devolvió un enlace válido para este archivo. Inténtalo otra vez.", "bad_upstream_url");
  const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";
  // Variantes en orden. Antes, un 400 de la primera variante cortaba el
  // bucle y nunca se probaban las demas: esa era una causa del 400 en la
  // vista previa. Ahora se prueban todas hasta que una entregue el archivo.
  const variants: Record<string, string>[] = [
    { "User-Agent": UA, "Cookie": "lang=en; ndus=" + ndus, "Referer": "https://www.terabox.com/" },
    { "User-Agent": browserUA, "Cookie": "lang=en; ndus=" + ndus, "Referer": "https://www.terabox.com/" },
    { "User-Agent": UA, "Cookie": "lang=en; ndus=" + ndus },
    { "User-Agent": browserUA },
    { "User-Agent": UA },
  ];
  let last: Response | null = null;
  for (const headers of variants) {
    let current = target;
    for (let hop = 0; hop < 6; hop++) {
      const h: Record<string, string> = { ...headers };
      // Al saltar a otro host (CDN firmado de TeraBox/Baidu) NO se manda la
      // cookie ni el Referer: ese servidor puede responder 400 al recibir
      // cabeceras que no espera en una URL ya firmada.
      try {
        if (new URL(current).hostname !== new URL(target).hostname) {
          delete h["Cookie"]; delete h["Referer"];
        }
      } catch { /* URL ya validada arriba */ }
      if (range) h["Range"] = range;
      let r: Response;
      try {
        r = await fetch(current, { headers: h, redirect: "manual", signal: AbortSignal.timeout(60000) });
      } catch (e) {
        console.error("vorek-cloud upstream fetch fallo", String((e as Error)?.message || e));
        last = null;
        break;
      }
      if ([301, 302, 303, 307, 308].includes(r.status)) {
        const loc = r.headers.get("location");
        await r.body?.cancel().catch(() => {});
        if (!loc) { last = r; break; }
        current = new URL(loc, current).toString();
        continue;
      }
      if (r.ok || r.status === 206) return r;
      console.error("vorek-cloud upstream", r.status, (() => { try { return new URL(current).hostname; } catch { return "?"; } })());
      last = r;
      break; // probar la siguiente variante de cabeceras, tambien ante 400
    }
    await last?.body?.cancel().catch(() => {});
  }
  if (!last) throw new CloudError("No se pudo conectar con TeraBox para traer el archivo. Inténtalo otra vez.", "upstream");
  return last;
}

async function freshDlink(ndus: string, fsId: number): Promise<{ dlink: string; name: string }> {
  const tb = new TeraBox(ndus);
  const r = assertOk(await tb.download([fsId]), "No se pudo preparar el archivo");
  const item = itemsFrom(r)[0] || {};
  const dlink = urlString(item.dlink) || urlString(r.dlink) || urlString(item);
  if (!dlink) throw new Error("TeraBox no devolvió enlace para este archivo");
  return { dlink, name: item.server_filename || "" };
}

async function serveStream(req: Request, url: URL): Promise<Response> {
  const payload = await readToken(url.searchParams.get("t") || "");
  const range = req.headers.get("range");
  const headOnly = req.method === "HEAD";

  if (payload.k === "thumb") {
    const up = await fetchUpstream(urlString(payload.u), String(payload.ndus || ""), null);
    if (!up.ok) { await up.body?.cancel().catch(() => {}); throw new Error("Miniatura no disponible"); }
    const ct = up.headers.get("content-type") || "";
    const headers: Record<string, string> = {
      ...corsHeaders(req),
      "Content-Type": ct.startsWith("image/") ? ct : "image/jpeg",
      "Cache-Control": "private, max-age=604800, immutable",
    };
    if (headOnly) { await up.body?.cancel().catch(() => {}); return new Response(null, { headers }); }
    return new Response(up.body, { headers });
  }

  const name = String(payload.name || "archivo");
  const dl = url.searchParams.get("dl") === "1";
  const savedDlink = urlString(payload.dlink);
  let up = savedDlink
    ? await fetchUpstream(savedDlink, String(payload.ndus), range)
    : null;
  if (!up || (!up.ok && up.status !== 206)) {
    // El dlink pudo caducar: se pide uno nuevo con la sesión y se reintenta.
    await up?.body?.cancel().catch(() => {});
    const fresh = await freshDlink(String(payload.ndus), Number(payload.fs_id));
    up = await fetchUpstream(fresh.dlink, String(payload.ndus), range);
  }
  if (!up.ok && up.status !== 206) {
    const status = up.status;
    await up.body?.cancel().catch(() => {});
    throw new CloudError(
      status === 401 || status === 403
        ? SESSION_MSG
        : `TeraBox no entregó el archivo (${status}). Inténtalo otra vez.`,
      status === 401 || status === 403 ? "session_expired" : "upstream",
    );
  }
  const headers: Record<string, string> = {
    ...corsHeaders(req),
    "Content-Type": mimeOf(name),
    "Content-Disposition": disposition(dl ? "attachment" : "inline", name),
    "Accept-Ranges": "bytes",
    "Cache-Control": "private, no-store",
    "X-Content-Type-Options": "nosniff",
  };
  for (const h of ["content-length", "content-range"]) {
    const v = up.headers.get(h);
    if (v) headers[h] = v;
  }
  if (headOnly) {
    await up.body?.cancel().catch(() => {});
    return new Response(null, { status: up.status, headers });
  }
  return new Response(up.body, { status: up.status, headers });
}

async function requireOwner(req: Request): Promise<Any> {
  const auth = req.headers.get("authorization") || "";
  if (!auth.toLowerCase().startsWith("bearer ")) return null;
  const url = Deno.env.get("SUPABASE_URL");
  const anon = Deno.env.get("SUPABASE_ANON_KEY");
  if (!url || !anon) return null;
  const r = await fetch(url + "/auth/v1/user", {
    headers: { "Authorization": auth, "apikey": anon },
    signal: AbortSignal.timeout(10000),
  });
  if (!r.ok) return null;
  const user = await r.json().catch(() => null);
  return user && String(user.email || "").toLowerCase() === OWNER_EMAIL ? user : null;
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") return new Response(null, { headers: corsHeaders(req) });
  // Ver/descargar: el navegador no puede mandar cabeceras en <video>/<img>,
  // así que el permiso va en el enlace temporal cifrado (solo lo crea la
  // cuenta propietaria por POST y caduca en horas).
  if (req.method === "GET" || req.method === "HEAD") {
    try {
      return await serveStream(req, new URL(req.url));
    } catch (e) {
      const err = e as CloudError;
      console.error("vorek-cloud stream error", err.code || "", cleanErr(err.message));
      return new Response(cleanErr(err.message) || "No se pudo abrir el archivo", {
        status: err.code === "session_expired" ? 401
          : err.code === "token_expired" ? 410
          : err.code === "bad_token" ? 400
          : 502,
        headers: { ...corsHeaders(req), "Content-Type": "text/plain; charset=utf-8" },
      });
    }
  }
  if (req.method !== "POST") return json(req, { error: "Método no permitido" }, 405);
  try {
    const owner = await requireOwner(req);
    if (!owner) {
      return json(req, { error: "VOREK Cloud es privado: entra con la cuenta propietaria de VREK" }, 403);
    }
    const ct = req.headers.get("content-type") || "";

    // Subida por partes: multipart con la parte del archivo.
    if (ct.includes("multipart/form-data")) {
      const form = await req.formData();
      let ndus = String(form.get("ndus") || "").trim();
      if (!ndus) ndus = await loadSavedNdus();
      if (!ndus) return json(req, { error: "Conecta tu cuenta de TeraBox primero", code: "session_expired" }, 401);
      const dirRaw = cleanPath(form.get("dir") || "/VorekCloud");
      const dir = dirRaw === "/" ? "/VorekCloud" : (dirRaw === "/VorekCloud" || dirRaw.startsWith("/VorekCloud/") ? dirRaw : "/VorekCloud" + dirRaw);
      const name = cleanName(form.get("name"));
      const uploadid = String(form.get("uploadid") || "");
      const partseq = parseInt(String(form.get("partseq") || "0")) || 0;
      let uhost = String(form.get("uhost") || "");
      if (!/^https:\/\/[a-z0-9.-]+\.terabox\.com$/i.test(uhost)) uhost = "https://c-all.terabox.com";
      const file = form.get("file");
      if (!(file instanceof Blob)) return json(req, { error: "No llegó la parte del archivo" }, 400);
      const tb = new TeraBox(ndus);
      const r = await tb.uploadChunk(uhost, dir, name, uploadid, partseq, file);
      return json(req, { ok: true, md5: r.md5 || null });
    }

    const body = await req.json().catch(() => ({}));
    const action = String(body.action || "");
    if (action === "disconnect") {
      await deleteSavedNdus();
      return json(req, { ok: true, saved: false });
    }
    // Favoritos y actividad sincronizados en su cuenta (tabla cerrada,
    // solo service role tras verificar la cuenta propietaria).
    if (action === "prefs-get" || action === "prefs-set") {
      const prefsUrl = (Deno.env.get("SUPABASE_URL") || "") + "/rest/v1/vorek_cloud_prefs";
      if (action === "prefs-get") {
        const r = await fetch(prefsUrl + "?owner_email=eq." + encodeURIComponent(OWNER_EMAIL) +
          "&select=favorites,activity&limit=1",
          { headers: serviceHeaders(), signal: AbortSignal.timeout(10000) });
        if (!r.ok) return json(req, { favorites: [], activity: [] });
        const rows = await r.json().catch(() => []);
        return json(req, { favorites: rows?.[0]?.favorites || [], activity: rows?.[0]?.activity || [] });
      }
      const favorites = Array.isArray(body.favorites)
        ? body.favorites.filter((x: Any) => Number.isFinite(Number(x))).slice(0, 5000) : [];
      const activity = Array.isArray(body.activity)
        ? body.activity.slice(0, 80).map((a: Any) => ({
            txt: String(a?.txt || "").slice(0, 200), at: Number(a?.at) || Date.now(),
          })) : [];
      const r = await fetch(prefsUrl + "?on_conflict=owner_email", {
        method: "POST",
        headers: { ...serviceHeaders(), "Prefer": "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({ owner_email: OWNER_EMAIL, favorites, activity,
          updated_at: new Date().toISOString() }),
        signal: AbortSignal.timeout(10000),
      });
      if (!r.ok) {
        console.error("vorek-cloud prefs-set failed", r.status);
        return json(req, { error: "No se pudieron sincronizar tus favoritos" }, 502);
      }
      return json(req, { ok: true });
    }
    let ndus = String(body.ndus || "").trim();
    const fromSaved = !ndus;
    if (!ndus) ndus = await loadSavedNdus();
    if (action === "connection-status") {
      if (!ndus) return json(req, { saved: false, valid: false });
      const tb0 = new TeraBox(ndus);
      const confirmedInvalid = (r: Any) => {
        const e = errnoOf(r);
        const raw = String(r?.errmsg || r?.msg || r?.error_msg || "");
        return e === -6 || /not logged|login required|bduss|ndus.*(invalid|expired)/i.test(raw);
      };
      let lastErr: Any = null;
      for (let attempt = 0; attempt < 3; attempt++) {
        try {
          const check = await tb0.checkLogin();
          if (errnoOf(check) === 0 || tb0.accountId) {
            let name = "Cuenta TeraBox", vip = false;
            try {
              const info = await tb0.userInfo();
              const rec = info?.records?.[0];
              if (rec) { name = rec.uname || name; vip = (rec.vip_type || 0) > 0; }
            } catch { /* nombre opcional */ }
            const q = await tb0.quota().catch(() => null);
            return json(req, { saved: true, valid: true, user: { name, vip },
              quota: q && errnoOf(q) === 0 ? { total: q.total, used: q.used } : null });
          }
          const q0 = await tb0.quota().catch(() => null);
          if (q0 && errnoOf(q0) === 0) {
            return json(req, { saved: true, valid: true, user: { name: "Cuenta TeraBox", vip: false },
              quota: { total: q0.total, used: q0.used } });
          }
          if (confirmedInvalid(check) && q0 && confirmedInvalid(q0)) {
            return json(req, { saved: true, valid: false, confirmed: true });
          }
          lastErr = check;
        } catch (e) { lastErr = e; }
        await new Promise((r) => setTimeout(r, 700 * (attempt + 1)));
      }
      // Error temporal/red: NO marcar caducada. Entra con la guardada y
      // las vistas reintentan; solo se pide nueva si TeraBox confirma.
      return json(req, { saved: true, valid: true, degraded: true,
        user: { name: "Cuenta TeraBox", vip: false }, quota: null });
    }
    if (!ndus) {
      return json(req, { error: "Conecta tu cuenta de TeraBox primero", code: "session_expired" }, 401);
    }
    const tb = new TeraBox(ndus);
    // VOREK Cloud es algo APARTE dentro de TeraBox: solo su carpeta propia.
    // Nada fuera de /VorekCloud se lista, busca, cuenta ni se toca.
    const ROOT = "/VorekCloud";
    const inRoot = (path: Any) => {
      const pth = String(path || "");
      return pth === ROOT || pth.startsWith(ROOT + "/");
    };
    const scopePath = (path: Any) => {
      const pth = cleanPath(path || ROOT);
      if (pth === "/") return ROOT;
      return inRoot(pth) ? pth : ROOT + pth;
    };
    const ensureRoot = async () => {
      try {
        const r = await tb.list(ROOT);
        if (errnoOf(r) !== 0) await tb.mkdir(ROOT).catch(() => {});
      } catch { try { await tb.mkdir(ROOT); } catch { /* ya existe */ } }
    };
    const crawlAll = async () => {
      await ensureRoot();
      const out: Any[] = [];
      const queue: string[] = [ROOT];
      let folders = 0;
      while (queue.length && folders < 300 && out.length < 20000) {
        const batch = queue.splice(0, 8);
        const results = await Promise.all(batch.map(async (d) => {
          folders++;
          try { return listFrom(await tb.list(d)); } catch { return []; }
        }));
        for (const list of results) for (const f of list) {
          if (!inRoot(f.path)) continue;
          out.push(f);
          if (f.isdir && f.path) queue.push(String(f.path));
        }
      }
      return out;
    };
    const typeKey = (f: Any) => {
      const ext = String(f.server_filename || "").split(".").pop()?.toLowerCase() || "";
      if (f.category === 3 || ["jpg","jpeg","png","gif","webp","bmp","svg","heic","avif"].includes(ext)) return "fotos";
      if (f.category === 1 || ["mp4","mkv","mov","avi","webm","m4v"].includes(ext)) return "videos";
      if (f.category === 2 || ["mp3","wav","flac","ogg","m4a","aac","opus"].includes(ext)) return "musica";
      if (f.category === 4 || ["pdf","doc","docx","txt","md","xls","xlsx","ppt","pptx","csv"].includes(ext)) return "documentos";
      return "otros";
    };

    switch (action) {
      case "connect": {
        const check = await tb.checkLogin().catch((e) => { throw new Error("No se pudo verificar la sesión: " + e.message); });
        if (errnoOf(check) !== 0 && !tb.accountId) {
          const q = await tb.quota().catch(() => null);
          if (!q || errnoOf(q) !== 0) throw new CloudError(SESSION_MSG, "session_expired");
        }
        let name = "Cuenta TeraBox", vip = false;
        try {
          const info = await tb.userInfo();
          const rec = info?.records?.[0];
          if (rec) { name = rec.uname || name; vip = (rec.vip_type || 0) > 0; }
        } catch { /* nombre opcional */ }
        await ensureRoot();
        const q = await tb.quota().catch(() => null);
        let saved = fromSaved;
        if (body.save === true && ndus) {
          await saveNdus(ndus, name, String(owner.id || ""));
          saved = true;
        }
        return json(req, {
          ok: true, saved, user: { name, vip },
          quota: q && errnoOf(q) === 0 ? { total: q.total, used: q.used } : null,
        });
      }
      case "stats": {
        const stats: Record<string, { count: number; size: number }> = {
          documentos: { count: 0, size: 0 }, fotos: { count: 0, size: 0 },
          videos: { count: 0, size: 0 }, musica: { count: 0, size: 0 },
          otros: { count: 0, size: 0 },
        };
        const all = await crawlAll();
        for (const f of all) {
          if (f.isdir) continue;
          const k = typeKey(f);
          stats[k].count++;
          stats[k].size += Number(f.size) || 0;
        }
        return json(req, { stats });
      }
      case "quota": {
        const q = assertOk(await tb.quota(), "No se pudo leer el espacio");
        return json(req, { total: q.total ?? 1099511627776, used: q.used ?? 0 });
      }
      case "list": {
        const dir = scopePath(body.dir || ROOT);
        await ensureRoot();
        const r = assertOk(await tb.list(dir), "No se pudo abrir la carpeta");
        return json(req, { list: listFrom(r).filter((f: Any) => inRoot(f.path)), dir });
      }
      case "search": {
        const q = String(body.q || "").trim();
        if (!q) return json(req, { list: [] });
        const r = assertOk(await tb.search(q), "La búsqueda falló");
        return json(req, { list: listFrom(r).filter((f: Any) => inRoot(f.path)) });
      }
      case "category": {
        const keyById: Record<number, string> = { 1: "videos", 2: "musica", 3: "fotos", 4: "documentos", 6: "otros" };
        const key = keyById[Number(body.id || 3)] || "fotos";
        const all = await crawlAll();
        const list = all.filter((f: Any) => !f.isdir && typeKey(f) === key)
          .sort((a: Any, b: Any) => (Number(b.server_mtime) || 0) - (Number(a.server_mtime) || 0));
        return json(req, { list });
      }
      case "recent": {
        const all = await crawlAll();
        const list = all.filter((f: Any) => !f.isdir)
          .sort((a: Any, b: Any) => (Number(b.server_mtime) || 0) - (Number(a.server_mtime) || 0))
          .slice(0, 100);
        return json(req, { list });
      }
      case "trash": {
        const r = await tb.trash();
        return json(req, { list: listFrom(r).filter((f: Any) => inRoot(f.path)), errno: errnoOf(r) });
      }
      case "trash-clear": {
        throw new Error("Usa eliminar para siempre por elemento: vaciar global tocaría archivos fuera de tu carpeta VorekCloud");
      }
      case "trash-restore":
      case "trash-delete": {
        const items = Array.isArray(body.items) ? body.items : [];
        if (!items.length) throw new Error("Selecciona al menos un elemento de la papelera");
        if (items.some((i: Any) => !i.path || !inRoot(i.path))) {
          throw new Error("Solo se puede tocar lo de tu carpeta VorekCloud");
        }
        const ids = items.map((i: Any) => Number(i.fs_id)).filter(Boolean);
        if (!ids.length) throw new Error("Esos elementos no traen identificador");
        const r = action === "trash-restore" ? await tb.trashRestore(ids) : await tb.trashDelete(ids);
        return json(req, assertOk(r, action === "trash-restore"
          ? "TeraBox no permitió restaurar desde aquí. Ábrelo en terabox.com, Papelera, Restaurar."
          : "TeraBox no permitió eliminar para siempre desde aquí. Ábrelo en terabox.com, Papelera."));
      }
      case "mkdir": {
        return json(req, assertOk(await tb.mkdir(scopePath(body.path)), "No se pudo crear la carpeta"));
      }
      case "op": {
        const op = String(body.op || "");
        if (!["rename", "move", "copy", "delete"].includes(op)) throw new Error("Operación no válida");
        const items = Array.isArray(body.items) ? body.items : [];
        if (!items.length) throw new Error("Selecciona al menos un archivo");
        if (items.some((i: Any) => !i.path || !inRoot(i.path))) {
          throw new Error("Ese archivo está fuera de tu carpeta VorekCloud y no se toca desde aquí");
        }
        let params: Any;
        if (op === "delete") params = items.map((i: Any) => cleanPath(i.path));
        else if (op === "rename") params = items.map((i: Any) => ({ id: i.fs_id, path: cleanPath(i.path), newname: cleanName(i.newname) }));
        else {
          const dest = scopePath(body.dest || ROOT);
          params = items.map((i: Any) => ({
            path: cleanPath(i.path), dest,
            newname: i.server_filename || cleanPath(i.path).split("/").pop(),
            ondup: "newcopy",
          }));
        }
        return json(req, assertOk(await tb.filemanager(op, params), "La operación falló"));
      }
      case "download": {
        const items = Array.isArray(body.items) && body.items.length
          ? body.items
          : (Array.isArray(body.ids) ? body.ids : []).map((id: Any) => ({ fs_id: id }));
        const ids = items.map((i: Any) => Number(i.fs_id)).filter(Boolean);
        if (!ids.length) throw new Error("Selecciona un archivo para descargar");
        const r = assertOk(await tb.download(ids), "No se pudo preparar la descarga");
        const byId = new Map(itemsFrom(r).map((x: Any) => [Number(x.fs_id), x]));
        const exp = Math.floor(Date.now() / 1000) + 6 * 3600;
        const links = [];
        for (const item of items) {
          const fsId = Number(item.fs_id);
          const found = byId.get(fsId);
          const name = String(item.name || found?.server_filename || "archivo");
          const token = await makeToken({
            k: "file", ndus, fs_id: fsId, name,
            dlink: urlString(found?.dlink) || urlString(r.dlink) || urlString(found), exp,
          });
          const url = streamBase() + "?t=" + token;
          links.push({ fs_id: fsId, name, url, download_url: url + "&dl=1" });
        }
        if (!links.length) throw new Error("TeraBox no devolvió enlace de descarga");
        return json(req, { links });
      }
      case "thumbs": {
        // Miniaturas muy pequenas (url1) por el puente, con cache larga.
        // Acepta URL directas y archivos por fs_id: si el listado no trajo
        // miniatura, se busca en su carpeta dentro de /VorekCloud.
        const urls = (Array.isArray(body.urls) ? body.urls : []).slice(0, 80);
        const wanted = (Array.isArray(body.files) ? body.files : []).slice(0, 80);
        const exp = Math.floor(Date.now() / 1000) + 12 * 3600;
        const out: Record<string, string> = {};
        const byId: Record<string, string> = {};
        const proxy = async (clean: string) => {
          const parsed = new URL(clean);
          if (parsed.protocol !== "https:" ||
              !/(^|\.)(terabox\.com|baidupcs\.com|dubox\.com)$/i.test(parsed.hostname)) return "";
          const token = await makeToken({ k: "thumb", ndus, u: parsed.toString(), exp });
          return streamBase() + "?t=" + token;
        };
        for (const u of urls) {
          try { const clean = urlString(u); if (!clean) continue;
            const pr = await proxy(clean); if (pr) out[clean] = pr;
          } catch { /* URL invalida: se omite */ }
        }
        if (wanted.length) {
          const parents = new Map<string, Any[]>();
          for (const f of wanted) {
            const path = cleanPath(f?.path || "");
            if (!inRoot(path) || path === ROOT) continue;
            const parent = path.slice(0, path.lastIndexOf("/")) || ROOT;
            if (!parents.has(parent)) parents.set(parent, []);
            parents.get(parent)!.push(f);
          }
          for (const [parent, items] of parents) {
            try {
              const r = await tb.list(parent);
              const found = new Map(listFrom(r).map((x: Any) => [Number(x.fs_id), x]));
              for (const f of items) {
                const item = found.get(Number(f.fs_id));
                const clean = urlString(item?.thumbs?.url1) || urlString(item?.thumb) ||
                  urlString(item?.thumbs?.url2) || urlString(item?.thumbs?.url3);
                if (!clean) continue;
                const pr = await proxy(clean).catch(() => "");
                if (pr) byId[String(f.fs_id)] = pr;
              }
            } catch { /* el frontend usa respaldo */ }
          }
        }
        return json(req, { urls: out, byId });
      }
      case "shares": {
        const r = await tb.shares();
        return json(req, { list: (r?.list || r?.data?.list || []).filter((x: Any) => !x.path || inRoot(x.path)), errno: errnoOf(r) });
      }
      case "share": {
        const ids = (Array.isArray(body.ids) ? body.ids : []).map(Number).filter(Boolean);
        if (!ids.length) throw new Error("Selecciona un archivo para compartir");
        const pass = String(body.pass || "");
        if (pass && !/^[0-9a-zA-Z]{4}$/.test(pass)) throw new Error("La clave del enlace debe tener 4 caracteres");
        const period = [0, 1, 7, 30].includes(Number(body.period)) ? Number(body.period) : 0;
        const r = assertOk(await tb.shareSet(ids, pass, period), "No se pudo crear el enlace");
        return json(req, {
          ok: true,
          link: urlString(r.shorturl) || urlString(r.link) || urlString(r.data?.shorturl) || null,
          shareid: r.shareid || r.data?.shareid || null,
          pass: pass || null, period,
        });
      }
      case "share-cancel": {
        const ids = Array.isArray(body.ids) ? body.ids : [];
        if (!ids.length) throw new Error("Sin enlaces seleccionados");
        return json(req, assertOk(await tb.shareCancel(ids), "No se pudo cancelar el enlace"));
      }
      case "remote-upload": {
        const urls = String(body.urls || "").split(/\s+/).filter((u) => /^https?:\/\//i.test(u));
        if (!urls.length) throw new Error("Pega al menos un enlace http válido");
        const dir = scopePath(body.dir || ROOT);
        const r = await tb.remoteUpload(urls.join("\n"), dir);
        return json(req, { ok: errnoOf(r) === 0, errno: errnoOf(r), msg: r?.msg || r?.errmsg || null });
      }
      case "upload-precreate": {
        const dir = scopePath(body.dir || ROOT);
        const name = cleanName(body.name);
        const size = Number(body.size || 0);
        if (!size) throw new Error("Archivo vacío");
        const pre = assertOk(await tb.precreate(dir, name, size, body.hash || {}), "TeraBox rechazó la subida");
        const uhost = await tb.uploadHost().catch(() => "https://c-all.terabox.com");
        return json(req, {
          ok: true,
          uploadid: pre.uploadid || pre.data?.uploadid || "",
          return_type: pre.return_type ?? pre.data?.return_type ?? null,
          uhost,
        });
      }
      case "upload-create": {
        const dir = scopePath(body.dir || ROOT);
        const name = cleanName(body.name);
        const size = Number(body.size || 0);
        const created = assertOk(
          await tb.createFile(dir, name, size, body.hash || {}, String(body.uploadid || "")),
          "No se pudo terminar la subida",
        );
        return json(req, { ok: true, name, dir, size, path: created.path || created.data?.path || `${dir}/${name}` });
      }
      default:
        return json(req, { error: "Acción no válida" }, 400);
    }
  } catch (e) {
    const err = e as CloudError;
    return json(
      req,
      { error: cleanErr(err.message) || "Error inesperado", code: err.code || "" },
      err.code === "session_expired" ? 401 : 500,
    );
  }
});
