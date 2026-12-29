/* HOBITU STOK — barkodla canlı stok sorgulama (Cloudflare Worker)
   Cloudflare > Worker > Settings > Variables and Secrets bölümüne eklenecekler:
     TSOFT_CLIENT_ID      T-Soft API anahtarının Client ID değeri
     TSOFT_CLIENT_SECRET  T-Soft API anahtarının Client Secret değeri (Secret)
     SIFRE                Programa giriş şifresi, en az 8 karakter (Secret)
   Bu dosyaya şifre veya anahtar YAZMAYIN. Program siteden yalnızca okur, hiçbir şeyi değiştirmez. */

const DOMAIN = 'www.hobitu.com';
const API = 'https://' + DOMAIN + '/api/v3/admin/2026-01';
const JSONAPI = 'application/vnd.api+json';
const GUN = 86400;
const KIMLIK = 'HobituStok/13 (Cloudflare Worker; ' + DOMAIN + ')'; // program kendini siteye bu adla tanıtır

class Hata extends Error {
  constructor(mesaj, durum = 502) { super(mesaj); this.durum = durum; }
}

/* ---------- T-Soft bağlantısı ---------- */
let anahtar = null;       // { token, biter }
let anahtarIstegi = null; // aynı anda tek token isteği

async function istek(url, secenek) {
  try {
    return await fetch(url, { ...secenek, headers: { 'User-Agent': KIMLIK, ...secenek?.headers }, signal: AbortSignal.timeout(12000) });
  } catch {
    throw new Hata('Siteye ulaşılamadı. Birkaç saniye sonra tekrar okutun.');
  }
}

/* yanıtta anahtar veya token geçerse gizle */
function temiz(env, y) {
  for (const k of [env.TSOFT_CLIENT_SECRET, env.TSOFT_CLIENT_ID, env.SIFRE]) if (yazi(k)) y = y.split(yazi(k)).join('***');
  return y.replace(/("access_?token"\s*:\s*")[^"]+/gi, '$1***');
}
/* Bağlantı tanısı: T-Soft'un asıl yanıtı ve programın dışarıdan görünen adresi. Hiçbir şeyi değiştirmez. */
async function tani(env) {
  const dene = async (ad, url, secenek) => {
    try {
      const r = await fetch(url, { ...secenek, signal: AbortSignal.timeout(10000) }), b = {};
      for (const k of ['server', 'content-type', 'cf-ray', 'cf-mitigated', 'x-request-id', 'date']) if (r.headers.get(k)) b[k] = r.headers.get(k);
      const y = temiz(env, await r.text());
      return { ad, kod: r.status, baslik: b, yanit: /<html/i.test(y) ? y.replace(/<(script|style)[\s\S]*?<\/\1>/gi, '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').slice(0, 400) : y.slice(0, 600) };
    } catch (e) { return { ad, hata: String(e?.message || e) }; }
  };
  const iste = (ek) => ({ method: 'POST', headers: { Accept: JSONAPI, 'Content-Type': JSONAPI, ...ek },
    body: JSON.stringify({ data: { type: 'client-tokens', attributes: { clientId: env.TSOFT_CLIENT_ID.trim(), clientSecret: env.TSOFT_CLIENT_SECRET.trim() } } }) });
  const u = API + '/auth/client-tokens';
  return Promise.all([
    dene('token, eski istek', u, iste({})), dene('token, programın adıyla', u, iste({ 'User-Agent': KIMLIK })),
    dene('sitenin gördüğü adres', 'https://' + DOMAIN + '/cdn-cgi/trace', {}),
    dene('Cloudflare dışından görünen adres', 'https://checkip.amazonaws.com/', {}),
  ]);
}

async function tokenAl(env) {
  if (anahtar && anahtar.biter > Date.now()) return anahtar.token;
  anahtarIstegi ??= (async () => {
    const r = await istek(API + '/auth/client-tokens', {
      method: 'POST',
      headers: { Accept: JSONAPI, 'Content-Type': JSONAPI },
      body: JSON.stringify({ data: { type: 'client-tokens', attributes: {
        clientId: env.TSOFT_CLIENT_ID.trim(), clientSecret: env.TSOFT_CLIENT_SECRET.trim() } } }),
    });
    if (r.status === 401) throw new Hata('T-Soft anahtarı kabul edilmedi. Client ID ve Client Secret değerlerini kontrol edin.');
    if (r.status === 403) {
      const y = temiz(env, await r.text().catch(() => '')), j = (() => { try { return JSON.parse(y); } catch { return null; } })();
      const neden = j?.errors?.[0]?.detail || j?.errors?.[0]?.title || j?.error_description || j?.message || '';
      throw new Hata('T-Soft bağlantıyı engelledi.' + (neden ? ' T-Soft yanıtı: ' + String(neden).slice(0, 200) : ' (kod 403)'));
    }
    if (r.status === 429) throw new Hata('Çok sık bağlanıldı. Bir dakika bekleyip tekrar deneyin.');
    if (!r.ok) throw new Hata('T-Soft anahtar isteğini reddetti (kod ' + r.status + ').');
    const a = (await r.json().catch(() => null))?.data?.attributes;
    if (!a?.accessToken) throw new Hata('T-Soft beklenmeyen bir yanıt verdi (anahtar alınamadı).');
    anahtar = { token: a.accessToken, biter: Date.now() + Math.max(60, (a.expiresIn || 3600) - 300) * 1000 };
    return anahtar.token;
  })().finally(() => { anahtarIstegi = null; });
  return anahtarIstegi;
}

async function oku(env, yol, parametre, tekrar = true) {
  const token = await tokenAl(env);
  const url = API + yol + (parametre ? '?' + new URLSearchParams(parametre) : '');
  const r = await istek(url, { headers: { Accept: JSONAPI, Authorization: 'Bearer ' + token } });
  if (r.status === 401 && tekrar) {
    if (anahtar?.token === token) anahtar = null;
    return oku(env, yol, parametre, false);
  }
  if (!r.ok) {
    const e = await r.json().catch(() => null);
    const ayrinti = e?.errors?.[0]?.detail || '';
    const h = new Hata(
      r.status === 403 ? 'T-Soft izin vermedi. API anahtarında Ürünler için Okuma izni ve Ağ kısıtında Cloudflare olmalı. ' + ayrinti
      : r.status === 429 ? 'Çok hızlı sorgulandı. Birkaç saniye bekleyin.'
      : 'T-Soft hata verdi (kod ' + r.status + '). ' + ayrinti);
    h.kod = r.status;
    if (r.status === 429) { h.durum = 429; h.bekle = Math.min(60, Math.max(1, Number(r.headers.get('Retry-After')) || 10)); }
    throw h;
  }
  const j = await r.json().catch(() => null);
  if (!j || !('data' in j)) throw new Hata('T-Soft beklenmeyen bir yanıt verdi.');
  return j;
}

/* ---------- Ürün arama ---------- */
const yazi = (x) => (x == null ? '' : String(x).trim());
const sayi = (x) => (x == null || x === '' || !Number.isFinite(Number(x)) ? null : Number(x));

// 12 haneli UPC ile başında 0 olan 13 haneli EAN aynı barkoddur.
function adaylar(q) {
  if (/^\d{12}$/.test(q)) return [q, '0' + q];
  if (/^0\d{12}$/.test(q)) return [q, q.slice(1)];
  return [q];
}

/* T-Soft resmi "D58/36954.jpg" gibi verir; sitedeki adresi /urun-36954-58-O.jpg olur. */
function resimYolu(img1) {
  const y = yazi(img1);
  if (/^https:\/\/\S+$/i.test(y)) return y;
  const m = /(\d+)\/(\d+)\.(jpe?g|png|webp|gif)$/i.exec(y);
  return m ? 'https://' + DOMAIN + '/urun-' + m[2] + '-' + m[1] + '-O.jpg' : null;
}
function anaResim(l) {
  const s = l.map((i) => ({ yol: resimYolu(i.attributes?.img1), no: sayi(i.attributes?.listNo) ?? 999 }))
    .filter((x) => x.yol).sort((a, b) => (b.no === 1) - (a.no === 1) || a.no - b.no);
  return s[0]?.yol || null;
}
function resimBul(kayit, dahil) {
  const idler = [].concat(kayit.relationships?.images?.data || []).map((x) => String(x.id));
  return anaResim((dahil || []).filter((i) => i.attributes?.img1 &&
    (idler.includes(String(i.id)) || yazi(i.attributes.productId) === String(kayit.id))));
}
/* Resimler tek tek sorulur: T-Soft çoklu sorguda yalnızca ilk ürünün resmini döndürüyor. */
const resimBellek = new Map();
async function resimSor(env, id) {
  if (resimBellek.has(id)) return resimBellek.get(id);
  const r = await oku(env, '/catalog/product-images', { 'filter[productId]': id, sort: 'listNo', 'page[size]': '20' });
  const yol = anaResim(r.data.filter((i) => yazi(i.attributes?.productId) === id));
  if (resimBellek.size > 5000) resimBellek.clear();
  if (yol) resimBellek.set(id, yol);
  return yol;
}
/* Yalnızca açılan ürün için. Hata olursa stok yine gösterilir. */
async function resimTamamla(env, urunler) {
  if (urunler.length > 3) return;
  await Promise.all(urunler.filter((u) => !u.resim).map(async (u) => {
    try { u.resim = await resimSor(env, u.id); } catch (e) { console.warn('resim', e.message); }
  }));
}

function urunYap(k, dahil) {
  const a = k.attributes || {};
  // T-Soft fiyatı KDV hariç gönderiyor (sitede 110 TL olan ürün 100 geliyor); KDV burada eklenir.
  const oran = sayi(a.taxRate), kdv = 1 + (oran || 0) / 100;
  const fiyat = sayi(a.price), indirim = sayi(a.discountPrice);
  const pbId = yazi(k.relationships?.currency?.data?.id || a.currencyId);
  const pb = (dahil || []).find((i) => i.type === 'currencies' && String(i.id) === pbId)?.attributes?.code;
  const slug = yazi(a.slug).replace(/^\/+/, '');
  return {
    id: String(k.id), ad: yazi(a.name) || 'Adsız ürün', kod: yazi(a.wsProductCode || a.productCode),
    barkod: yazi(a.barcode), stok: sayi(a.stock), marka: yazi(a.brand),
    fiyat: fiyat ? fiyat * kdv : null,
    indirimli: indirim && fiyat && indirim < fiyat ? indirim * kdv : null,
    kdvsiz: oran == null,
    paraBirimi: /^[A-Z]{3}$/.test(pb || '') ? pb : 'TRY',
    satista: a.visibility == null ? null : ![false, 0, '0', 'hidden', 'passive'].includes(a.visibility),
    link: slug ? 'https://' + DOMAIN + '/' + slug : null,
    slug, resim: resimBul(k, dahil), secenekler: [],
    model: yazi(a.model), modelId: yazi(a.modelId).replace(/^0$/, ''),
    kat: yazi(a.categoryName), katId: yazi(a.categoryId).replace(/^0$/, ''),
  };
}

function secenekYap(k) {
  const a = k.attributes || {};
  return {
    id: String(k.id), ad: [a.typeName1, a.typeName2].map(yazi).filter(Boolean).join(' / ') || yazi(a.sku) || 'Seçenek',
    barkod: yazi(a.productBarcode), kod: yazi(a.sku || a.variantCode), stok: sayi(a.stock), urunId: yazi(a.productId),
  };
}

async function secenekAra(env, kodlar) {
  const s = { 'page[size]': '50' };
  try {
    return (await oku(env, '/catalog/variants', { 'filter[exact.productBarcode]': kodlar.join(','), ...s })).data;
  } catch (e) {
    if (e.kod !== 400) throw e;
    const l = await Promise.all(kodlar.map((k) => oku(env, '/catalog/variants', { 'filter[productBarcode]': k, ...s })));
    return l.flatMap((x) => x.data);
  }
}

async function secenekleriEkle(env, urun, secili) {
  const s = [];
  for (let n = 1; n <= 5; n++) {
    const r = await oku(env, '/catalog/variants', { 'filter[productId]': urun.id, 'page[size]': '100', 'page[number]': String(n) });
    s.push(...r.data.map(secenekYap));
    if (r.data.length < 100) break;
  }
  urun.secenekler = s.map((x) => ({ ...x, secili: x.id === secili }));
  return urun;
}

const DAHIL = { include: 'images,currency' };

async function barkodAra(env, q) {
  const kodlar = adaylar(q);
  const [urunler, secenekler] = await Promise.all([
    Promise.all(kodlar.map((k) => oku(env, '/catalog/products', {
      'filter[search]': k, 'filter[searchFields]': 'barcode', 'page[size]': '50', ...DAHIL }))),
    secenekAra(env, kodlar),
  ]);
  const tam = (b) => kodlar.includes(yazi(b));

  // Önce renk/beden seçeneğinin kendi barkodu
  const bulunan = new Map();
  for (const v of secenekler.filter((v) => tam(v.attributes?.productBarcode)))
    bulunan.set(yazi(v.attributes.productId), String(v.id));
  const sonuc = await Promise.all([...bulunan].map(async ([urunId, vId]) => {
    const r = await oku(env, '/catalog/products/' + encodeURIComponent(urunId), DAHIL);
    return secenekleriEkle(env, urunYap(r.data, r.included), vId);
  }));

  // Sonra ana ürün barkodu
  const gorulen = new Set(bulunan.keys());
  for (const r of urunler) for (const k of r.data) {
    if (!tam(k.attributes?.barcode) || gorulen.has(String(k.id))) continue;
    gorulen.add(String(k.id));
    sonuc.push(await secenekleriEkle(env, urunYap(k, r.included), null));
  }
  return sonuc;
}

async function sorgula(env, q, elle) {
  const tam = await barkodAra(env, q);
  if (tam.length || !elle) return { tur: 'barkod', urunler: tam };
  const r = await oku(env, '/catalog/products', { 'filter[search]': q, 'page[size]': '30', ...DAHIL });
  const l = r.data.map((k) => urunYap(k, r.included));
  if (l.length === 1) await secenekleriEkle(env, l[0], null);
  return { tur: 'arama', urunler: l };
}

async function urunGetir(env, id) {
  try { return await oku(env, '/catalog/products/' + id, DAHIL); }
  catch (e) { if (e.kod === 404) return null; throw e; }
}

/* Aynı ipliğin diğer renkleri: önce T-Soft katalog kodu, yoksa ürün kodunun ilk üç bölümü
   (00153.001.0269.97945 ile 00153.001.0269.97941 aynı ipliğin iki rengidir). */
async function grupAra(env, aranan, alan, uygun) {
  const l = new Map();
  for (let n = 1; n <= 4; n++) {
    const r = await oku(env, '/catalog/products', { 'filter[search]': aranan, 'filter[searchFields]': alan,
      'page[size]': '100', 'page[number]': String(n), include: 'images' });
    for (const k of r.data) if (uygun(k.attributes || {})) l.set(String(k.id), urunYap(k, r.included));
    if (r.data.length < 100) break;
  }
  return [...l.values()];
}
function renkAdlari(l) {
  const p = l.map((u) => u.ad.split(/\s+/));
  let n = 0;
  while (p.every((x) => n < x.length - 1 && x[n].toLocaleLowerCase('tr') === p[0][n].toLocaleLowerCase('tr'))) n++;
  return l.map((u, i) => ({ id: u.id, renk: p[i].slice(n).join(' '), stok: u.stok, slug: u.slug, resim: u.resim, satista: u.satista,
    ad: u.ad, barkod: u.barkod, marka: u.marka, fiyatsiz: !u.fiyat }));
}
async function renkler(env, id) {
  const r = await urunGetir(env, id);
  if (!r) return { renkler: [] };
  const a = r.data.attributes || {}, kat = yazi(a.catalogCode);
  let l = kat ? await grupAra(env, kat, 'catalogCode', (x) => yazi(x.catalogCode) === kat) : [];
  for (const alan of ['wsProductCode', 'productCode']) {
    if (l.length > 1) break;
    const b = yazi(a[alan]).split('.');
    if (b.length !== 4 || b.some((x) => !x)) continue;
    const on = b.slice(0, 3).join('.') + '.';
    l = await grupAra(env, on, alan, (x) => yazi(x[alan]).startsWith(on));
  }
  if (l.length < 2) return { renkler: [] };
  l = l.filter((x) => x.satista !== false || x.id === id);
  return { renkler: renkAdlari(l).filter((x) => x.id !== id && x.satista !== false)
    .sort((x, y) => (y.stok > 0) - (x.stok > 0) || x.renk.localeCompare(y.renk, 'tr', { numeric: true })) };
}

/* Muadil ip için stoktaki iplerin kısa listesi, sayfa sayfa. Telefon birleştirip saklar. */
async function dizin(env, sayfa) {
  const r = await oku(env, '/catalog/products', { 'filter[inStock]': 'true', 'filter[search]': '00153.001.',
    'filter[searchFields]': 'wsProductCode', sort: 'id', 'page[size]': '100', 'page[number]': String(sayfa) });
  const son = Number(r.meta?.page?.lastPage) || (r.data.length < 100 ? sayfa : sayfa + 1);
  return { son, urunler: r.data.map((k) => urunYap(k)).filter((u) => u.stok > 0 && u.satista !== false && (u.modelId || u.model))
    .map((u) => [u.id, u.ad, u.kod, u.modelId || u.model.toLocaleLowerCase('tr'), u.katId, u.kat, u.stok, u.fiyat == null ? null : Math.round((u.indirimli || u.fiyat) * 100) / 100]) };
}

/* ---------- Giriş ---------- */
const denemeler = new Map(); // ip -> { sayi, biter }

async function imza(sifre, metin) {
  const e = new TextEncoder();
  const k = await crypto.subtle.importKey('raw', e.encode(sifre), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const b = await crypto.subtle.sign('HMAC', k, e.encode(metin));
  return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
}
function esit(a, b) {
  if (a.length !== b.length) return false;
  let f = 0;
  for (let i = 0; i < a.length; i++) f |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return f === 0;
}
async function girisliMi(istek, env) {
  const m = /(?:^|;\s*)hs=(\d+)\.([0-9a-f]{64})/.exec(istek.headers.get('Cookie') || '');
  return !!m && Number(m[1]) > Date.now() && esit(m[2], await imza(env.SIFRE, 'hobitu-stok:' + m[1]));
}
async function giris(istek, env) {
  const ip = istek.headers.get('CF-Connecting-IP') || '-';
  let d = denemeler.get(ip);
  if (d && d.biter < Date.now()) d = null;
  if (d && d.sayi >= 8) throw new Hata('Çok fazla yanlış deneme. 10 dakika sonra tekrar deneyin.', 429);
  const g = await istek.json().catch(() => ({}));
  const verilen = await imza(env.SIFRE, 'giris:' + String(g?.sifre ?? ''));
  if (!esit(verilen, await imza(env.SIFRE, 'giris:' + env.SIFRE))) {
    if (denemeler.size > 5000) denemeler.clear();
    denemeler.set(ip, { sayi: (d?.sayi || 0) + 1, biter: Date.now() + 600000 });
    await new Promise((r) => setTimeout(r, 700));
    throw new Hata('Şifre yanlış.', 403);
  }
  denemeler.delete(ip);
  const biter = Date.now() + 90 * GUN * 1000;
  return json({ tamam: true }, 200, {
    'Set-Cookie': `hs=${biter}.${await imza(env.SIFRE, 'hobitu-stok:' + biter)}; Path=/; Max-Age=${90 * GUN}; HttpOnly; Secure; SameSite=Strict`,
  });
}

/* ---------- Adresler ---------- */
function json(veri, durum = 200, baslik = {}) {
  return new Response(JSON.stringify(veri), {
    status: durum, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...baslik } });
}
function eksikler(env) {
  const e = ['TSOFT_CLIENT_ID', 'TSOFT_CLIENT_SECRET', 'SIFRE'].filter((k) => !yazi(env[k]));
  if (!e.includes('SIFRE') && env.SIFRE.length < 8) e.push('SIFRE (en az 8 karakter olmalı)');
  return e;
}

export default {
  async fetch(request, env) {
    const u = new URL(request.url);
    try {
      if (u.pathname === '/' && request.method === 'GET')
        return new Response(SAYFA, { headers: {
          'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache',
          'X-Frame-Options': 'DENY', 'X-Robots-Tag': 'noindex', 'Referrer-Policy': 'no-referrer',
          'Permissions-Policy': 'camera=(self)' } });
      if (!u.pathname.startsWith('/api/')) return new Response('Bulunamadı', { status: 404 });

      const eksik = eksikler(env);
      if (u.pathname === '/api/durum')
        return json({ surum: 13, eksik, girisli: !eksik.length && (await girisliMi(request, env)) });
      if (eksik.length) throw new Hata('Kurulum eksik: ' + eksik.join(', '), 503);
      if (u.pathname === '/api/giris' && request.method === 'POST') return await giris(request, env);
      if (!(await girisliMi(request, env))) throw new Hata('Oturum kapandı. Yeniden giriş yapın.', 401);

      const id = u.searchParams.get('id');
      if (id !== null && !/^\d{1,12}$/.test(id)) throw new Hata('Geçersiz ürün.', 400);
      if (u.pathname === '/api/renkler' && id) return json(await renkler(env, id));
      if (u.pathname === '/api/stok' && id) {
        const r = await urunGetir(env, id);
        const l = r ? [await secenekleriEkle(env, urunYap(r.data, r.included), null)] : [];
        await resimTamamla(env, l);
        return json({ tur: 'urun', urunler: l });
      }
      if (u.pathname === '/api/stok') {
        const q = yazi(u.searchParams.get('q')).slice(0, 80);
        if (q.length < 2) throw new Hata('Barkod veya ürün adı yazın.', 400);
        const s = await sorgula(env, q, u.searchParams.get('elle') === '1');
        await resimTamamla(env, s.urunler);
        return json(s);
      }
      if (u.pathname === '/api/tani') return json({ zaman: new Date().toISOString(), sonuc: await tani(env) });
      if (u.pathname === '/api/dizin') {
        const n = Number(u.searchParams.get('sayfa'));
        if (!Number.isInteger(n) || n < 1 || n > 200) throw new Hata('Geçersiz sayfa.', 400);
        return json(await dizin(env, n));
      }
      if (u.pathname === '/api/resimler') {
        const idler = [...new Set(yazi(u.searchParams.get('ids')).split(','))].filter((x) => /^\d{1,12}$/.test(x)).slice(0, 5);
        return json({ resimler: Object.fromEntries(await Promise.all(idler.map(async (x) => [x, await resimSor(env, x)]))) });
      }
      if (u.pathname === '/api/resim') {
        const dosya = u.searchParams.get('dosya') || '';
        if (!/^[\w-]{1,200}\.jpg$/i.test(dosya)) return new Response(null, { status: 404 });
        const r = await istek('https://' + DOMAIN + '/' + dosya, {});
        const tur = r.headers.get('Content-Type') || '';
        if (!r.ok || !/^image\/(jpeg|png|webp|gif|avif)/i.test(tur)) return new Response(null, { status: 404 });
        return new Response(r.body, { headers: { 'Content-Type': tur, 'Cache-Control': 'private, max-age=86400', 'X-Content-Type-Options': 'nosniff' } });
      }
      return json({ hata: 'Bulunamadı' }, 404);
    } catch (e) {
      if (e instanceof Hata) return json({ hata: e.message.trim(), bekle: e.bekle }, e.durum);
      console.error(e);
      return json({ hata: 'Beklenmeyen bir hata oldu. Tekrar deneyin.' }, 500);
    }
  },
};

/* ---------- Telefon ekranı ---------- */
const SAYFA = String.raw`<!DOCTYPE html>
<html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Hobitu Stok</title><link rel="icon" href="data:,"><meta name="theme-color" content="#17131a">
<style>
:root{--siyah:#17131a;--pembe:#e6397c;--koyu:#b81f5b;--zemin:#fff;--soluk:#6b6370;--cizgi:#e9e3e8;--var:#0b7a45;--az:#a85b00;--yok:#c4162c}
*{box-sizing:border-box;min-width:0}[hidden]{display:none!important}
body{margin:0;background:var(--zemin);color:var(--siyah);font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-text-size-adjust:100%}
button,input{font:inherit;color:inherit}button{cursor:pointer;touch-action:manipulation}
:focus-visible{outline:3px solid var(--pembe);outline-offset:2px}
.dolu{min-height:50px;border:0;border-radius:12px;background:var(--koyu);color:#fff;font-weight:650;padding:0 20px}
.dolu:disabled{opacity:.6}
#giris{max-width:380px;margin:0 auto;padding:18vh 24px 40px}
#giris h1{font-size:34px;line-height:1.1;margin:0 0 8px}#giris p{margin:0 0 24px;color:var(--soluk)}
#giris form{display:grid;gap:12px}
input{min-height:50px;width:100%;border:1.5px solid #b9b0b8;border-radius:12px;padding:0 14px;background:#fff}
.uyari{color:var(--yok);font-weight:600;margin:0}
#ekran{max-width:620px;margin:0 auto}
#kam{position:relative;height:38vh;min-height:230px;background:var(--siyah);overflow:hidden;color:#fff}
#kam video{width:100%;height:100%;object-fit:cover;display:block}
#hedef{position:absolute;inset:22% 9%;border:3px solid #fff;border-radius:16px;box-shadow:0 0 0 999px #17131a73;pointer-events:none;transition:border-color .15s}
#hedef.ok{border-color:#ff5c9b;border-width:5px}
#kammesaj{position:absolute;inset:0;display:grid;place-content:center;justify-items:center;gap:16px;padding:24px;text-align:center;background:var(--siyah)}
#kammesaj p{margin:0;max-width:34ch}
#fener{position:absolute;right:12px;bottom:12px;min-height:44px;border:0;border-radius:22px;padding:0 18px;background:#fff;color:var(--siyah);font-weight:600}
#fener[aria-pressed=true]{background:#ffd84a}
#kam{transition:height .25s}#buyut{display:none}
#kam.dar{height:92px;min-height:0}.dar #hedef{inset:12px 25%;border-width:2px;border-radius:10px}.dar #fener{display:none}
.dar #buyut{display:flex;align-items:flex-end;justify-content:flex-end;position:absolute;inset:0;width:100%;border:0;padding:8px 10px;background:none}
#buyut span{background:#fff;color:var(--siyah);border-radius:16px;padding:5px 12px;font-size:14px;font-weight:600}
.dar #kammesaj{display:flex;align-items:center;justify-content:center;gap:12px;padding:8px 16px;font-size:14px;text-align:left}.dar #kammesaj .dolu{min-height:44px;flex:none;padding:0 14px}
.dar #kammesaj:not([hidden])~#buyut{display:none}
#ara{display:flex;gap:8px;padding:12px 16px;border-bottom:1px solid var(--cizgi)}#ara input{flex:1}
main{padding:16px 16px calc(32px + env(safe-area-inset-bottom))}
.bos{color:var(--soluk);text-align:center;padding:20px 8px;margin:0}
.urun{padding-bottom:18px}.urun+.urun{border-top:1px solid var(--cizgi);padding-top:18px}
.ust{display:grid;grid-template-columns:120px 1fr;gap:14px;align-items:center}.ust.tek{grid-template-columns:1fr}
.ust img{width:120px;height:140px;object-fit:contain;border-radius:12px;background:#fff;border:1px solid var(--cizgi)}
.urun h2{font-size:19px;line-height:1.25;margin:0 0 4px;overflow-wrap:anywhere}
.alt{color:var(--soluk);font-size:14px;overflow-wrap:anywhere}.fiyat{font-weight:650}.fiyat s{font-weight:400;color:var(--soluk);margin-right:6px}
.stok{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap;margin:14px 0 0;padding:12px 18px;border-radius:14px;color:#fff;background:var(--soluk)}
.stok b{font-size:56px;line-height:1;font-variant-numeric:tabular-nums}.stok span{font-size:18px;font-weight:600}
.stok.var{background:var(--var)}.stok.az{background:var(--az)}.stok.yok{background:var(--yok)}
.sec{list-style:none;margin:12px 0 0;padding:0}.sec li{display:flex;justify-content:space-between;gap:12px;padding:10px 4px;border-bottom:1px solid var(--cizgi)}
.sec b{white-space:nowrap}.sec .var{color:var(--var)}.sec .az{color:var(--az)}.sec .yok{color:var(--yok)}
.urun a{display:inline-flex;align-items:center;min-height:44px;color:var(--koyu);font-weight:600}
.satir{display:flex;width:100%;justify-content:space-between;align-items:center;gap:12px;min-height:52px;padding:8px 4px;border:0;border-bottom:1px solid var(--cizgi);background:none;text-align:left}
.satir b{white-space:nowrap}.satir .var{color:var(--var)}.satir .az{color:var(--az)}.satir .yok{color:var(--yok)}
#gecmis h3{font-size:16px;margin:20px 0 4px}#sil{border:0;background:none;min-height:44px;padding:0 4px;color:var(--soluk);text-decoration:underline}
.renkler h3{font-size:16px;margin:14px 0 8px}
.izgara{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.renk{display:flex;flex-direction:column;border:1px solid var(--cizgi);border-radius:12px;background:#fff;overflow:hidden}
.renk button,.foto{display:block;width:100%;border:0;background:none;padding:0;text-align:left}.foto{width:120px}
.renk .ac{flex:1;display:flex;flex-direction:column;min-height:52px}.renk button:focus-visible{outline-offset:-3px}
#muadil{width:100%;max-width:620px;height:100dvh;max-height:none;margin:0 auto;border:0;padding:0;color:inherit;background:#fff}#muadil[open]{display:flex;flex-direction:column}
#muadil .bas{display:flex;justify-content:space-between;align-items:center;padding:max(8px,env(safe-area-inset-top)) 16px 8px;border-bottom:1px solid var(--cizgi)}#muadil h2{font-size:22px;margin:0}
#mugovde{flex:1;overflow-y:auto;overscroll-behavior:contain;padding-bottom:calc(20px + env(safe-area-inset-bottom))}
.mu{display:flex;width:100%;min-height:62px;margin-top:12px;border:0;border-radius:14px;background:var(--koyu);color:#fff;font-weight:650;font-size:17px;align-items:center;justify-content:space-between;gap:12px;padding:10px 18px;text-align:left}
.mu small{display:block;font-weight:500;font-size:14px}.mu i{font-style:normal;font-size:26px}
.aranan{display:grid;grid-template-columns:52px 1fr;gap:12px;align-items:center;padding:10px 16px;background:#f7f3f6}.aranan .res{height:60px}.aranan strong{display:block;line-height:1.25}
#muadil .res{overflow:hidden;display:grid;place-items:center}#muadil .res img{width:100%;height:100%;object-fit:contain;display:block;min-height:0}#muadil .res small{color:var(--soluk);font-size:13px}
.mkart{margin:12px 16px 0;border:1px solid var(--cizgi);border-radius:14px;padding:12px}.mkart h3{margin:0;font-size:17px;line-height:1.25}.mkart .ust2{display:flex;justify-content:space-between;gap:10px;align-items:baseline}.mkart .ust2 b{white-space:nowrap;font-size:17px}
.fark{color:var(--var);font-weight:650;font-size:14px}.uclu{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin-top:8px;min-height:138px;align-items:stretch}
.uclu>p{grid-column:1/-1;align-self:center;margin:0;text-align:center}.uclu button{border:1px solid var(--cizgi);border-radius:10px;background:#fff;padding:4px;display:flex;flex-direction:column;gap:2px;font-size:13px;line-height:1.2}
.uclu .res{height:84px;width:100%}.uclu span{flex:1;overflow-wrap:anywhere}.uclu b{color:var(--var);font-size:14px}
.ikili{display:grid;grid-template-columns:1fr 1fr;gap:10px;padding:16px}.ikili>div{border:1px solid var(--cizgi);border-radius:14px;padding:8px;text-align:center}.ikili .res{height:min(36vh,280px)}.ikili strong{display:block;line-height:1.25;overflow-wrap:anywhere}
.krs{width:calc(100% - 32px);margin:0 16px;border-collapse:collapse;table-layout:fixed}.krs td{padding:10px 4px;border-bottom:1px solid var(--cizgi);text-align:center;font-weight:600}.krs td:nth-child(2){color:var(--soluk);font-weight:500;font-size:14px}
.krs .var{color:var(--var)}.krs .yok{color:var(--yok)}.mualt{padding:16px;display:grid;gap:10px}.mualt button{margin:0}.ilerleme{height:8px;border-radius:4px;background:var(--cizgi);overflow:hidden;margin:14px auto 0;max-width:260px}.ilerleme i{display:block;height:100%;background:var(--koyu);transition:width .3s}
#galeri{width:100%;max-width:none;height:100dvh;max-height:none;margin:0;border:0;padding:0;color:inherit;background:#fff}#galeri[open]{display:flex;flex-direction:column}
#galeri .bas{display:flex;justify-content:space-between;align-items:center;padding:max(8px,env(safe-area-inset-top)) 16px 8px}#galno{color:var(--soluk);font-weight:600}
#serit{flex:1;display:flex;overflow-x:auto;scroll-snap-type:x mandatory;overscroll-behavior:contain;scrollbar-width:none}#serit::-webkit-scrollbar{display:none}
.kare{flex:0 0 100%;scroll-snap-align:center;scroll-snap-stop:always;display:flex;flex-direction:column}
.kare .res{flex:1;min-height:0;display:grid;place-items:center;padding:0 8px;color:var(--soluk)}.kare .res img{width:100%;height:100%;object-fit:contain;display:block}
.kare .yazi{padding:10px 16px 0;text-align:center}.kare strong{display:block;font-size:20px;line-height:1.25;overflow-wrap:anywhere}.kare b{font-size:18px}
.kare .var{color:var(--var)}.kare .az{color:var(--az)}.kare .yok{color:var(--yok)}
#galeri .son{display:grid;grid-template-columns:52px 1fr 52px;gap:10px;max-width:620px;width:100%;margin:0 auto;padding:12px 16px calc(12px + env(safe-area-inset-bottom))}
#galeri .son button{margin:0;min-height:50px;padding:0}#galeri .ok{font-size:26px;line-height:1}#galeri .son button:disabled{opacity:.3}
.renk small{display:grid;place-content:center;height:100%;font-size:13px;color:var(--soluk)}.renk .res{aspect-ratio:1;background:#fff;width:100%}.renk img{width:100%;height:100%;object-fit:contain;display:block}
.renk .ac span{padding:6px 8px 0;font-size:14px;line-height:1.25;overflow-wrap:anywhere;flex:1}.renk b{padding:2px 8px 8px;font-size:15px}
.renk .var{color:var(--var)}.renk .az{color:var(--az)}.renk .yok{color:var(--yok)}
.bosbtn{min-height:48px;border:1.5px solid var(--koyu);border-radius:12px;background:#fff;color:var(--koyu);font-weight:650;padding:0 18px;width:100%;margin-top:12px}
.adetkutu{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.adetkutu button{min-width:44px;min-height:44px;border:1.5px solid #b9b0b8;border-radius:12px;background:#fff;font-size:20px;font-weight:650}
.adetkutu button:disabled{opacity:.35}.adetkutu input{width:76px;min-height:44px;text-align:center;font-weight:650;padding:0 4px}
.adetkutu .cikar{border:0;font-size:15px;font-weight:600;color:var(--soluk);text-decoration:underline;margin-left:auto}
.ekle .adetkutu{margin-top:12px;padding:10px 12px;border-radius:14px;background:#fbe3ec}
#sipbar{position:fixed;left:0;right:0;bottom:0;padding:10px 16px calc(10px + env(safe-area-inset-bottom));background:#fff;border-top:1px solid var(--cizgi)}
#sipbar .dolu{display:block;width:100%;max-width:588px;margin:0 auto}body.listeli main{padding-bottom:120px}
#siparis{width:100%;max-width:620px;height:100dvh;max-height:none;margin:0 auto;border:0;padding:0;color:inherit;background:#fff}
#siparis .bas{position:sticky;top:0;display:flex;justify-content:space-between;align-items:center;padding:max(10px,env(safe-area-inset-top)) 16px 10px;background:#fff;border-bottom:1px solid var(--cizgi);z-index:1}
#siparis h2{font-size:22px;margin:0}#siparis .ic{padding:0 16px calc(32px + env(safe-area-inset-bottom))}
.kapa{min-height:44px;border:0;background:none;color:var(--koyu);font-weight:650;padding:0 4px}
.marka{display:flex;justify-content:space-between;align-items:center;gap:12px;margin-top:18px}.marka h3{font-size:18px;margin:0}
.marka a{min-height:44px;display:inline-flex;align-items:center;color:var(--koyu);font-weight:650}
.sip{padding:12px 0;border-bottom:1px solid var(--cizgi)}.sip strong{display:block;line-height:1.3;overflow-wrap:anywhere}.sip .adetkutu{margin-top:8px}
#toplu{width:100%;max-width:620px;height:100dvh;max-height:none;margin:0 auto;border:0;padding:0;color:inherit;background:#fff}
#toplu[open]{display:flex;flex-direction:column}
#toplu .bas{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:max(10px,env(safe-area-inset-top)) 16px 10px;border-bottom:1px solid var(--cizgi)}
#toplu h2{font-size:20px;line-height:1.2;margin:0}#toplu .ayar{display:flex;flex-wrap:wrap;align-items:center;gap:8px 12px;padding:10px 16px;background:#fbe3ec}
#toplu .ayar label{display:flex;align-items:center;gap:8px;font-weight:650;flex:1 0 auto}#toplu .ayar input,.tr input[inputmode]{width:68px;min-height:44px;text-align:center;font-weight:650;padding:0 4px}
#topliste{flex:1;overflow-y:auto;overscroll-behavior:contain;padding:0 16px}
.tr{display:grid;grid-template-columns:minmax(0,1fr) 68px;gap:10px;align-items:center;padding:8px 0;border-bottom:1px solid var(--cizgi)}
.tr label{display:grid;grid-template-columns:26px 60px minmax(0,1fr);gap:10px;align-items:center;cursor:pointer;min-height:64px}
.tr input[type=checkbox]{width:24px;height:24px;min-height:0;accent-color:var(--koyu);margin:0}
.tr .res{width:60px;height:60px;border-radius:8px;overflow:hidden;font-size:12px;text-align:center}.tr .res img{width:100%;height:100%;object-fit:contain;display:block}
.tr .res small{display:grid;place-content:center;height:100%;color:var(--soluk)}.tr strong{display:block;line-height:1.25;overflow-wrap:anywhere}
.tr b{font-size:14px}.tr .yok{color:var(--yok)}.tr .az{color:var(--az)}.tr.kapali .res,.tr.kapali strong{opacity:.5}
#toplu .son{padding:10px 16px calc(10px + env(safe-area-inset-bottom));border-top:1px solid var(--cizgi)}#toplu .son .dolu{width:100%}
#topla{display:flex;width:100%;align-items:center;justify-content:space-between;gap:12px;min-height:58px;padding:8px 16px;border:0;border-bottom:1px solid var(--cizgi);background:#fff;text-align:left;font-weight:650}
#topla small{display:block;font-weight:400;font-size:14px;color:var(--soluk)}#topla i{flex:none;width:54px;height:32px;border-radius:16px;background:#8b828a;position:relative;transition:background .15s}#topla i:after{content:"";position:absolute;left:3px;top:3px;width:26px;height:26px;border-radius:50%;background:#fff;transition:transform .15s}
#topla[aria-checked=true]{background:#fbe3ec}#topla[aria-checked=true] i{background:var(--koyu)}#topla[aria-checked=true] i:after{transform:translateX(22px)}#topla[aria-checked=true] small{color:var(--siyah)}#topla:focus-visible{outline-offset:-3px}
.ekle .adetkutu .cikar{background:none}.adetkutu .not{flex:1 0 100%;font-weight:650}.dp{display:grid;grid-template-columns:44px 80px minmax(0,1fr);gap:8px 10px;align-items:center;padding:12px 0;border-bottom:1px solid var(--cizgi)}
.dp label{display:grid;place-items:center;min-height:80px;cursor:pointer}.dp input[type=checkbox]{width:30px;height:30px;min-height:0;accent-color:var(--var);margin:0}
.dp .res{width:80px;height:92px;border:1px solid var(--cizgi);border-radius:10px;overflow:hidden;background:#fff;padding:0;font-size:12px}.dp .res img{width:100%;height:100%;object-fit:contain;display:block}.dp .res small{color:var(--soluk)}
.dp strong{display:block;line-height:1.25;overflow-wrap:anywhere}.dp .adetkutu{margin-top:6px;gap:6px}.dp .adetkutu input{width:54px}.dp .uyari{font-size:14px}.dp.geldi .res,.dp.geldi strong{opacity:.55}
.zaten{display:grid;gap:2px;margin:0 0 14px;padding:12px 16px;border-radius:14px;background:#ffe08a;color:var(--siyah)}.zaten b{font-size:19px}
#siparis h3{font-size:16px;margin:20px 0 0}#siparis .ozet{margin:12px 0 0}#sipalt a.bosbtn{display:flex;align-items:center;justify-content:center;text-decoration:none}
a.dolu{display:flex;align-items:center;justify-content:center;text-decoration:none;margin-top:20px}
@media(prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body>

<section id="giris" hidden>
  <h1>Hobitu Stok</h1>
  <p id="giristext">Barkodu okutun, sitedeki stoğu görün.</p>
  <form id="girisform"><label for="sifre">Şifre</label>
    <input id="sifre" type="password" autocomplete="current-password" required>
    <p class="uyari" id="girishata" role="alert" hidden></p>
    <button class="dolu">Giriş yap</button></form>
</section>

<div id="ekran" hidden>
  <div id="kam"><video id="video" playsinline muted autoplay aria-label="Kamera görüntüsü"></video><div id="hedef"></div>
    <button id="fener" type="button" aria-pressed="false" hidden>Işık</button>
    <div id="kammesaj"><p id="kamyazi">Barkod okutmak için kamerayı açın.</p><button class="dolu" id="kamac" type="button">Kamerayı aç</button></div><button id="buyut" type="button" aria-label="Kamerayı büyüt"><span>Büyüt</span></button></div>
  <form id="ara" role="search"><input id="q" type="search" enterkeyhint="search" autocomplete="off" aria-label="Barkod, ürün kodu veya ürün adı" placeholder="Barkod, kod veya ürün adı"><button class="dolu">Ara</button></form>
  <button id="topla" type="button" role="switch" aria-checked="false"><span>Depo için topla<small id="toplayazi"></small></span><i></i></button>
  <main><div id="sonuc" aria-live="polite"><p class="bos">Barkodu çerçevenin içine tutun.</p></div>
    <div id="gecmis" hidden><h3>Son sorgulananlar</h3><div id="liste"></div><button id="sil" type="button">Listeyi temizle</button></div></main>
  <div id="sipbar" hidden><button class="dolu" id="sipac" type="button"></button></div>
</div>
<dialog id="siparis" aria-labelledby="sipbaslik"><div class="bas"><h2 id="sipbaslik">Depo listesi</h2><button class="kapa" id="sipkapa" type="button">Kapat</button></div>
  <div class="ic"><div id="sipliste"></div><div id="sipalt"><button class="bosbtn" id="sipgelen" type="button">Getirilenleri listeden kaldır</button><a class="bosbtn" id="siphepsi" target="_blank" rel="noopener">Listeyi WhatsApp’tan gönder</a>
    <button class="bosbtn" id="sipsil" type="button">Listeyi boşalt</button></div></div></dialog>

<dialog id="galeri" aria-label="Büyük resim"><div class="bas"><span id="galno"></span><button class="kapa" id="galkapa" type="button">Kapat</button></div><div id="serit" tabindex="-1"></div>
  <div class="son"><button class="bosbtn ok" id="galgeri" type="button" aria-label="Önceki renk">‹</button><button class="bosbtn" id="galac" type="button">Bu rengi aç</button><button class="bosbtn ok" id="galileri" type="button" aria-label="Sonraki renk">›</button></div></dialog>
<dialog id="muadil" aria-labelledby="mubaslik"><div class="bas"><h2 id="mubaslik">Muadil ipler</h2><button class="kapa" id="mukapa" type="button">Kapat</button></div><div id="mugovde"></div></dialog>
<dialog id="toplu" aria-labelledby="topbaslik"><div class="bas"><h2 id="topbaslik"></h2><button class="kapa" id="topkapa" type="button">Vazgeç</button></div>
  <div class="ayar"><label for="topadet">Hepsi için adet<input id="topadet" type="text" inputmode="numeric"></label><button class="kapa" id="tophepsi" type="button"></button></div>
  <div id="topliste"></div><div class="son"><button class="dolu" id="topekle" type="button"></button></div></dialog>

<script src="https://cdn.jsdelivr.net/npm/barcode-detector@3.2.5/dist/iife/ponyfill.js" async></script>
<script>
{
const $=i=>document.getElementById(i);
const el=(t,c,m)=>{const e=document.createElement(t);if(c)e.className=c;if(m!=null)e.textContent=m;return e};
const adet=n=>n.toLocaleString('tr-TR');
const tl=(n,p)=>n.toLocaleString('tr-TR',{style:'currency',currency:p||'TRY'});
const sinif=n=>n==null?'':n<=0?'yok':n<=3?'az':'var';
const bekle=ms=>new Promise(r=>setTimeout(r,ms));

/* --- giriş --- */
async function api(yol,sec){
  let r;try{r=await fetch(yol,sec)}catch{throw new Error('İnternet bağlantısı yok. Bağlantıyı kontrol edip tekrar deneyin.')}
  const j=await r.json().catch(()=>null);
  if(r.status===401)girisGoster();
  if(!r.ok||!j)throw new Error(j&&j.hata||'Sunucu yanıt vermedi. Tekrar deneyin.');
  return j;
}
function girisGoster(){kapat();document.querySelectorAll('dialog[open]').forEach(d=>d.close());$('ekran').hidden=true;$('giris').hidden=false}
function ekranGoster(){$('giris').hidden=true;$('ekran').hidden=false;gecmisCiz();sipCiz();ac()}
$('girisform').onsubmit=async e=>{
  e.preventDefault();const b=e.target.querySelector('button');b.disabled=true;$('girishata').hidden=true;
  try{await api('/api/giris',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({sifre:$('sifre').value})});$('sifre').value='';ekranGoster()}
  catch(x){$('girishata').textContent=x.message;$('girishata').hidden=false}
  b.disabled=false;
};

/* --- sorgu --- */
let sira=0;
/* mod: false kameradan, true elle arama, 'id' ürüne dokununca */
async function sorgu(q,mod){
  const no=++sira,s=$('sonuc'),elle=!!mod;
  s.replaceChildren(el('p','bos',mod==='id'?'Yükleniyor…':q+' sorgulanıyor…'));
  try{
    const j=await api(mod==='id'?'/api/stok?id='+q:'/api/stok?q='+encodeURIComponent(q)+(elle?'&elle=1':''));
    if(no!==sira)return;
    if(!j.urunler.length){
      s.replaceChildren(el('p','bos',mod==='id'?'Ürün bulunamadı.':elle?'“'+q+'” için ürün bulunamadı.':q+' barkodu sitede kayıtlı değil. Ürünü adıyla arayabilirsiniz.'));
      if(!elle)ses(false);return;
    }
    if(j.tur==='arama'&&j.urunler.length>1){
      if(!elle)ses(true);
      kamDar(true);      s.replaceChildren(...j.urunler.map(u=>satir(u.ad,u.stok,()=>ac_urun(u.id))));return;
    }
    const u=j.urunler[0],v=u.secenekler.find(x=>x.secili);
    /* toplarken listede olan ürün yeniden eklenmez, uyarı verilir */
    const vardi=!elle&&topluyor&&j.urunler.length===1&&!depoKoy(u,v);
    if(!elle)ses(!vardi);
    kamDar(true);s.replaceChildren(...j.urunler.map(kart));
    if(vardi){const d=el('div','zaten');d.setAttribute('role','alert');d.append(el('b','','Bu ürünü zaten okuttunuz'),el('span','','Tekrar eklenmedi. Daha fazla gerekiyorsa adedi aşağıdan değiştirin.'));s.prepend(d)}
    for(const x of j.urunler)renkYukle(x,no);
    const b=v?v.barkod:u.barkod;
    gecmisEkle({q:b||u.id,m:b?true:'id',ad:u.ad+(v?' – '+v.ad:''),stok:v?v.stok:u.stok});
  }catch(x){
    if(no!==sira)return;
    const b=el('button','dolu','Tekrar dene');b.type='button';b.onclick=()=>sorgu(q,mod);
    const d=el('div','bos');d.append(el('p','uyari',x.message),el('br'),b);s.replaceChildren(d);
    if(!elle)ses(false);
  }
}
function stokKutu(n,ek){
  const d=el('div','stok '+sinif(n));
  if(n==null)d.append(el('span','','Stok bilgisi gelmedi'));
  else d.append(el('b','',adet(n)),el('span','',(n<=0?'Stokta yok':n<=3?'adet, azalıyor':'adet stokta')+(ek?' ('+ek+')':'')));
  return d;
}
function kart(u){
  const k=el('article','urun'),ust=el('div','ust'),bil=el('div'),v=u.secenekler.find(x=>x.secili);
  if(u.resim){const r=el('button','foto');r.type='button';r.setAttribute('aria-label','Resmi büyüt');r.onclick=()=>galeriAc([u,...(u.renkler||[])],u);ust.append(r);resimKoy(r,u.resim,()=>{r.remove();ust.classList.add('tek')})}else ust.classList.add('tek');
  bil.append(el('h2','',u.ad));
  if(u.fiyat){const f=el('div','fiyat');if(u.indirimli)f.append(el('s','',tl(u.fiyat,u.paraBirimi)));f.append(tl(u.indirimli||u.fiyat,u.paraBirimi)+(u.kdvsiz?' + KDV':''));bil.append(f)}
  const kod=v&&v.kod||u.kod,bar=v&&v.barkod||u.barkod;
  if(kod)bil.append(el('div','alt','Kod: '+kod));if(bar)bil.append(el('div','alt','Barkod: '+bar));
  if(u.satista===false)bil.append(el('div','uyari','Bu ürün sitede kapalı'));
  ust.append(bil);k.append(ust,v?stokKutu(v.stok,v.ad):stokKutu(u.stok,u.secenekler.length?'toplam':''));
  const diger=u.secenekler.filter(x=>!x.secili);
  if(diger.length){const l=el('ul','sec');for(const x of diger){const li=el('li');li.append(el('span','',x.ad),el('b',sinif(x.stok),x.stok==null?'?':adet(x.stok)));l.append(li)}k.append(l)}
  if(topluyor)k.append(ekleKutu(u,v));
  if((v?v.stok:u.stok)<=0){
    if(u.modelId||u.model){const b=el('button','mu'),t=el('span','','Muadil ip göster');b.type='button';t.append(el('small','','Aynı kalınlıkta, yakın renkte, stokta olanlar'));b.append(t,el('i','','›'));b.onclick=()=>muadilAc(u);k.append(b)}
    else if(/^00153\.001\./.test(u.kod))k.append(el('p','alt','Bu ipin kalınlığı T-Soft’ta girilmemiş, muadili bulunamıyor.'));
  }
  if(!topluyor)k.append(ekleKutu(u,v));
  const r=el('div','renkler');r.dataset.id=u.id;k.append(r);
  if(u.link){const a=el('a','','Sitede aç');a.href=u.link;a.target='_blank';a.rel='noopener';k.append(a)}
  return k;
}
const ac_urun=id=>{scrollTo(0,0);sorgu(id,'id')};
/* Resmi siteden, olmazsa Worker üzerinden gösterir. */
function resimKoy(kutu,yol,yok){
  const y=[yol];if(yol.startsWith('https://www.hobitu.com/'))y.push('/api/resim?dosya='+encodeURIComponent(yol.split('/').pop()));
  const i=el('img');i.alt='';i.referrerPolicy='no-referrer';
  i.onerror=()=>{if(y.length)i.src=y.shift();else{i.remove();yok()}};
  i.src=y.shift();kutu.replaceChildren(i);
}
/* Renk resimleri ekranda göründükçe beşer beşer sorulur; bulunan adres telefonda 30 gün saklanır.
   T-Soft dakikada 120 istek kabul ettiği için aralarda beklenir. */
let resimler={};try{resimler=JSON.parse(localStorage.getItem('hs-resim'))||{}}catch{}
const AY=30*864e5;let bekleyen=[],soruyor=false;
const boyla=(y,b)=>y.replace(/-O\.jpg$/,'-'+(b||'K')+'.jpg'),resimYok=k=>k.replaceChildren(el('small','','Resim yok'));
const goz=new IntersectionObserver(l=>{for(const g of l)if(g.isIntersecting){goz.unobserve(g.target);bekleyen.push(g.target)}resimSor()},{rootMargin:'300px'});
function renkResmi(kutu,u,boy){
  kutu.boy=boy;
  const k=resimler[u.id],y=u.resim||(k&&Date.now()-k[1]<AY?k[0]:null);
  if(y)return resimKoy(kutu,boyla(y,boy),()=>{delete resimler[u.id];resimYok(kutu)});
  kutu.dataset.id=u.id;kutu.replaceChildren(el('small','','…'));goz.observe(kutu);
}
async function resimSor(){
  if(soruyor)return;soruyor=true;let tur=0,hata=0;
  while((bekleyen=bekleyen.filter(k=>k.isConnected)).length){
    const g=bekleyen.slice(0,5);
    if(++tur>3)await bekle(1500);
    try{
      const r=await fetch('/api/resimler?ids='+g.map(k=>k.dataset.id)),j=await r.json();
      if(r.status===429){await bekle((j.bekle||10)*1000);continue}
      if(!r.ok)throw 0;
      hata=0;bekleyen=bekleyen.filter(k=>!g.includes(k));
      for(const k of g){const y=j.resimler[k.dataset.id];if(y){resimler[k.dataset.id]=[y,Date.now()];resimKoy(k,boyla(y,k.boy),()=>resimYok(k))}else resimYok(k)}
      try{localStorage.setItem('hs-resim',JSON.stringify(resimler))}catch{}
    }catch{if(++hata>2){g.forEach(resimYok);bekleyen=bekleyen.filter(k=>!g.includes(k));hata=0}await bekle(1500)}
  }
  soruyor=false;
}

/* --- diğer renkler (stok göründükten sonra ayrıca yüklenir) --- */
async function renkYukle(u,no){
  const d=document.querySelector('.renkler[data-id="'+CSS.escape(u.id)+'"]');if(!d)return;
  d.replaceChildren(el('p','alt','Diğer renkler yükleniyor…'));
  let l;try{l=(await api('/api/renkler?id='+u.id)).renkler}
  catch{if(no!==sira)return;const b=el('button','bosbtn','Diğer renkler yüklenemedi, tekrar dene');b.type='button';b.onclick=()=>renkYukle(u,no);d.replaceChildren(b);return}
  if(no!==sira)return;
  if(!l.length){d.replaceChildren();return}
  u.renkler=l;
  const g=el('div','izgara'),stokta=l.filter(x=>x.stok>0).length;
  const ciz=n=>g.replaceChildren(...l.slice(0,n).map(x=>{const b=el('div','renk'),r=el('button','res'),a=el('button','ac');r.type=a.type='button';renkResmi(r,x);
    r.setAttribute('aria-label',x.renk+' resmini büyüt');r.onclick=()=>galeriAc([u,...l],x);
    a.append(el('span','',x.renk),el('b',sinif(x.stok),stokYazi(x)));a.onclick=()=>ac_urun(x.id);b.append(r,a);return b}));
  ciz(9);if(renkeIn===u.id){renkeIn=null;setTimeout(()=>d.scrollIntoView({block:'start'}),50)}d.replaceChildren(el('h3','','Diğer renkler: '+l.length+' renkten '+stokta+' tanesi stokta'));
  const olan=[...(u.secenekler.length?[]:[{...u,renk:u.ad+' (okuttuğunuz)'}]),...l].filter(x=>x.stok>0);
  if(olan.length>1){const b=el('button','bosbtn','Depodan gelecek renkleri seç');b.type='button';b.style.margin='0 0 12px';b.onclick=()=>topluAc(olan,b);d.append(b)}
  d.append(g);
  if(l.length>9){const b=el('button','bosbtn','Tüm renkleri göster ('+l.length+')');b.type='button';b.onclick=()=>{ciz(l.length);b.remove()};d.append(b)}
}

/* --- büyük resim: yana kaydırınca diğer renkler --- */
const stokYazi=x=>x.stok==null?'Stok ?':x.stok<=0?'Yok':adet(x.stok)+' adet';
let gal=[],galSira=0,galListe=false;
function galeriAc(l,x,liste){
  gal=l;galListe=!!liste;const s=$('serit');
  s.replaceChildren(...l.map(u=>{const k=el('div','kare'),y=el('div','yazi');
    y.append(el('strong','',u.ad),el('b',sinif(u.stok),u.stok>0?adet(u.stok)+' adet stokta':u.stok==null?'Stok bilgisi yok':'Stokta yok'));k.append(el('div','res'),y);return k}));
  $('galeri').showModal();galSira=-1;s.scrollLeft=l.indexOf(x)*s.clientWidth;galGor();
}
function galGor(){
  const s=$('serit'),n=Math.min(gal.length-1,Math.max(0,Math.round(s.scrollLeft/s.clientWidth)));
  if(n===galSira||!gal.length)return;galSira=n;
  $('galno').textContent=gal.length>1?(n+1)+' / '+gal.length:'';$('galgeri').disabled=n===0;$('galileri').disabled=n===gal.length-1;
  $('galac').textContent=galListe?'Bu ürünü aç':n?'Bu rengi aç':'Ürüne dön';
  for(const i of [n,n+1,n-1]){const k=s.children[i];if(k&&!k.dolu){k.dolu=true;renkResmi(k.firstChild,gal[i],'B')}}
}
function galGit(y){const s=$('serit'),n=galSira+y;if(n>=0&&n<gal.length)s.scrollTo({left:n*s.clientWidth,behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'auto':'smooth'})}
$('serit').addEventListener('scroll',galGor,{passive:true});
addEventListener('resize',()=>{if($('galeri').open){const s=$('serit');s.scrollLeft=galSira*s.clientWidth}});
$('galgeri').onclick=()=>galGit(-1);$('galileri').onclick=()=>galGit(1);$('galkapa').onclick=()=>$('galeri').close();
$('galeri').onkeydown=e=>{if(e.key==='ArrowRight'||e.key==='ArrowLeft'){e.preventDefault();galGit(e.key==='ArrowRight'?1:-1)}};
$('galeri').onclose=()=>$('serit').replaceChildren();
$('galac').onclick=()=>{const u=gal[galSira],n=galSira;$('galeri').close();if(galListe)$('siparis').close();if(n||galListe)ac_urun(u.id)};

/* --- muadil ip --- */
/* Stoktaki iplerin kısa listesi telefonda 12 saat saklanır; açılan rengin stoğu ayrıca canlı sorulur. */
let dizinOn=null,dizinIs=null;
async function dizinAl(ilerle){
  if(!dizinOn)try{dizinOn=JSON.parse(localStorage.getItem('hs-dizin'))}catch{}
  if(dizinOn&&dizinOn.u&&Date.now()-dizinOn.t<432e5)return dizinOn.u;
  dizinIs??=(async()=>{
    const l=[];let son=1,n=2,biten=0;
    const getir=async s=>{
      let hata=0;
      for(;;){
        let r,j;try{r=await fetch('/api/dizin?sayfa='+s);j=await r.json()}catch{r=null}
        if(r&&r.ok){l.push(...j.urunler);son=Math.max(son,Math.min(200,j.son));break}
        if(r&&r.status===429){await bekle((j.bekle||10)*1000);continue}
        if(r&&r.status===401){girisGoster();throw new Error('Oturum kapandı.')}
        if(++hata>2)throw new Error(j&&j.hata||'İp listesi alınamadı. İnternet bağlantısını kontrol edin.');
        await bekle(1500);
      }
      biten++;if(dizinIs&&dizinIs.ilerle)dizinIs.ilerle(biten/son);
    };
    const isci=async()=>{while(n<=son)await getir(n++)};
    await getir(1);await Promise.all([isci(),isci(),isci()]);
    const u=[...new Map(l.map(x=>[x[0],x])).values()];
    dizinOn={t:Date.now(),u};try{localStorage.setItem('hs-dizin',JSON.stringify(dizinOn))}catch{}
    return u;
  })().finally(()=>{dizinIs=null});
  dizinIs.ilerle=ilerle;return dizinIs;
}
const kucukTr=x=>x.toLocaleLowerCase('tr'),bas=x=>x?x[0].toLocaleUpperCase('tr')+x.slice(1):x;
function kalinlik(m){const x=/\((\d)\)\s*([^/]+)/.exec(m||'');return x?'Kalınlık '+x[1]+', '+kucukTr(x[2].trim()):m?bas(kucukTr(m)):'Aynı kalınlık'}
const turAd=k=>bas(kucukTr((k||'').replace(/\s*(EL )?ÖRGÜ İP(LİK)?(LERİ|LER|İ)?\s*$/i,'').trim()));
const grupKod=k=>k.split('.').slice(0,3).join('.');
function grupAdi(l){
  const p=l.map(x=>x.ad.trim().split(/\s+/));let n=0;
  if(l.length>1)while(p.every(x=>n<x.length-1&&x[n]===p[0][n]))n++;
  else{n=p[0].length;for(let i=p[0].length-1;i>0;i--)if(/\d/.test(p[0][i])){n=i;break}}
  return p[0].slice(0,n||p[0].length).join(' ');
}
/* renk adından yaklaşık renk (Lab): resim sormadan ön eleme için */
const RENK={beyaz:[97,0,1],kar:[97,0,1],krem:[93,0,10],ekru:[91,1,11],vanilya:[92,0,18],'fil dişi':[92,1,12],siyah:[12,0,0],antrasit:[32,0,-2],füme:[42,0,-2],gri:[62,0,-1],gümüş:[74,0,-1],buz:[88,-2,-4],taş:[70,2,9],lacivert:[20,6,-26],'gece mavi':[20,8,-30],indigo:[28,12,-34],saks:[38,10,-48],kobalt:[34,16,-56],mavi:[54,-4,-36],'bebe mavi':[80,-6,-16],azur:[66,-14,-32],turkuaz:[66,-32,-14],petrol:[36,-18,-14],mint:[84,-22,8],'su yeşil':[84,-16,8],'nil yeşil':[82,-14,16],zümrüt:[46,-42,16],nefti:[28,-12,10],yeşil:[50,-40,28],fıstık:[78,-26,46],çağla:[72,-20,34],haki:[44,-6,22],zeytin:[46,-6,30],çam:[32,-20,10],sarı:[86,0,66],limon:[90,-8,66],hardal:[66,12,58],safran:[76,18,66],bal:[66,16,48],altın:[70,8,48],gold:[70,8,48],turuncu:[66,42,62],oranj:[66,42,62],havuç:[62,44,56],mercan:[66,46,32],somon:[74,28,22],şeftali:[82,18,24],kiremit:[46,38,34],kırmızı:[44,62,38],karmen:[42,62,32],bordo:[24,34,12],şarabi:[28,38,8],vişne:[32,48,14],nar:[48,60,28],pembe:[74,34,-2],toz:[84,16,2],pudra:[82,12,8],'gül kuru':[60,24,8],gül:[62,40,4],fuşya:[52,66,-14],lila:[74,16,-18],leylak:[68,20,-22],mor:[38,38,-38],mürdüm:[26,24,-14],erguvan:[46,46,-20],küpeli:[44,54,-10],kahve:[34,14,18],'sütlü kahve':[62,10,20],çikolata:[26,12,12],vizon:[60,8,12],bej:[80,4,16],camel:[62,14,32],'deve tüyü':[64,14,32],taba:[48,22,36],tarçın:[46,26,32],buğday:[78,8,32],nohut:[80,8,28],kum:[78,4,18],toprak:[48,14,22],ten:[80,10,18]};
const RENKLER=Object.entries(RENK).sort((a,b)=>b[0].length-a[0].length);
function addanRenk(ad){
  const a=' '+kucukTr(ad)+' ',p=[];let k=a;
  for(const [n,l] of RENKLER){const i=k.search(new RegExp('[ \\-/]'+n));if(i>=0){p.push(l);k=k.slice(0,i)+' '+k.slice(i+1+n.length)}if(p.length>2)break}
  if(!p.length)return null;
  const d=/ açık /.test(a)?12:/ koyu /.test(a)?-12:0;return p.map(l=>[Math.min(97,Math.max(8,l[0]+d)),l[1],l[2],1/p.length]);
}
/* yumağın üst ve alt kısmından ana renkler; beyaz fon, kenardaki tüyler ve ortadaki etiket atlanır */
let renkler_={};try{localStorage.removeItem('hs-renk');renkler_=JSON.parse(localStorage.getItem('hs-renk2'))||{}}catch{}
function lab(r,g,b){
  const f=x=>{x/=255;return x>.04045?((x+.055)/1.055)**2.4:x/12.92},h=t=>t>.008856?Math.cbrt(t):7.787*t+16/116;r=f(r);g=f(g);b=f(b);
  const x=h((r*.4124+g*.3576+b*.1805)/.95047),y=h(r*.2126+g*.7152+b*.0722),z=h((r*.0193+g*.1192+b*.9505)/1.08883);return [116*y-16,500*(x-y),200*(y-z)];
}
function resimdenRenk(id,yol){
  if(renkler_[id])return Promise.resolve(renkler_[id]);
  return new Promise(ok=>{
    const i=new Image(),z=setTimeout(()=>ok(null),12000);i.onerror=()=>{clearTimeout(z);ok(null)};
    i.onload=()=>{clearTimeout(z);try{
      const W=48,H=72,c=el('canvas');c.width=W;c.height=H;const x=c.getContext('2d',{willReadFrequently:true});x.fillStyle='#fff';x.fillRect(0,0,W,H);
      const o=Math.min(W/i.naturalWidth,H/i.naturalHeight),w=i.naturalWidth*o,h=i.naturalHeight*o;x.drawImage(i,(W-w)/2,(H-h)/2,w,h);
      const d=x.getImageData(0,0,W,H).data,L=[],fon=new Uint8Array(W*H),y=[];
      for(let p=0;p<W*H;p++)L.push(lab(d[p*4],d[p*4+1],d[p*4+2]));
      const acik=p=>L[p][0]>95.5&&Math.abs(L[p][1])<3&&Math.abs(L[p][2])<4,koy=p=>{if(!fon[p]&&acik(p)){fon[p]=1;y.push(p)}};
      for(let a=0;a<W;a++){koy(a);koy((H-1)*W+a)}for(let a=0;a<H;a++){koy(a*W);koy(a*W+W-1)}
      while(y.length){const p=y.pop(),a=p%W;if(a)koy(p-1);if(a<W-1)koy(p+1);if(p>=W)koy(p-W);if(p<W*(H-1))koy(p+W)}
      let ust=H,alt=0;for(let p=0;p<W*H;p++)if(!fon[p]){const r=p/W|0;ust=Math.min(ust,r);alt=Math.max(alt,r)}
      const boy=alt-ust,n=[],ic=(p,a)=>a>1&&a<W-2&&![1,-1,2,-2,W,-W].some(k=>fon[p+k]);
      for(let p=0;p<W*H;p++)if(!fon[p]){const r=((p/W|0)-ust)/boy;if((r<.32&&r>.05||r>.7&&r<.95)&&ic(p,p%W))n.push(L[p])}
      let s;if(n.length<60)s=[[96,0,1,1]];else{
        const K=5,uz=(a,b)=>(a[0]-b[0])**2+(a[1]-b[1])**2+(a[2]-b[2])**2;
        let m=[n[n.length>>1]];while(m.length<K)m.push(n.reduce((e,q)=>{const u=Math.min(...m.map(k=>uz(q,k)));return u>e[0]?[u,q]:e},[-1,n[0]])[1]);
        let t;for(let k=0;k<12;k++){t=m.map(()=>[0,0,0,0]);for(const q of n){let e=0;for(let j=1;j<K;j++)if(uz(q,m[j])<uz(q,m[e]))e=j;for(let j=0;j<3;j++)t[e][j]+=q[j];t[e][3]++}m=t.map((q,j)=>q[3]?q.slice(0,3).map(v=>v/q[3]):m[j])}
        s=m.map((q,j)=>[...q,t[j][3]/n.length]);
        /* aynı rengin gölgesini ve ışığını birleştir */
        const yk=(a,b)=>Math.sqrt(((a[0]-b[0])*.5)**2+(a[1]-b[1])**2+(a[2]-b[2])**2);
        for(;;){let e=null;for(let a=0;a<s.length;a++)for(let b=a+1;b<s.length;b++){const u=yk(s[a],s[b]);if(u<13&&(!e||u<e[0]))e=[u,a,b]}if(!e)break;const A=s[e[1]],B=s[e[2]],w=A[3]+B[3];s[e[1]]=[0,1,2].map(k=>(A[k]*A[3]+B[k]*B[3])/(w||1)).concat(w);s.splice(e[2],1)}
        s=s.filter(q=>q[3]>.06).map(q=>[...q.slice(0,3).map(Math.round),Math.round(q[3]*100)/100]);
      }
      renkler_[id]=s;try{localStorage.setItem('hs-renk2',JSON.stringify(renkler_))}catch{}ok(s);
    }catch{ok(null)}};
    i.src='/api/resim?dosya='+encodeURIComponent(boyla(yol,'K').split('/').pop());
  });
}
/* ton farkı, açıklık farkından ağır sayılır: kahverengiye pembe yakın çıkmasın */
function renkFarki(a,b){
  if(!a||!b)return 55;
  const u=(p,q)=>{const c1=Math.hypot(p[1],p[2]),c2=Math.hypot(q[1],q[2]),m=(c1+c2)/2,dc=c1-c2,dh=Math.sqrt(Math.max(0,(p[1]-q[1])**2+(p[2]-q[2])**2-dc*dc));return Math.sqrt(((p[0]-q[0])*.8)**2+(dc/(1+.02*m))**2+(dh*1.5/(1+.01*m))**2)};
  const t=(x,y)=>{let s=0,w=0;for(const p of x){s+=p[3]*Math.min(50,...y.map(q=>u(p,q)));w+=p[3]}return s/w};
  return t(a,b)*.6+t(b,a)*.4+((a.length>1)!==(b.length>1)?6:0);
}
const YAKIN=h=>h.length>1?22:17;
/* doku: ipin adından ve kategorisinden */
function doku(ad,kat){
  const n=x=>(x||'').toLocaleUpperCase('tr').replace(/İ/g,'I').replace(/Ş/g,'S').replace(/Ğ/g,'G').replace(/Ü/g,'U').replace(/Ö/g,'O').replace(/Ç/g,'C'),a=n(ad),k=n(kat);
  if(/\b(DOLPHIN|VELLUTO|VELVET|KADIFE|SENIL|CHENILLE)\b/.test(a)&&!/LOOP/.test(a)||/KADIFE/.test(k))return 'Kadife';
  if(/\b(PARIS|COCO|MOHER|MOHAIR|KID|ANGORA|RABBIT|TEDDY|KUZUCUK|FUR|DECOFUR|SAMBA|MINK|SOFTY|PELUS|KURK|TUYLU)\b/.test(a))return 'Tüylü';
  if(/\b(SIM|SIMLI|SIMI|LUREX|SPARKLE|PAILLETTES|PULLU|PUL|JINGLE|GLITTER|METALIK|METALLIC|LAME)\b/.test(a)||/SIMLI/.test(k))return 'Simli';
  if(/\b(PUFFY|LOOP)\b/.test(a))return 'İlmekli';
  if(/RAFYA|KAGIT|MAKROME|PENYE/.test(k))return 'Makrome ve rafya';
  if(/FANTAZI/.test(k))return 'Fantazi';
  return 'Düz';
}
async function adresAl(idler,no){
  const yok=idler.filter(i=>!(resimler[i]&&Date.now()-resimler[i][1]<AY));
  for(let k=0;k<yok.length;k+=5){
    if(no!==muNo)return;
    let r,j;try{r=await fetch('/api/resimler?ids='+yok.slice(k,k+5));j=await r.json()}catch{continue}
    if(r.status===429){await bekle((j.bekle||10)*1000);k-=5;continue}
    if(r.ok)for(const i in j.resimler)if(j.resimler[i])resimler[i]=[j.resimler[i],Date.now()];
    await bekle(muHiz++<4?0:1800);
  }
  if(yok.length)try{localStorage.setItem('hs-resim',JSON.stringify(resimler))}catch{}
}
let muNo=0,muHiz=0,muKuyruk=[],muMesgul=false,muGeri=null;
const muGoz=new IntersectionObserver(l=>{for(const g of l)if(g.isIntersecting){muGoz.unobserve(g.target);muKuyruk.push(g.target)}muIsle()},{rootMargin:'150px'});
const para=n=>n==null?'Fiyat yok':n.toLocaleString('tr-TR',{maximumFractionDigits:2})+' TL';
async function muadilAc(u){
  const no=++muNo,g=$('mugovde');muHiz=0;muKuyruk=[];muGeri=null;$('mubaslik').textContent='Muadil ipler';$('mukapa').textContent='Kapat';
  const fiyat=u.indirimli||u.fiyat,a=el('div','aranan'),r=el('div','res'),t=el('div'),durum=el('div','bos'),cubuk=el('div','ilerleme'),ic=el('i');
  t.append(el('span','alt','Aranan ip'),el('strong','',u.ad),el('span','alt',[kalinlik(u.model),turAd(u.kat),fiyat?para(Math.round(fiyat*100)/100):''].filter(Boolean).join(' · ')));a.append(r,t);renkResmi(r,u);
  cubuk.append(ic);ic.style.width='3%';durum.append(el('div','','Stoktaki ipler taranıyor. İlk seferde biraz sürer.'),cubuk);g.replaceChildren(a,durum);
  if(!$('muadil').open)$('muadil').showModal();g.scrollTop=0;
  let l;try{l=await dizinAl(x=>{ic.style.width=Math.round(x*100)+'%'})}
  catch(x){if(no!==muNo)return;const b=el('button','dolu','Tekrar dene');b.type='button';b.onclick=()=>muadilAc(u);durum.replaceChildren(el('p','uyari',x.message),el('br'),b);return}
  if(no!==muNo)return;
  const anah=u.modelId||kucukTr(u.model),ben=grupKod(u.kod),m=new Map();
  for(const [id,ad,kod,mo,katId,kat,stok,f] of l)if(mo===anah&&grupKod(kod)!==ben&&f){const k=grupKod(kod);if(!m.has(k))m.set(k,[]);m.get(k).push({id,ad,kod,katId,kat,stok,fiyat:f})}
  const gr=[...m.values()].map(x=>({x,ad:grupAdi(x),f:Math.min(...x.map(q=>q.fiyat)),ayni:!!u.katId&&x[0].katId===u.katId,doku:doku(grupAdi(x),x[0].kat)})).sort((p,q)=>q.ayni-p.ayni||(fiyat?Math.abs(p.f-fiyat)-Math.abs(q.f-fiyat):0)||q.x.length-p.x.length);
  if(!gr.length){durum.replaceChildren(el('p','','Bu kalınlıkta stokta başka ip bulunamadı.'));return}
  durum.remove();
  if(u.resim)await resimdenRenk(u.id,u.resim);if(no!==muNo)return;
  const hedef=renkler_[u.id]||addanRenk(u.ad);
  const benDoku=doku(grupAdi([u]),u.kat);
  const bas=(x)=>{const k=el('section','mkart'),s=el('div','ust2'),d=fiyat?Math.round((x.f-fiyat)*100)/100:null,y=el('div','uclu');
    s.append(el('h3','',x.ad),el('b','',para(x.f)));
    k.append(s,el('div','alt',[kalinlik(u.model),turAd(x.x[0].kat),x.doku==='Düz'||turAd(x.x[0].kat).startsWith(x.doku)?'':x.doku].filter(Boolean).join(' · ')),el('div','fark',[d==null?'':Math.abs(d)<.5?'Aynı fiyat':para(Math.abs(d))+(d<0?' daha ucuz':' daha pahalı'),x.x.length+' rengi stokta'].filter(Boolean).join(' · ')),y);
    y.append(el('p','alt','Yakın renkler bulunuyor…'));y.is={no,u,x,hedef};muGoz.observe(y);return k};
  const ana=gr.filter(x=>x.doku===benDoku),farkli=gr.filter(x=>x.doku!==benDoku);
  const dugme=()=>{const b=el('button','bosbtn');b.type='button';b.style.cssText='margin:12px 16px 0;width:calc(100% - 32px)';return b};
  const listele=(l,bitti)=>{
    let sira=0;const daha=dugme();g.append(daha);
    const goster=()=>{l.slice(sira,sira+=8).forEach(x=>daha.before(bas(x)));if(sira>=l.length){daha.remove();bitti&&bitti()}else daha.textContent='Diğer ipleri göster ('+(l.length-sira)+')'};
    daha.onclick=goster;goster();
  };
  const digerleri=()=>{if(!farkli.length)return;const b=dugme();b.textContent='Dokusu farklı ipleri de göster ('+farkli.length+')';b.onclick=()=>{b.remove();const p=el('p','alt','Bunların dokusu farklı: tüylü, kadife, simli gibi.');p.style.margin='16px 16px 0';g.append(p);listele(farkli)};g.append(b)};
  if(ana.length)listele(ana,digerleri);
  else{const p=el('p','','Aynı dokuda stokta başka ip yok. Dokusu farklı olanlar:');p.style.margin='16px 16px 0';g.append(p);listele(farkli)}
}
async function muIsle(){
  if(muMesgul)return;muMesgul=true;
  while(muKuyruk.length){
    const y=muKuyruk.shift(),{no,u,x,hedef}=y.is;if(no!==muNo||!y.isConnected)continue;
    try{
      const on=x.x.map(q=>({q,r:renkler_[q.id]||addanRenk(q.ad)}));for(const o of on)o.d=renkFarki(hedef,o.r);
      on.sort((a,b)=>a.d-b.d||b.q.stok-a.q.stok);
      const adsiz=on.filter(o=>!o.r).length>on.length/2,ad=on.slice(0,adsiz?15:8);
      await adresAl(ad.map(o=>o.q.id),no);if(no!==muNo)continue;
      await Promise.all(ad.map(async o=>{const a=resimler[o.q.id];if(a){const r=await resimdenRenk(o.q.id,a[0]);if(r)o.d=renkFarki(hedef,r)}}));
      if(no!==muNo)continue;ad.sort((a,b)=>a.d-b.d||b.q.stok-a.q.stok);
      const yakin=hedef?ad.filter(o=>o.d<=YAKIN(hedef)):ad;
      if(!yakin.length){y.style.minHeight='0';y.replaceChildren(el('p','alt','Stokta yakın bir rengi yok.'));continue}
      y.replaceChildren(...yakin.slice(0,3).map(({q})=>{const b=el('button'),r=el('div','res');b.type='button';renkResmi(r,q);b.append(r,el('span','',q.ad.slice(x.ad.length).trim()||q.ad),el('b','',adet(q.stok)+' adet'));b.onclick=()=>karsilastir(u,q);return b}));
    }catch(e){console.error(e);y.replaceChildren(el('p','alt','Renkler yüklenemedi.'))}
  }
  muMesgul=false;
}
function karsilastir(u,q){
  const g=$('mugovde'),eski=[...g.childNodes],yer=g.scrollTop,no=muNo;
  muGeri=()=>{g.replaceChildren(...eski);g.scrollTop=yer;muGeri=null;$('mubaslik').textContent='Muadil ipler';$('mukapa').textContent='Kapat'};
  $('mubaslik').textContent='Karşılaştır';$('mukapa').textContent='Geri';
  const i=el('div','ikili'),t=el('table','krs'),alt=el('div','mualt'),f=u.indirimli||u.fiyat;
  for(const [x,n] of [[u,'Aranan'],[q,'Öneri']]){const d=el('div'),r=el('div','res');renkResmi(r,x,'O');d.append(r,el('span','alt',n),el('strong','',x.ad));i.append(d)}
  const satir=(a,n,b,s1,s2)=>{const r=t.insertRow();for(const [v,c] of [[a,s1],[n,''],[b,s2]]){const d=r.insertCell();d.textContent=v;if(c)d.className=c}return r};
  const st=satir(u.stok>0?adet(u.stok)+' adet':'Yok','Stok',adet(q.stok)+' adet',u.stok>0?'var':'yok','var');
  satir(f?para(Math.round(f*100)/100):'Fiyat yok','Fiyat',para(q.fiyat));const kl=bas(kalinlik(u.model).replace(/^Kalınlık /,''));satir(kl,'Kalınlık',kl);if(u.kat||q.kat)satir(turAd(u.kat)||'?','Tür',turAd(q.kat)||'?');
  const b=el('button','dolu','Bu ipi aç'),c=el('button','bosbtn','Bu ipin başka renklerine bak');b.type=c.type='button';
  b.onclick=()=>{$('muadil').close();ac_urun(q.id)};c.onclick=()=>{$('muadil').close();renkeIn=q.id;ac_urun(q.id)};
  alt.append(b,c);g.replaceChildren(i,t,alt);g.scrollTop=0;
  api('/api/stok?id='+q.id).then(j=>{const x=j.urunler[0];if(!x||no!==muNo)return;const h=st.cells[2];h.textContent=x.stok>0?adet(x.stok)+' adet':'Az önce bitti';h.className=x.stok>0?'var':'yok'}).catch(()=>{});
}
let renkeIn=null;
$('mukapa').onclick=()=>muGeri?muGeri():$('muadil').close();
$('muadil').addEventListener('cancel',e=>{if(muGeri){e.preventDefault();muGeri()}});
$('muadil').onclose=()=>{muNo++;$('mugovde').replaceChildren()};

/* --- depodan gelecek renkleri toplu seçme --- */
let top_=[],topDugme=null;
const adetOku=(v,y)=>{const n=Math.round(Number(v));return n>=1?Math.min(9999,n):y};
function topluAc(l,dugme){
  let n=5;try{n=adetOku(localStorage.getItem('hs-depoadet'),5)}catch{}
  topDugme=dugme;$('topadet').value=n;
  top_=l.map(u=>{const v=sip.find(y=>y.k===u.id);return {u,v,sec:false,n:v?v.n:Math.min(n,u.stok),elle:!!v}});
  $('topliste').replaceChildren(...top_.map(x=>{
    const s=el('div','tr'),e=el('label'),c=el('input'),r=el('div','res'),t=el('div'),a=el('input');
    c.type='checkbox';a.type='text';a.inputMode='numeric';a.setAttribute('aria-label',x.u.renk+' adedi');
    renkResmi(r,x.u);
    t.append(el('strong','',x.u.renk),el('b',sinif(x.u.stok),'Stok '+adet(x.u.stok)));
    if(x.v)t.append(el('div','alt','Zaten listede: '+adet(x.v.n)+' adet'));
    c.onchange=()=>{x.sec=c.checked;topCiz()};a.onfocus=()=>a.select();
    a.onchange=()=>{x.n=adetOku(a.value,x.n);x.elle=true;x.sec=true;topCiz()};
    x.ciz=()=>{c.checked=x.sec;a.value=x.n;s.classList.toggle('kapali',!x.sec)};
    e.append(c,r,t);s.append(e,a);return s}));
  topCiz();$('toplu').showModal();$('topliste').scrollTop=0;
}
function topCiz(){
  const n=top_.filter(x=>x.sec).length;top_.forEach(x=>x.ciz());
  $('topbaslik').textContent='Depodan gelecekler';
  $('tophepsi').textContent=n?'Hiçbirini seçme':'Hepsini seç';
  $('topekle').disabled=!n;$('topekle').textContent=n?n+' rengi depo listesine ekle':'Renk seçin';
}
$('topadet').onfocus=e=>e.target.select();
$('topadet').onchange=e=>{const n=adetOku(e.target.value,5);e.target.value=n;for(const x of top_)if(!x.elle)x.n=Math.min(n,x.u.stok);try{localStorage.setItem('hs-depoadet',n)}catch{}topCiz()};
$('tophepsi').onclick=()=>{const h=!top_.some(x=>x.sec);for(const x of top_)x.sec=h;topCiz()};
$('topkapa').onclick=()=>$('toplu').close();
$('topekle').onclick=()=>{
  const l=top_.filter(x=>x.sec);
  for(const {u,n} of l){const v=sip.find(y=>y.k===u.id);if(v){v.n=n;v.g=false;v.stok=u.stok}else sip.push({k:u.id,id:u.id,ad:u.ad,marka:u.marka||'',resim:u.resim,stok:u.stok,n})}
  sipYaz();$('toplu').close();if(topDugme)topDugme.textContent=l.length+' renk listeye eklendi. Yeniden seç';
};

/* --- depo listesi: raftan eksilenler, depodan getirilecek (bu telefonda saklanır) --- */
let sip=[];try{sip=JSON.parse(localStorage.getItem('hs-depo'))||[]}catch{}
let topluyor=false;try{topluyor=sessionStorage.getItem('hs-topla')==='1'}catch{}
function sipYaz(){try{localStorage.setItem('hs-depo',JSON.stringify(sip))}catch{}sipCiz()}
/* listede bekleyen ürünü eklemez, false döner; getirilmiş ürün yeniden eklenebilir */
function depoKoy(u,v){
  const k=u.id+(v?':'+v.id:''),x=sip.find(y=>y.k===k),stok=v?v.stok:u.stok;
  if(x&&!x.g)return false;
  if(x){x.n=1;x.g=false;x.stok=stok}
  else sip.push({k,id:u.id,ad:u.ad+(v?' – '+v.ad:''),marka:u.marka||'',resim:u.resim,stok,n:1});
  sipYaz();return true;
}
function toplaCiz(){
  $('topla').setAttribute('aria-checked',topluyor);
  $('toplayazi').textContent=topluyor?'Açık: okuttuğunuz her ürün listeye eklenir':'Kapalı: okutunca yalnızca stok görünür';
}
$('topla').onclick=()=>{topluyor=!topluyor;try{sessionStorage.setItem('hs-topla',topluyor?'1':'0')}catch{}toplaCiz()};
toplaCiz();
function adetKutu(x,kart){
  const d=el('div','adetkutu'),e=el('button','','−'),i=el('input'),a=el('button','','+'),c=el('button','cikar','Çıkar');
  for(const b of [e,a,c])b.type='button';e.setAttribute('aria-label','Azalt');a.setAttribute('aria-label','Artır');c.setAttribute('aria-label',x.ad+' ürününü listeden çıkar');
  i.type='text';i.inputMode='numeric';i.value=x.n;i.setAttribute('aria-label',x.ad+' adedi');e.disabled=x.n<=1;
  const koy=n=>{x.n=Math.min(9999,Math.max(1,Math.round(n)||1));sipYaz()};
  e.onclick=()=>koy(x.n-1);a.onclick=()=>koy(x.n+1);i.onfocus=()=>i.select();i.onchange=()=>koy(Number(i.value));
  c.onclick=()=>{sip=sip.filter(y=>y!==x);sipYaz()};
  if(kart)d.append(el('span','not','Depo listesinde'));d.append(e,i,a);if(kart)d.append(el('span','','adet'));d.append(c);return d;
}
const stokNotu=x=>x.stok==null?null:x.stok<=0?el('div','uyari','Sitede stok yok, depoda olmayabilir'):x.n>x.stok?el('div','uyari','Sitede toplam '+adet(x.stok)+' adet var'):null;
function ekleKutu(u,v){
  const d=el('div','ekle'),k=u.id+(v?':'+v.id:'');
  d.ciz=()=>{const x=sip.find(y=>y.k===k&&!y.g);if(x){const n=stokNotu(x);d.replaceChildren(adetKutu(x,true));if(n)d.firstChild.append(n);return}
    const b=el('button','bosbtn','Depo listesine ekle');b.type='button';b.onclick=()=>depoKoy(u,v);d.replaceChildren(b)};
  d.ciz();return d;
}
const sipSirali=()=>sip.filter(x=>!x.g).sort((a,b)=>(a.marka||'~').localeCompare(b.marka||'~','tr')||a.ad.localeCompare(b.ad,'tr'));
function sipMetin(l){return 'Depodan getirilecekler ('+new Date().toLocaleDateString('tr-TR')+')\n\n'+l.map((x,i)=>(i+1)+'. '+x.ad+': '+adet(x.n)+' adet').join('\n')}
function depoSatir(x,hepsi){
  const d=el('div','dp'+(x.g?' geldi':'')),l=el('label'),c=el('input'),r=el('button','res'),t=el('div');
  c.type='checkbox';c.checked=!!x.g;c.setAttribute('aria-label',x.ad+' getirildi');c.onchange=()=>{x.g=c.checked;sipYaz()};l.append(c);
  r.type='button';r.setAttribute('aria-label',x.ad+' resmini büyüt');renkResmi(r,x);r.onclick=()=>galeriAc(hepsi,x,true);
  t.append(el('strong','',x.ad));
  if(x.g)t.append(el('div','alt',adet(x.n)+' adet getirildi'));
  else{const n=stokNotu(x);t.append(n||el('div','alt',x.stok==null?'':'Sitedeki stok: '+adet(x.stok)),adetKutu(x))}
  d.append(l,r,t);return d;
}
function sipCiz(){
  const l=sipSirali(),g=sip.filter(x=>x.g),hepsi=[...l,...g];
  $('sipbar').hidden=!sip.length;document.body.classList.toggle('listeli',!!sip.length);
  $('sipac').textContent=l.length?'Depo listesi ('+l.length+' ürün)':'Depo listesi (hepsi getirildi)';
  document.querySelectorAll('.ekle').forEach(d=>d.ciz());$('sipalt').hidden=!sip.length;$('sipsil').textContent='Listeyi boşalt';$('sipgelen').hidden=!g.length;$('siphepsi').hidden=!l.length;
  if(!sip.length){$('sipliste').replaceChildren(el('p','bos','Liste boş. “Depo için topla” düğmesini açıp raftaki ürünleri okutun.'));return}
  if(!$('siparis').open)return;
  const y=[el('p','ozet',l.length?l.length+' ürün, toplam '+adet(l.reduce((a,x)=>a+x.n,0))+' adet getirilecek. Getirdiğinizi işaretleyin.':'Hepsi getirildi.')];
  y.push(...l.map(x=>depoSatir(x,hepsi)));if(g.length)y.push(el('h3','','Getirilenler ('+g.length+')'),...g.map(x=>depoSatir(x,hepsi)));
  const ic=$('siparis').querySelector('.ic').parentNode,yer=ic.scrollTop;$('sipliste').replaceChildren(...y);ic.scrollTop=yer;
  $('siphepsi').href='https://wa.me/?text='+encodeURIComponent(sipMetin(l));
}
$('sipac').onclick=()=>{$('siparis').showModal();sipCiz();$('siparis').scrollTop=0};$('sipkapa').onclick=()=>$('siparis').close();
$('sipgelen').onclick=()=>{sip=sip.filter(x=>!x.g);sipYaz()};
$('sipsil').onclick=e=>{if(e.target.textContent==='Listeyi boşalt'){e.target.textContent='Emin misiniz? Boşaltmak için tekrar dokunun';return}sip=[];sipYaz()};

function satir(ad,stok,f){const b=el('button','satir');b.type='button';b.append(el('span','',ad),el('b',sinif(stok),stok==null?'?':adet(stok)));b.onclick=f;return b}
$('ara').onsubmit=e=>{e.preventDefault();const q=$('q').value.trim();if(q.length<2)return;$('q').blur();sorgu(q,true)};

/* --- son sorgulananlar (yalnızca bu telefonda) --- */
let gecmis=[];try{gecmis=JSON.parse(localStorage.getItem('hs-gecmis'))||[]}catch{}
const gecmisYaz=()=>{try{localStorage.setItem('hs-gecmis',JSON.stringify(gecmis))}catch{}gecmisCiz()};
function gecmisEkle(x){const s=new Date().toLocaleTimeString('tr-TR',{hour:'2-digit',minute:'2-digit'});gecmis=[{...x,s},...gecmis.filter(y=>y.q!==x.q)].slice(0,20);gecmisYaz()}
function gecmisCiz(){$('gecmis').hidden=!gecmis.length;$('liste').replaceChildren(...gecmis.map(x=>satir(x.s+'  '+x.ad,x.stok,()=>{scrollTo(0,0);sorgu(x.q,x.m||true)})))}
$('sil').onclick=()=>{gecmis=[];gecmisYaz()};

/* --- ses --- */
let ctx;
function ses(iyi){
  try{navigator.vibrate&&navigator.vibrate(iyi?60:[80,60,80])}catch{}
  if(!ctx||ctx.state!=='running')return;
  const o=ctx.createOscillator(),g=ctx.createGain();o.frequency.value=iyi?1250:300;g.gain.value=.12;o.connect(g).connect(ctx.destination);o.start();o.stop(ctx.currentTime+(iyi?.09:.25));
}
addEventListener('pointerdown',()=>{try{ctx=ctx||new (window.AudioContext||window.webkitAudioContext)();ctx.resume()}catch{}});

/* --- kamera --- */
const TUR=['ean_13','ean_8','upc_a','upc_e','code_128','code_39','itf'];
let akis=null,okuyucu=null,tur=0;
const vid=$('video'),tuval=document.createElement('canvas'),cx=tuval.getContext('2d',{willReadFrequently:true});
function kamMesaj(m,dugme){$('kamyazi').textContent=m;$('kamac').hidden=!dugme;$('kamac').textContent=dugme||'';$('kammesaj').hidden=false}
function kapat(){tur++;if(akis)akis.getTracks().forEach(t=>t.stop());akis=null;vid.srcObject=null;$('fener').hidden=true;$('fener').setAttribute('aria-pressed','false')}
async function okuyucuAl(){
  if(okuyucu)return okuyucu;
  for(let i=0;i<100&&!window.BarcodeDetectionAPI;i++)await bekle(100);
  if(!window.BarcodeDetectionAPI)throw new Error('okuyucu');
  const d=new BarcodeDetectionAPI.BarcodeDetector({formats:TUR});
  tuval.width=tuval.height=32;await d.detect(tuval);
  return okuyucu=d;
}
async function ac(){
  kapat();const no=tur;kamMesaj('Kamera açılıyor…');
  if(!navigator.mediaDevices)return kamMesaj('Bu tarayıcı kamerayı açamıyor. Sayfayı Safari veya Chrome ile açın.');
  try{
    const a=await navigator.mediaDevices.getUserMedia({audio:false,video:{facingMode:{ideal:'environment'},width:{ideal:1920},height:{ideal:1080}}});
    if(no!==tur){a.getTracks().forEach(t=>t.stop());return}
    akis=a;vid.srcObject=a;await vid.play();
    const iz=a.getVideoTracks()[0],y=iz.getCapabilities?iz.getCapabilities():{};
    if(y.focusMode&&y.focusMode.includes('continuous'))iz.applyConstraints({advanced:[{focusMode:'continuous'}]}).catch(()=>{});
    $('fener').hidden=!y.torch;
    iz.onended=()=>{if(no===tur){kapat();kamMesaj('Kamera kapandı.','Kamerayı aç')}};
    await okuyucuAl();if(no!==tur)return;
    $('kammesaj').hidden=true;tara(no);
  }catch(x){
    if(no!==tur)return;kapat();
    kamMesaj(x.name==='NotAllowedError'?'Kamera izni verilmedi. Tarayıcı ayarlarından bu site için kameraya izin verip tekrar deneyin.':x.name==='NotFoundError'?'Kamera bulunamadı. Barkodu aşağıya yazabilirsiniz.':x.message==='okuyucu'?'Barkod okuyucu yüklenemedi. İnternet bağlantısını kontrol edin.':'Kamera açılamadı. Başka bir uygulama kullanıyor olabilir.','Tekrar dene');
  }
}
$('kamac').onclick=()=>{kamDar(false);ac()};
/* ürün bulununca kamera ince şeride iner; şerit de barkod okur */
function kamDar(d){$('kam').classList.toggle('dar',d)}
$('buyut').onclick=()=>{kamDar(false);scrollTo(0,0)};
$('fener').onclick=async()=>{const y=$('fener').getAttribute('aria-pressed')!=='true';try{await akis.getVideoTracks()[0].applyConstraints({advanced:[{torch:y}]});$('fener').setAttribute('aria-pressed',y)}catch{}};
document.addEventListener('visibilitychange',()=>{if($('ekran').hidden)return;if(document.hidden){if(akis){kapat();kamMesaj('Kamera kapandı.','Kamerayı aç')}}else ac()});

async function tara(no){
  let son='',sonZaman=0,aday='',adayKez=0;
  while(no===tur){
    const vw=vid.videoWidth,vh=vid.videoHeight,kw=vid.clientWidth,kh=vid.clientHeight;
    if(vw&&kw&&!document.querySelector('dialog[open]')&&$('kam').getBoundingClientRect().bottom>40){
      /* renklere bakmak için aşağı kaydırılınca okuma durur, sonuç kendiliğinden değişmez */
      /* yalnızca ekranda görünen bölgeyi tara */
      const o=Math.max(kw/vw,kh/vh),gw=kw/o,gh=kh/o,k=Math.min(1,1280/gw);
      tuval.width=Math.round(gw*k);tuval.height=Math.round(gh*k);
      cx.drawImage(vid,(vw-gw)/2,(vh-gh)/2,gw,gh,0,0,tuval.width,tuval.height);
      let l=[];try{l=await okuyucu.detect(tuval)}catch{}
      if(no!==tur)return;
      const uz=b=>Math.hypot(b.boundingBox.x+b.boundingBox.width/2-tuval.width/2,b.boundingBox.y+b.boundingBox.height/2-tuval.height/2);
      const b=l.sort((x,y)=>uz(x)-uz(y))[0],simdi=performance.now();
      if(b&&b.rawValue.trim()){
        const kod=b.rawValue.trim();
        if(kod===son)sonZaman=simdi;
        else{
          adayKez=kod===aday?adayKez+1:1;aday=kod;
          /* yanlış okumaya karşı aynı kod art arda iki kez görülmeli */
          if(adayKez>=2){son=kod;sonZaman=simdi;aday='';$('hedef').classList.add('ok');setTimeout(()=>$('hedef').classList.remove('ok'),500);sorgu(kod,false)}
        }
      }else{aday='';if(son&&simdi-sonZaman>1500)son=''}
    }
    await bekle(90);
  }
}

/* --- başla --- */
(async()=>{
  try{
    const d=await api('/api/durum');
    if(d.eksik.length){$('giris').hidden=false;$('girisform').hidden=true;$('giristext').textContent='Kurulum eksik. Cloudflare’da şu değerleri ekleyin: '+d.eksik.join(', ');return}
    d.girisli?ekranGoster():girisGoster();
  }catch(x){$('giris').hidden=false;$('girisform').hidden=true;$('giristext').textContent=x.message}
})();
}
</script></body></html>`;
