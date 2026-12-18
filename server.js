require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');
const Pusher = require('pusher');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// ==========================================
// CONFIGURACIÓN
// ==========================================
const BASE_URL = 'https://puntoelectrico.ar';
const MP_REDIRECT_URI = BASE_URL + '/api/auth/callback';
const MP_API = 'https://api.mercadopago.com';
const STATE_SECRET = process.env.OAUTH_STATE_SECRET || process.env.MERCADO_PAGO_CLIENT_SECRET;

const ALFABETO_CODIGO = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODIGO_VIDA_MS = 10 * 60 * 1000;
const MAX_INTENTOS_CODIGO = 5;
const MONTO_POR_DEFECTO = 100;
const TIEMPO_POR_DEFECTO = 5;

// --- Despacho confiable, QR de 1 hora y reembolsos ---
const ORDEN_VIGENCIA_ISO = 'PT1H';
const ORDEN_VIGENCIA_MS = 60 * 60 * 1000;
const VENTANA_DESPACHO_MS = 2 * 60 * 1000;
const GRACIA_REEMBOLSO_MS = 5 * 60 * 1000;
const LATIDO_TOLERANCIA_MS = 90 * 1000;
const MAX_INTENTOS_REEMBOLSO = 5;
const AUTO_REFUND = String(process.env.AUTO_REFUND || 'true').toLowerCase() !== 'false';
const MONTO_MAXIMO = 100000;
const TIEMPO_MAXIMO = 3600;

// --- Firma del webhook de Mercado Pago (x-signature) ---
const MP_WEBHOOK_SECRET = process.env.MP_WEBHOOK_SECRET || '';
const MP_WEBHOOK_ENFORCE = String(process.env.MP_WEBHOOK_MODE || 'enforce').toLowerCase() !== 'log';

// ==========================================
// CLIENTES DE INFRAESTRUCTURA (SUPABASE & PUSHER)
// ==========================================
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY || process.env.SUPABASE_ANON_KEY
);

const pusher = new Pusher({
  appId: process.env.PUSHER_APP_ID,
  key: process.env.PUSHER_KEY,
  secret: process.env.PUSHER_SECRET,
  cluster: process.env.PUSHER_CLUSTER,
  useTLS: true
});

// Archivos estáticos
app.use('/paneldecontrol', express.static(path.join(__dirname, 'public')));
app.get('/paneldecontrol', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.use('/qrlab', express.static(path.join(__dirname, 'public', 'qrlab')));
app.get('/qrlab', (req, res) => res.sendFile(path.join(__dirname, 'public', 'qrlab', 'index2.html')));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'landing.html')));

// ==========================================
// UTILIDADES
// ==========================================
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

function hashesIguales(hashA, hashB) {
  if (!hashA || !hashB) return false;
  const a = Buffer.from(hashA);
  const b = Buffer.from(hashB);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const intentos = new Map();
function permitirIntento(clave, max = 5, ventanaMs = 10 * 60 * 1000) {
  const ahora = Date.now();
  const lista = (intentos.get(clave) || []).filter(t => ahora - t < ventanaMs);
  if (lista.length >= max) { intentos.set(clave, lista); return false; }
  lista.push(ahora);
  intentos.set(clave, lista);
  return true;
}

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: 'No autorizado' });

  const token = authHeader.split(' ')[1];
  const { data: { user } = {}, error } = await supabase.auth.getUser(token);

  if (error || !user) {
    return res.status(401).json({ error: 'Sesión inválida' });
  }
  req.user = user;
  next();
}

const BUILD = '2026-12-17-historial-etiqueta-estado-v4';
const feePorOrden = {};
const feePorOrdenTs = {};
console.log('[BOOT] build ' + BUILD);

function emitirLog(usuarioId, origen, mensaje, deviceId) {
  if (!usuarioId) return;
  pusher.trigger('private-user-' + usuarioId, 'nuevo-evento', {
    timestamp: new Date().toLocaleTimeString('es-AR'),
    origen: origen,
    mensaje: mensaje,
    device_id: deviceId || null
  }).catch(err => console.error('Error en Pusher logs:', err));
}

function firmarState(userId) {
  const payload = Buffer.from(JSON.stringify({ u: userId, e: Date.now() + 10 * 60 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', STATE_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function verificarState(state) {
  const partes = String(state || '').split('.');
  const payload = partes[0];
  const sig = partes[1];
  if (!payload || !sig) return null;
  const esperado = crypto.createHmac('sha256', STATE_SECRET).update(payload).digest('base64url');
  const a = Buffer.from(sig);
  const b = Buffer.from(esperado);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString());
    if (!data.u || data.e < Date.now()) return null;
    return data.u;
  } catch (e) {
    return null;
  }
}

async function asegurarUsuario(user) {
  await supabase
    .from('usuarios')
    .upsert({ id: user.id, email: user.email }, { onConflict: 'id', ignoreDuplicates: true });
}

// Renovación OAuth de Mercado Pago
const renovacionesMP = new Map();
async function obtenerTokenMP(userId, forzar = false) {
  if (renovacionesMP.has(userId)) return renovacionesMP.get(userId);
  const promesa = (async function() {
    const { data: usuario, error } = await supabase.from('usuarios')
      .select('mp_access_token, mp_refresh_token, mp_token_expires_at')
      .eq('id', userId).maybeSingle();
    if (error) throw new Error('No se pudo leer la cuenta de Mercado Pago: ' + error.message);
    if (!usuario || !usuario.mp_access_token) throw new Error('Mercado Pago no está vinculado');
    const vence = usuario.mp_token_expires_at ? Date.parse(usuario.mp_token_expires_at) : 0;
    const necesitaRefresh = forzar || !vence || vence <= Date.now() + 5 * 60 * 1000;
    if (!necesitaRefresh || !usuario.mp_refresh_token) return usuario.mp_access_token;
    const response = await fetch(MP_API + '/oauth/token', {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        client_id: process.env.MERCADO_PAGO_CLIENT_ID,
        client_secret: process.env.MERCADO_PAGO_CLIENT_SECRET,
        grant_type: 'refresh_token', refresh_token: usuario.mp_refresh_token
      })
    });
    const tokenData = await response.json();
    if (!response.ok || tokenData.error || !tokenData.access_token) {
      console.error('[MP OAuth refresh] falló para usuario ' + userId + ':', tokenData.error || tokenData.message || response.status);
      if (vence > Date.now()) return usuario.mp_access_token;
      throw new Error('No se pudo renovar Mercado Pago. Volvé a vincular la cuenta.');
    }
    const expiracion = new Date(Date.now() + Number(tokenData.expires_in || 21600) * 1000).toISOString();
    const update = { mp_access_token: tokenData.access_token, mp_token_expires_at: expiracion };
    if (tokenData.refresh_token) update.mp_refresh_token = tokenData.refresh_token;
    const { error: saveError } = await supabase.from('usuarios').update(update).eq('id', userId);
    if (saveError) throw new Error('No se pudo guardar el token renovado: ' + saveError.message);
    console.log('[MP OAuth] token renovado para usuario ' + userId);
    return tokenData.access_token;
  })();
  renovacionesMP.set(userId, promesa);
  try { return await promesa; } finally { renovacionesMP.delete(userId); }
}

function generarCodigo() {
  let c = '';
  for (let i = 0; i < 8; i++) c += ALFABETO_CODIGO[crypto.randomInt(ALFABETO_CODIGO.length)];
  return c.slice(0, 4) + '-' + c.slice(4);
}

const canonico = (c) => String(c || '').replace(/[^A-Za-z0-9]/g, '').toUpperCase();

async function autenticarEquipo(deviceId, secreto) {
  const { data: device } = await supabase
    .from('dispositivos').select('*').eq('device_id', deviceId).maybeSingle();
  if (!device || !hashesIguales(device.device_secret_hash, sha256(secreto || ''))) return null;
  return device;
}

// ==========================================
// DESPACHO CONFIABLE: ÓRDENES ABIERTAS, LATIDOS Y REEMBOLSOS
// ==========================================
const ARRANQUE = Date.now();
const latidos = new Map();
const ultimoGuardadoLatido = new Map();
const colasPorClave = new Map();

function enCola(clave, tarea) {
  const previa = colasPorClave.get(clave) || Promise.resolve();
  const siguiente = previa.catch(function() {}).then(tarea);
  colasPorClave.set(clave, siguiente);
  siguiente.catch(function() {}).then(function() {
    if (colasPorClave.get(clave) === siguiente) colasPorClave.delete(clave);
  });
  return siguiente;
}

async function mpPost(ruta, accessToken) {
  const r = await fetch(MP_API + ruta, {
    method: 'POST',
    headers: {
      'Authorization': 'Bearer ' + accessToken,
      'Content-Type': 'application/json',
      'X-Idempotency-Key': crypto.randomUUID()
    },
    signal: AbortSignal.timeout(10000)
  });
  const data = await r.json().catch(function() { return {}; });
  return { ok: r.ok, status: r.status, data: data };
}

function detalleErrorMP(r) {
  const d = r.data || {};
  const e0 = d.errors && d.errors[0];
  const txt = (e0 && ((e0.code || '') + ': ' + (e0.message || ''))) || d.message || JSON.stringify(d).slice(0, 160);
  return 'HTTP ' + r.status + ' ' + txt;
}

const canceladasPorSistema = new Set();

async function cancelarOrdenAbierta(deviceId, usuarioId, ordenId, motivo) {
  if (!ordenId || !usuarioId) return;
  const clave = String(ordenId);
  canceladasPorSistema.add(clave);
  try {
    const token = await obtenerTokenMP(usuarioId);
    const r = await mpPost('/v1/orders/' + encodeURIComponent(ordenId) + '/cancel', token);
    if (r.ok) {
      emitirLog(usuarioId, 'SERVER', 'QR anterior cancelado (' + motivo + ')', deviceId);
    } else {
      canceladasPorSistema.delete(clave);
      console.log('[QR] cancelar ' + ordenId + ' -> ' + detalleErrorMP(r));
    }
  } catch (e) {
    canceladasPorSistema.delete(clave);
    console.error('[QR] error cancelando orden ' + ordenId + ':', e.message);
  }
}

async function duenoDe(deviceId) {
  const { data } = await supabase.from('dispositivos').select('usuario_id').eq('device_id', deviceId).maybeSingle();
  return data ? data.usuario_id : null;
}

function registrarLatido(device, fuera) {
  const id = device.device_id;
  const prev = latidos.get(id);
  latidos.set(id, { en: Date.now(), caido: false, fuera: !!fuera });
  if (prev && prev.caido) {
    emitirLog(device.usuario_id, 'SERVER', 'El equipo volvió a comunicarse con el servidor', id);
  }
  if (fuera && !(prev && prev.fuera)) {
    emitirLog(device.usuario_id, 'ERROR', 'El equipo informa FUERA DE SERVICIO (perdió conexión con el servicio de avisos). Se retira su QR.', id);
  }
  const cambios = {};
  if (Date.now() - (ultimoGuardadoLatido.get(id) || 0) > 60 * 1000) {
    cambios.ultimo_latido = new Date().toISOString();
    ultimoGuardadoLatido.set(id, Date.now());
  }
  if (!device.usa_latido) cambios.usa_latido = true;
  if (Object.keys(cambios).length) {
    supabase.from('dispositivos').update(cambios).eq('device_id', id).then(function(r) {
      if (r && r.error) console.error('[LATIDO] no se pudo guardar:', r.error.message);
    });
  }
}

async function reclamarDespacho(device) {
  const desde = new Date(Date.now() - VENTANA_DESPACHO_MS).toISOString();
  const { data: candidatos, error } = await supabase.from('pagos_procesados')
    .select('order_id')
    .eq('device_id', device.device_id).eq('estado', 'processed').eq('despacho_estado', 'pendiente')
    .gt('pagado_en', desde).order('pagado_en', { ascending: true }).limit(3);
  if (error) throw new Error(error.message);
  for (const c of (candidatos || [])) {
    const { data: ganado } = await supabase.from('pagos_procesados')
      .update({ despacho_estado: 'confirmado', despacho_confirmado_en: new Date().toISOString() })
      .eq('order_id', c.order_id).eq('despacho_estado', 'pendiente')
      .select('order_id, tiempo_despacho');
    if (ganado && ganado.length) {
      const seg = Math.min(TIEMPO_MAXIMO, Math.max(1, Number(ganado[0].tiempo_despacho) || TIEMPO_POR_DEFECTO));
      return { order_id: ganado[0].order_id, tiempo: seg };
    }
  }
  return null;
}

async function marcarReembolsado(p, usuarioId) {
  await supabase.from('pagos_procesados').update({
    despacho_estado: 'reembolsado',
    reembolsado_en: new Date().toISOString(),
    reembolso_error: null
  }).eq('order_id', p.order_id);
  emitirLog(usuarioId, 'SERVER', (p.manual ? 'Pago reembolsado desde el panel: $' : 'Pago reembolsado automáticamente: $') + (p.monto_bruto != null ? p.monto_bruto : '?') + ' (orden ' + p.order_id + ')' + (p.manual ? '.' : '. El equipo no pudo despachar a tiempo.'), p.device_id);
  return { ok: true };
}

async function ejecutarReembolso(p, opciones) {
  const manual = Boolean(opciones && opciones.manual);
  p = Object.assign({}, p, { manual: manual });
  const usuarioId = await duenoDe(p.device_id);
  const intentosPrevios = Number(p.reembolso_intentos || 0);
  const intento = intentosPrevios + 1;
  const fallar = async function(motivo, definitivo) {
    if (/insufficient_money/i.test(String(motivo))) motivo += ' (la cuenta de Mercado Pago no tiene saldo suficiente para devolver)';
    await supabase.from('pagos_procesados').update({
      despacho_estado: 'reembolso_fallido',
      reembolso_intentos: (definitivo || manual) ? MAX_INTENTOS_REEMBOLSO : intento,
      reembolso_ultimo_intento: new Date().toISOString(),
      reembolso_error: String(motivo).slice(0, 300)
    }).eq('order_id', p.order_id);
    if (definitivo || manual || intento >= MAX_INTENTOS_REEMBOLSO) {
      emitirLog(usuarioId, 'ERROR', 'No se pudo reembolsar automáticamente la orden ' + p.order_id + ' ($' + (p.monto_bruto != null ? p.monto_bruto : '?') + '): ' + motivo + '. Devolvelo manualmente desde tu cuenta de Mercado Pago.', p.device_id);
    } else {
      console.error('[REEMBOLSO] intento ' + intento + ' fallido para ' + p.order_id + ': ' + motivo);
    }
    return { ok: false, error: String(motivo) };
  };
  try {
    if (!usuarioId) return await fallar('el equipo ya no está vinculado a una cuenta', true);
    const token = await obtenerTokenMP(usuarioId);
    const g = await fetch(MP_API + '/v1/orders/' + encodeURIComponent(p.order_id), {
      headers: { 'Authorization': 'Bearer ' + token },
      signal: AbortSignal.timeout(10000)
    });
    if (g.ok) {
      const o = await g.json().catch(function() { return {}; });
      if (o.status === 'refunded' || o.status_detail === 'refunded') return await marcarReembolsado(p, usuarioId);
    }
    const r = await mpPost('/v1/orders/' + encodeURIComponent(p.order_id) + '/refund', token);
    if (r.ok) return await marcarReembolsado(p, usuarioId);
    return await fallar(detalleErrorMP(r), false);
  } catch (e) {
    return await fallar(e.message, false);
  }
}

let reembolsando = false;
async function procesarReembolsos() {
  if (reembolsando) return;
  reembolsando = true;
  try {
    const ahora = Date.now();
    await supabase.from('pagos_procesados')
      .update({ despacho_estado: 'reembolso_fallido' })
      .eq('despacho_estado', 'reembolsando')
      .lt('reembolso_ultimo_intento', new Date(ahora - 5 * 60 * 1000).toISOString());

    const limite = new Date(ahora - GRACIA_REEMBOLSO_MS).toISOString();
    const { data: sinDespachar, error } = await supabase.from('pagos_procesados')
      .select('order_id, device_id, monto_bruto, reembolso_intentos')
      .eq('estado', 'processed').eq('despacho_estado', 'pendiente').lt('pagado_en', limite).limit(20);
    if (error) { console.error('[REEMBOLSO] consulta:', error.message); return; }
    for (const p of (sinDespachar || [])) {
      const nuevo = AUTO_REFUND ? 'reembolsando' : 'no_despachado';
      const { data: tomado } = await supabase.from('pagos_procesados')
        .update({ despacho_estado: nuevo, reembolso_ultimo_intento: new Date().toISOString() })
        .eq('order_id', p.order_id).eq('despacho_estado', 'pendiente').select('order_id');
      if (!tomado || !tomado.length) continue;
      if (AUTO_REFUND) {
        await ejecutarReembolso(p);
      } else {
        const usuarioId = await duenoDe(p.device_id);
        emitirLog(usuarioId, 'ERROR', 'Pago SIN DESPACHAR: orden ' + p.order_id + ' ($' + (p.monto_bruto != null ? p.monto_bruto : '?') + '). El reembolso automático está desactivado: devolvelo desde tu cuenta de Mercado Pago.', p.device_id);
      }
    }

    const { data: fallidos } = await supabase.from('pagos_procesados')
      .select('order_id, device_id, monto_bruto, reembolso_intentos')
      .eq('despacho_estado', 'reembolso_fallido')
      .lt('reembolso_intentos', MAX_INTENTOS_REEMBOLSO)
      .lt('reembolso_ultimo_intento', new Date(ahora - 2 * 60 * 1000).toISOString())
      .limit(10);
    for (const p of (fallidos || [])) {
      const { data: tomado } = await supabase.from('pagos_procesados')
        .update({ despacho_estado: 'reembolsando', reembolso_ultimo_intento: new Date().toISOString() })
        .eq('order_id', p.order_id).eq('despacho_estado', 'reembolso_fallido').select('order_id');
      if (tomado && tomado.length) await ejecutarReembolso(p);
    }
  } catch (e) {
    console.error('[REEMBOLSO] error:', e.message);
  } finally {
    reembolsando = false;
  }
}

let vigilando = false;
async function vigilarEquipos() {
  if (vigilando || Date.now() - ARRANQUE < 60 * 1000) return;
  vigilando = true;
  try {
    const { data: abiertos, error } = await supabase.from('dispositivos')
      .select('device_id, usuario_id, orden_abierta_id, ultimo_latido')
      .eq('usa_latido', true).not('orden_abierta_id', 'is', null).not('usuario_id', 'is', null);
    if (error) { console.error('[VIGILANCIA]', error.message); return; }
    for (const d of (abiertos || [])) {
      const lat = latidos.get(d.device_id);
      const ultimo = lat ? lat.en : (d.ultimo_latido ? Date.parse(d.ultimo_latido) : 0);
      if (!ultimo || Date.now() - ultimo <= LATIDO_TOLERANCIA_MS) continue;
      latidos.set(d.device_id, { en: ultimo, caido: true, fuera: true });
      await supabase.from('dispositivos')
        .update({ orden_abierta_id: null, fuera_de_servicio: true })
        .eq('device_id', d.device_id).eq('orden_abierta_id', d.orden_abierta_id);
      emitirLog(d.usuario_id, 'ERROR', 'El equipo dejó de comunicarse hace ' + Math.round((Date.now() - ultimo) / 1000) + ' s: se canceló su QR.' + (AUTO_REFUND ? ' Los pagos que queden sin despachar se reembolsan solos.' : ''), d.device_id);
      cancelarOrdenAbierta(d.device_id, d.usuario_id, d.orden_abierta_id, 'el equipo dejó de comunicarse');
    }
  } catch (e) {
    console.error('[VIGILANCIA] error:', e.message);
  } finally {
    vigilando = false;
  }
}

// ==========================================
// FUNCIÓN: CREAR SUCURSAL (STORE) Y CAJA (POS) EN MERCADO PAGO
// ==========================================
const cacheUbicacionesML = {};
function sinAcentos(t) {
  return String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();
}
async function obtenerCiudadesMLdeProvincia(provincia) {
  const key = sinAcentos(provincia);
  if (!key) return null;
  if (cacheUbicacionesML[key]) return cacheUbicacionesML[key];
  try {
    const rPais = await fetch('https://api.mercadolibre.com/classified_locations/countries/AR', { signal: AbortSignal.timeout(8000) });
    if (!rPais.ok) return null;
    const pais = await rPais.json();
    const estado = (pais.states || []).find(function(e) { return sinAcentos(e.name) === key; });
    if (!estado) return null;
    const rEst = await fetch('https://api.mercadolibre.com/classified_locations/states/' + estado.id, { signal: AbortSignal.timeout(8000) });
    if (!rEst.ok) return null;
    const det = await rEst.json();
    const ciudades = (det.cities || []).map(function(c) { return c.name; }).sort();
    if (!ciudades.length) return null;
    cacheUbicacionesML[key] = { estado: estado.name, ciudades: ciudades };
    return cacheUbicacionesML[key];
  } catch (e) {
    console.error('[ML ubicaciones]', e.message);
    return null;
  }
}

function normalizarProvinciaMP(p) {
  const s = String(p || '').trim().replace(/^provincia de\s+/i, '');
  if (/^(ciudad aut[oó]noma de buenos aires|ciudad de buenos aires|caba|autonomous city of buenos aires|buenos aires city)$/i.test(s)) return 'Capital Federal';
  if (/^tierra del fuego/i.test(s)) return 'Tierra del Fuego';
  return s;
}

async function mpBuscarPrimero(path, accessToken) {
  try {
    const r = await fetch(MP_API + path, { headers: { 'Authorization': 'Bearer ' + accessToken } });
    if (!r.ok) return null;
    const d = await r.json();
    return (d && d.results && d.results[0]) || null;
  } catch (e) {
    return null;
  }
}

async function configurarSucursalYCajaMP(device, mpUserId, accessToken) {
  if (device.external_pos_id && device.mp_pos_id) return true;

  const cleanId = device.device_id.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
  const externalStoreId = 'STORE' + cleanId;
  const externalPosId = 'POS' + cleanId;

  const lat = Number(device.ubicacion_lat);
  const lng = Number(device.ubicacion_lng);
  const dirCompleta = String(device.ubicacion_direccion || '');
  const partes = dirCompleta.split(',').map(function(p) { return p.trim(); });
  const ciudad = partes[1] || '';
  const provincia = normalizarProvinciaMP(partes[2] || '');
  const mCalle = (partes[0] || '').match(/^(.*?)\s+(\d+[A-Za-z]?|S\/N)$/i);
  const calle = (mCalle ? mCalle[1] : (partes[0] || '')).trim();
  const numero = mCalle ? mCalle[2] : 'S/N';

  if (!lat || !lng || !calle || !ciudad || !provincia) {
    throw new Error('Dirección incompleta del equipo (calle/ciudad/provincia). Desvinculá y volvé a vincular eligiendo la ubicación.');
  }
  const ctx = ' [calle="' + calle + '", n°="' + numero + '", ciudad="' + ciudad + '", provincia="' + provincia + '"]';

  let storeId = null;
  const existente = await mpBuscarPrimero('/users/' + encodeURIComponent(mpUserId) + '/stores/search?external_id=' + encodeURIComponent(externalStoreId), accessToken);
  if (existente && existente.id) {
    storeId = existente.id;
  } else {
    const storeRes = await fetch(MP_API + '/users/' + encodeURIComponent(mpUserId) + '/stores', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + accessToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Punto Vending ' + device.device_id,
        external_id: externalStoreId,
        location: {
          street_number: String(numero),
          street_name: String(calle),
          city_name: String(ciudad),
          state_name: String(provincia),
          latitude: lat,
          longitude: lng,
          reference: dirCompleta
        }
      })
    });
    const storeData = await storeRes.json();
    if (!storeRes.ok) {
      console.error('[MP STORE ERROR]', JSON.stringify(storeData), ctx);
      throw new Error((storeData.message || 'No se pudo crear la sucursal en Mercado Pago') + ctx);
    }
    storeId = storeData.id;
  }

  let posId = null;
  const posExistente = await mpBuscarPrimero('/pos?external_id=' + encodeURIComponent(externalPosId), accessToken);
  if (posExistente && posExistente.id) {
    posId = posExistente.id;
  } else {
    const posRes = await fetch(MP_API + '/pos', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + accessToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: 'Caja ' + device.device_id,
        fixed_amount: true,
        category: 621102,
        store_id: storeId,
        external_store_id: externalStoreId,
        external_id: externalPosId
      })
    });
    const posData = await posRes.json();
    if (!posRes.ok) {
      console.error('[MP POS ERROR]', JSON.stringify(posData));
      throw new Error(posData.message || 'No se pudo crear la caja (POS) en Mercado Pago');
    }
    posId = posData.id;
  }

  await supabase
    .from('dispositivos')
    .update({
      mp_store_id: String(storeId),
      mp_pos_id: String(posId),
      external_pos_id: externalPosId
    })
    .eq('device_id', device.device_id);

  return true;
}

// ==========================================
// ESP32: GENERACIÓN DE QR IN-STORE (/v1/orders)
// ==========================================
app.post('/paneldecontrol/api/crear-qr', function(req, res) {
  const clave = 'qr:' + String((req.body && req.body.deviceId) || '').slice(0, 40);
  enCola(clave, function() { return crearQRHandler(req, res); });
});
async function crearQRHandler(req, res) {
  const { deviceId } = req.body;
  const secreto = req.headers['x-device-secret'];

  try {
    const { data: device, error: devErr } = await supabase
      .from('dispositivos')
      .select('*, usuarios(*)')
      .eq('device_id', deviceId)
      .single();

    if (devErr || !device || !hashesIguales(device.device_secret_hash, sha256(secreto || ''))) {
      return res.status(401).json({ error: 'Dispositivo no autorizado', code: 'NO_AUTORIZADO' });
    }

    if (!device.usuario_id) {
      return res.status(400).json({ error: 'El equipo todavía no fue vinculado a una cuenta', code: 'SIN_DUENO' });
    }

    const tokenClienteOriginal = device.usuarios && device.usuarios.mp_access_token;
    const tokenCliente = device.usuario_id ? await obtenerTokenMP(device.usuario_id) : tokenClienteOriginal;
    const mpUserId = device.usuarios && device.usuarios.mp_user_id;

    if (!tokenCliente || !mpUserId) {
      emitirLog(device.usuario_id, deviceId, 'Fallo: Mercado Pago no está vinculado');
      return res.status(400).json({ error: 'El dueño del equipo no configuró Mercado Pago', code: 'SIN_MP' });
    }

    if (!device.external_pos_id) {
      await configurarSucursalYCajaMP(device, mpUserId, tokenCliente);
      const { data: updatedDev } = await supabase
        .from('dispositivos').select('external_pos_id').eq('device_id', deviceId).single();
      device.external_pos_id = updatedDev && updatedDev.external_pos_id;
    }

    emitirLog(device.usuario_id, deviceId, 'Solicitó QR In-Store. Monto: $' + device.monto + ' | Comisión servicio en base: ' + Number(device.comision_servicio || 0) + '%');

    const montoStr = Number(device.monto).toFixed(2);
    const pctServicio = Number(device.comision_servicio || 0);
    const feeNum = pctServicio > 0 ? Math.round(Number(device.monto) * pctServicio) / 100 : 0;
    const usarFee = feeNum > 0 && feeNum < Number(device.monto);

    const crearOrden = async function(conFee) {
      const bodyOrden = {
        type: 'qr',
        total_amount: montoStr,
        description: 'Vending Dispenser ' + deviceId,
        external_reference: deviceId,
        expiration_time: ORDEN_VIGENCIA_ISO,
        config: { qr: { external_pos_id: device.external_pos_id, mode: 'dynamic' } },
        transactions: { payments: [{ amount: montoStr }] },
        items: [{
          title: 'Vending Dispenser ' + deviceId,
          unit_price: montoStr,
          quantity: 1,
          unit_measure: 'unit'
        }]
