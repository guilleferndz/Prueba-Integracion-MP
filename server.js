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
const ORDEN_VIGENCIA_ISO = 'PT1H';                       // vigencia de cada QR (orden de Mercado Pago)
const ORDEN_VIGENCIA_MS = 60 * 60 * 1000;
const VENTANA_DESPACHO_MS = 2 * 60 * 1000;               // un pago solo se despacha si tiene menos de 2 min
const GRACIA_REEMBOLSO_MS = 5 * 60 * 1000;               // sin despachar pasada esta gracia -> reembolso
const LATIDO_TOLERANCIA_MS = 90 * 1000;                  // equipo "caído" si no manda latido en 90 s
const MAX_INTENTOS_REEMBOLSO = 5;
const AUTO_REFUND = String(process.env.AUTO_REFUND || 'true').toLowerCase() !== 'false';
const MONTO_MAXIMO = 100000;

// --- Firma del webhook de Mercado Pago (x-signature) ---
// MP_WEBHOOK_SECRET: "Clave secreta" de tu aplicación (Tus integraciones > Webhooks > Configurar notificaciones).
// MP_WEBHOOK_MODE: 'enforce' (default) rechaza con 401 las notificaciones con firma inválida;
//                  'log' solo las registra (útil el primer día, para comprobar que tus pagos reales validan).
const MP_WEBHOOK_SECRET = process.env.MP_WEBHOOK_SECRET || '';
const MP_WEBHOOK_ENFORCE = String(process.env.MP_WEBHOOK_MODE || 'enforce').toLowerCase() !== 'log';
const TIEMPO_MAXIMO = 3600;                              // segundos; el firmware usa el mismo tope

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

const BUILD = '2026-12-17-ignorar-cancelaciones-v3';
const feePorOrden = {};   // orden -> comisión de servicio pedida al crear el QR
const feePorOrdenTs = {}; // orden -> momento en que se registró (para limpiar memoria)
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

// Renovación OAuth de Mercado Pago. El refresh_token puede rotar: siempre persistir el nuevo.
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
      // Si el token todavía no venció, permitir que la operación actual lo intente.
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
const latidos = new Map();               // device_id -> { en: ms, caido: bool, fuera: bool }
const ultimoGuardadoLatido = new Map();  // device_id -> ms del último guardado en la base
const colasPorClave = new Map();

// Ejecuta tareas de una misma clave una detrás de otra (evita dos QR simultáneos del mismo equipo)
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

// Cancela la orden QR abierta de un equipo (solo se puede si todavía está en "created")
async function cancelarOrdenAbierta(deviceId, usuarioId, ordenId, motivo) {
  if (!ordenId || !usuarioId) return;
  try {
    const token = await obtenerTokenMP(usuarioId);
    const r = await mpPost('/v1/orders/' + encodeURIComponent(ordenId) + '/cancel', token);
    if (r.ok) {
      emitirLog(usuarioId, 'SERVER', 'QR anterior cancelado (' + motivo + ')', deviceId);
    } else {
      console.log('[QR] cancelar ' + ordenId + ' -> ' + detalleErrorMP(r));
    }
  } catch (e) {
    console.error('[QR] error cancelando orden ' + ordenId + ':', e.message);
  }
}

async function duenoDe(deviceId) {
  const { data } = await supabase.from('dispositivos').select('usuario_id').eq('device_id', deviceId).maybeSingle();
  return data ? data.usuario_id : null;
}

// Registra el latido del equipo (en memoria) y lo guarda en la base como mucho una vez por minuto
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

// El equipo "reclama" el despacho de un pago: solo uno puede ganar (actualización atómica).
// Si el reembolso automático toma el pago primero, el equipo no recibe nada y no hay doble efecto.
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
  // opciones.manual: lo pidió el dueño desde el panel -> si falla no se reintenta solo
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
    // Si es un reintento, comprobar primero si Mercado Pago ya la reembolsó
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
    // 0) reembolsos que quedaron "en curso" por un reinicio del servidor: pasan a reintento
    await supabase.from('pagos_procesados')
      .update({ despacho_estado: 'reembolso_fallido' })
      .eq('despacho_estado', 'reembolsando')
      .lt('reembolso_ultimo_intento', new Date(ahora - 5 * 60 * 1000).toISOString());

    // 1) pagos aprobados que nadie despachó dentro del período de gracia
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
      if (!tomado || !tomado.length) continue;   // el equipo lo reclamó primero
      if (AUTO_REFUND) {
        await ejecutarReembolso(p);
      } else {
        const usuarioId = await duenoDe(p.device_id);
        emitirLog(usuarioId, 'ERROR', 'Pago SIN DESPACHAR: orden ' + p.order_id + ' ($' + (p.monto_bruto != null ? p.monto_bruto : '?') + '). El reembolso automático está desactivado: devolvelo desde tu cuenta de Mercado Pago.', p.device_id);
      }
    }

    // 2) reintentos de reembolsos que fallaron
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

// Detecta equipos que dejaron de mandar latidos: se cancela su QR para que nadie pague algo que no se despacha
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
// Lista de ciudades por provincia (Mercado Libre, mismos nombres que usa Mercado Pago)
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

  // La dirección se guarda como "Calle 123, Ciudad, Provincia"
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

  // 1. Sucursal (Store): reutilizar si ya existe, si no crearla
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

  // 2. Caja (POS): reutilizar si ya existe, si no crearla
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

  // 3. Guardar IDs en Supabase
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
      };
      if (conFee) bodyOrden.marketplace_fee = feeNum.toFixed(2);
      const r = await fetch(MP_API + '/v1/orders', {
        method: 'POST',
        headers: {
          'Authorization': 'Bearer ' + tokenCliente,
          'Content-Type': 'application/json',
          'X-Idempotency-Key': crypto.randomUUID()
        },
        body: JSON.stringify(bodyOrden)
      });
      return { r: r, data: await r.json() };
    };

    let feeAplicada = usarFee;
    let resultado = await crearOrden(usarFee);
    if (!resultado.r.ok && usarFee) {
      const e0 = resultado.data || {};
      const detalleErr = (e0.errors && e0.errors[0] && ((e0.errors[0].code || '') + ': ' + (e0.errors[0].message || ''))) || e0.message || JSON.stringify(e0).slice(0, 200);
      console.error('[MP] Orden con marketplace_fee rechazada:', JSON.stringify(e0));
      feeAplicada = false;
      resultado = await crearOrden(false);
      if (resultado.r.ok) {
        emitirLog(device.usuario_id, 'ERROR', 'QR generado SIN comisión de servicio: Mercado Pago rechazó marketplace_fee (' + detalleErr + ')', deviceId);
      }
    } else if (resultado.r.ok && usarFee) {
      emitirLog(device.usuario_id, 'SERVER', 'QR con comisión de servicio: $' + feeNum.toFixed(2) + ' (' + pctServicio + '%)', deviceId);
    }
    const mpResponse = resultado.r;
    const mpData = resultado.data;
    if (!mpResponse.ok) throw new Error(mpData.message || 'Error al crear orden QR en MP');
    if (feeAplicada && mpData.id) {
      feePorOrden[mpData.id] = feeNum;
      feePorOrdenTs[mpData.id] = Date.now();
    }

    // Guardar la orden abierta de este equipo y cancelar la anterior: nunca hay dos QR cobrables a la vez
    const ordenAnterior = device.orden_abierta_id;
    const { error: ordErr } = await supabase.from('dispositivos').update({
      orden_abierta_id: String(mpData.id),
      orden_abierta_expira: new Date(Date.now() + ORDEN_VIGENCIA_MS).toISOString(),
      fuera_de_servicio: false
    }).eq('device_id', deviceId);
    if (ordErr) console.error('[QR] no se pudo guardar la orden abierta:', ordErr.message);
    if (ordenAnterior && ordenAnterior !== String(mpData.id)) {
      await cancelarOrdenAbierta(deviceId, device.usuario_id, ordenAnterior, 'se generó uno nuevo');
    }

    res.json({
      success: true,
      qr_data: mpData.type_response.qr_data,
      monto: Number(device.monto),
      tiempo: Math.min(TIEMPO_MAXIMO, Number(device.tiempo || TIEMPO_POR_DEFECTO)),
      vigencia_seg: ORDEN_VIGENCIA_MS / 1000
    });
} catch (error) {
console.error(error);
res.status(500).json({ success: false, error: error.message });
}
}
// ==========================================
// WEBHOOK DE MERCADO PAGO (ORDERS IN-STORE)
// ==========================================
const pagosProcesados = new Set();

// Valida x-signature: HMAC-SHA256(secreto, "id:<data.id>;request-id:<x-request-id>;ts:<ts>;")
function verificarFirmaWebhook(req) {
  if (!MP_WEBHOOK_SECRET) return { ok: true, sinSecreto: true };
  const cab = String(req.headers['x-signature'] || '');
  if (!cab) return { ok: false, motivo: 'falta la cabecera x-signature' };
  let ts = '', v1 = '';
  cab.split(',').forEach(function(par) {
    const i = par.indexOf('=');
    if (i < 0) return;
    const k = par.slice(0, i).trim();
    const v = par.slice(i + 1).trim();
    if (k === 'ts') ts = v;
    else if (k === 'v1') v1 = v;
  });
  if (!ts || !v1) return { ok: false, motivo: 'x-signature sin ts o v1' };
  let dataId = (req.query && req.query['data.id']) || (req.body && req.body.data && req.body.data.id) || '';
  dataId = String(dataId);
  if (/^[a-z0-9]+$/i.test(dataId)) dataId = dataId.toLowerCase();   // MP firma el id en minúsculas
  const reqId = String(req.headers['x-request-id'] || '');
  const partes = [];
  if (dataId) partes.push('id:' + dataId);
  if (reqId) partes.push('request-id:' + reqId);
  partes.push('ts:' + ts);
  const manifest = partes.join(';') + ';';
  const esperado = crypto.createHmac('sha256', MP_WEBHOOK_SECRET).update(manifest).digest('hex');
  const a = Buffer.from(esperado, 'utf8');
  const b = Buffer.from(v1, 'utf8');
  const igual = a.length === b.length && crypto.timingSafeEqual(a, b);
  return igual ? { ok: true } : { ok: false, motivo: 'la firma no coincide' };
}
const dormir = function(ms) { return new Promise(function(r) { setTimeout(r, ms); }); };
let avisoSinSecretoMostrado = false;
app.post('/api/webhook', async (req, res) => {
  const firma = verificarFirmaWebhook(req);
  if (firma.sinSecreto) {
    if (!avisoSinSecretoMostrado) {
      avisoSinSecretoMostrado = true;
      console.warn('[WEBHOOK] MP_WEBHOOK_SECRET no está configurada: las notificaciones NO se verifican.');
    }
  } else if (!firma.ok) {
    console.warn('[WEBHOOK] firma inválida (' + firma.motivo + ')' + (MP_WEBHOOK_ENFORCE ? ': rechazada.' : ': modo log, se procesa igual.'));
    if (MP_WEBHOOK_ENFORCE) return res.status(401).json({ error: 'Firma inválida' });
  } else {
    console.log('[WEBHOOK] firma verificada.');
  }
  res.sendStatus(200);

  try {
    const body = req.body || {};
    const type = body.type || req.query.type || req.query.topic || '';
    const action = body.action || '';
    const dataObj = body.data || {};
    const orderId = dataObj.id || req.query['data.id'] || req.query.id;
    const extRef = dataObj.external_reference || '';
    const mpUserId = String(body.user_id || '');
    console.log('[WEBHOOK] type=' + type + ' action=' + action + ' orden=' + orderId + ' extRef=' + extRef + ' user_id=' + mpUserId);

    if (!orderId) { console.log('[WEBHOOK] ignorado: sin id de orden'); return; }
    if (type && !/order/i.test(type)) { console.log('[WEBHOOK] ignorado: tipo ' + type); return; }
    // Un QR cancelado (lo reemplazamos al generar otro) o vencido NO es un intento de pago: no se registra ni se cuenta.
    if (action === 'order.canceled' || action === 'order.expired') {
      console.log('[WEBHOOK] ' + action + ' orden=' + orderId + ': QR reemplazado o vencido, no es un pago. Se ignora.');
      return;
    }
    const esReembolsoNotif = action === 'order.refunded';
    if (!esReembolsoNotif && pagosProcesados.has(String(orderId))) return;

    // Buscar al dueño: primero por el equipo (external_reference) y, si no, por el user_id de Mercado Pago
    let usuario = null;
    if (extRef) {
      const { data: devRef } = await supabase
        .from('dispositivos').select('usuario_id').eq('device_id', extRef).maybeSingle();
      if (devRef && devRef.usuario_id) {
        const { data: u } = await supabase
          .from('usuarios').select('id, mp_access_token').eq('id', devRef.usuario_id).maybeSingle();
        usuario = u;
      }
    }
    if ((!usuario || !usuario.mp_access_token) && mpUserId) {
      const { data: u } = await supabase
        .from('usuarios').select('id, mp_access_token').eq('mp_user_id', mpUserId).maybeSingle();
      usuario = u;
    }
    if (!usuario || !usuario.mp_access_token) {
      console.error('[WEBHOOK] no se encontró el usuario de la orden ' + orderId + ' (extRef=' + extRef + ', user_id=' + mpUserId + ')');
      return;
    }

    const tokenMPActual = await obtenerTokenMP(usuario.id);

    // Leer la orden; si la notificación dice "processed" pero la consulta aún no lo refleja, reintentar
    let orderInfo = null;
    for (let intento = 0; intento < 3; intento++) {
      const orderResponse = await fetch(MP_API + '/v1/orders/' + encodeURIComponent(orderId), {
        headers: { 'Authorization': 'Bearer ' + tokenMPActual }
      });
      const json = await orderResponse.json();
      if (!orderResponse.ok) {
        console.error('[WEBHOOK] error leyendo orden', orderResponse.status, JSON.stringify(json));
        emitirLog(usuario.id, 'ERROR', 'No se pudo leer la orden ' + orderId + ' en Mercado Pago (HTTP ' + orderResponse.status + ')', extRef || null);
        return;
      }
      orderInfo = json;
      if (orderInfo.status !== 'created' || action !== 'order.processed') break;
      await dormir(1500);
    }

    const deviceId = orderInfo.external_reference || extRef;
    if (!deviceId) { console.error('[WEBHOOK] la orden ' + orderId + ' no tiene external_reference'); return; }

    const { data: device } = await supabase
      .from('dispositivos')
      .select('device_id, usuario_id, tiempo, usa_latido')
      .eq('device_id', deviceId)
      .single();

    if (!device) { console.error('[WEBHOOK] equipo no encontrado: ' + deviceId); return; }

    // Por si la notificación no trae "action": una orden cancelada o vencida tampoco es un pago
    if (orderInfo.status === 'canceled' || orderInfo.status === 'expired' || orderInfo.status_detail === 'expired') {
      console.log('[WEBHOOK] orden ' + orderId + ' en estado ' + orderInfo.status + ' (' + (orderInfo.status_detail || '-') + '): no es un pago, se ignora.');
      return;
    }

    // Reembolso (hecho por este sistema o directamente desde la cuenta de Mercado Pago): reflejarlo en la base
    if (esReembolsoNotif || orderInfo.status === 'refunded' || orderInfo.status_detail === 'refunded') {
      const { data: fila } = await supabase.from('pagos_procesados')
        .select('order_id, monto_bruto, despacho_estado').eq('order_id', String(orderId)).maybeSingle();
      // Si lo está reembolsando este mismo servidor, él mismo termina de registrarlo
      if (fila && fila.despacho_estado !== 'reembolsado' && fila.despacho_estado !== 'reembolsando') {
        const { data: act } = await supabase.from('pagos_procesados')
          .update({ despacho_estado: 'reembolsado', reembolsado_en: new Date().toISOString(), reembolso_error: null })
          .eq('order_id', String(orderId))
          .in('despacho_estado', ['pendiente', 'confirmado', 'no_aplica', 'no_despachado', 'reembolso_fallido'])
          .select('order_id');
        if (act && act.length) {
          emitirLog(device.usuario_id, 'SERVER', 'Pago reembolsado (confirmado por Mercado Pago): $' + (fila.monto_bruto != null ? fila.monto_bruto : '?') + ' (orden ' + orderId + ')', deviceId);
        }
      }
      return;
    }

    // Extraer datos financieros del pago dentro de la orden
    const pagos = (orderInfo.transactions && orderInfo.transactions.payments) || [];
    const primerPago = pagos[0] || {};
    const montoBruto = Number(orderInfo.total_amount || primerPago.amount || 0);
    let montoNeto = montoBruto;
    let porcentajeComision = 0;

    // Comisión del servicio (marketplace_fee): la que cobra quien mantiene el sistema
    let comisionServicioMonto = Number(orderInfo.marketplace_fee || feePorOrden[orderInfo.id] || feePorOrden[orderId] || 0);
    if (primerPago.id) {
      const payRes = await fetch(MP_API + '/v1/payments/' + encodeURIComponent(primerPago.id), {
        headers: { 'Authorization': 'Bearer ' + tokenMPActual }
      });
      if (payRes.ok) {
        const payDetail = await payRes.json();
        if (payDetail.transaction_details && payDetail.transaction_details.net_received_amount != null) {
          montoNeto = Number(payDetail.transaction_details.net_received_amount);
        }
        if (!comisionServicioMonto && Array.isArray(payDetail.fee_details)) {
          comisionServicioMonto = payDetail.fee_details
            .filter(function(f) { return /application|marketplace/i.test(f.type || ''); })
            .reduce(function(s, f) { return s + Number(f.amount || 0); }, 0);
        }
      }
    }
    if (montoNeto === montoBruto && comisionServicioMonto > 0) {
      montoNeto = Number((montoBruto - comisionServicioMonto).toFixed(2));
    }
    if (montoBruto > 0 && comisionServicioMonto > 0) {
      porcentajeComision = Number(((comisionServicioMonto / montoBruto) * 100).toFixed(2));
    }

    // Solo cuenta como pago si la notificación es "order.processed" (no created/expired/etc.)
    const notifProcesada = !action || action === 'order.processed';
    const aprobado = orderInfo.status === 'processed' && notifProcesada;
    const rechazado = orderInfo.status === 'failed';   // 'canceled'/'expired' ya se descartaron arriba
    const detalle = orderInfo.status_detail || '-';

    if (aprobado || rechazado) {
      // Evitar procesar dos veces la misma orden (también tras reinicios del servidor)
      // Momento real del pago (según Mercado Pago); nunca en el futuro
      let pagadoEnMs = Date.parse(orderInfo.last_updated_date || orderInfo.created_date || '');
      if (!Number.isFinite(pagadoEnMs) || pagadoEnMs > Date.now()) pagadoEnMs = Date.now();
      // Equipos con firmware nuevo: el despacho queda "pendiente" hasta que el equipo lo reclame.
      // Equipos con firmware viejo (nunca mandaron latido): se mantiene el aviso directo por Pusher.
      const usaReclamo = Boolean(device.usa_latido);
      const registro = {
        order_id: String(orderId),
        device_id: deviceId,
        estado: orderInfo.status,
        monto_bruto: montoBruto,
        monto_neto: montoNeto,
        comision_servicio: comisionServicioMonto,
        despacho_estado: (aprobado && usaReclamo) ? 'pendiente' : 'no_aplica',
        tiempo_despacho: aprobado ? Math.min(TIEMPO_MAXIMO, Math.max(1, Number(device.tiempo) || TIEMPO_POR_DEFECTO)) : null,
        pagado_en: new Date(pagadoEnMs).toISOString()
      };
      let insErr = null;
      for (let t = 0; t < 3; t++) {
        const r = await supabase.from('pagos_procesados').insert(registro);
        insErr = r.error;
        if (!insErr || insErr.code === '23505') break;
        await dormir(700);
      }
      if (insErr && insErr.code === '23505') {
        console.log('[WEBHOOK] orden ' + orderId + ' ya procesada, se ignora');
        pagosProcesados.add(String(orderId));
        return;
      }
      if (insErr) console.error('[WEBHOOK] no se pudo registrar en pagos_procesados:', insErr.message);
      pagosProcesados.add(String(orderId));

      // Enviar métricas financieras en tiempo real al panel del usuario (si falla, no debe frenar el despacho)
      try {
        await pusher.trigger('private-user-' + device.usuario_id, 'metrica-pago', {
          device_id: deviceId,
          aprobado: aprobado,
          monto_bruto: montoBruto,
          monto_neto: montoNeto,
          porcentaje_comision: porcentajeComision,
          estado: orderInfo.status
        });
      } catch (e) {
        console.error('[WEBHOOK] no se pudo enviar la métrica al panel:', e.message);
      }
    }

    emitirLog(
      device.usuario_id,
      'MP_WEBHOOK',
      'Orden ' + orderId + ' - Estado: ' + orderInfo.status + ' (' + detalle + ') [' + (action || 'sin acción') + '] fee en orden: ' + (orderInfo.marketplace_fee != null ? orderInfo.marketplace_fee : 'ausente') + (aprobado ? (' | Bruto: $' + montoBruto + ' | Neto: $' + montoNeto + ' | Comisión servicio: ' + porcentajeComision + '%') : ''),
      deviceId
    );

    if (aprobado) {
      const fechaOrden = Date.parse(orderInfo.last_updated_date || orderInfo.created_date || '');
      const edadMs = Number.isFinite(fechaOrden) ? Math.max(0, Date.now() - fechaOrden) : 0;
      const tiempoActivacion = Math.min(TIEMPO_MAXIMO, Math.max(1, Number(device.tiempo) || TIEMPO_POR_DEFECTO));
      const limiteMs = device.usa_latido ? VENTANA_DESPACHO_MS : 10 * 60 * 1000;
      if (edadMs > limiteMs) {
        // Pago viejo (p. ej. notificación reenviada tarde): no se activa la salida
        emitirLog(device.usuario_id, 'SERVER', 'Pago aprobado de hace ' + Math.round(edadMs / 60000) + ' min (orden ' + orderInfo.id + '): contabilizado, pero NO se activa la salida.' + (device.usa_latido && AUTO_REFUND ? ' Se reembolsará automáticamente.' : ''), deviceId);
      } else {
        // Aviso al equipo. El equipo confirma el despacho por HTTPS (latido/reclamo), así que si este aviso se pierde
        // el pago sigue pendiente en la base y el equipo lo recupera solo en su próximo latido.
        try {
          await pusher.trigger('device-' + deviceId, 'pago-aprobado', {
            status: 'approved',
            amount: montoBruto,
            tiempo: tiempoActivacion,
            order_id: String(orderId)
          });
          emitirLog(device.usuario_id, 'SERVER', 'Aviso de pago enviado a ' + deviceId + ' (' + tiempoActivacion + ' s)', deviceId);
        } catch (e) {
          console.error('[WEBHOOK] Pusher falló:', e.message);
          emitirLog(device.usuario_id, 'ERROR', 'No se pudo avisar al equipo por Pusher.' + (device.usa_latido ? ' Lo recuperará solo en su próximo latido (hasta 15 s).' : ' Equipo con firmware anterior: el pago podría no despacharse.'), deviceId);
        }
      }
    }
  } catch (error) {
    console.error('Error procesando Webhook:', error);
  }
});
// ==========================================
// ADMINISTRADOR: ver equipos y fijar la comisión del servicio
// ==========================================
const ADMIN_EMAILS = (process.env.ADMIN_EMAILS || '').split(',')
  .map(function(s) { return s.trim().toLowerCase(); }).filter(Boolean);

function requireAdmin(req, res, next) {
  const email = String((req.user && req.user.email) || '').toLowerCase();
  if (!email || !req.user.email_confirmed_at || ADMIN_EMAILS.indexOf(email) === -1) {
    return res.status(403).json({ error: 'Esta cuenta no es de administrador' });
  }
  next();
}

app.get('/api/version', (req, res) => res.json({ build: BUILD }));
app.get('/admin', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));

app.get('/admin/api/dispositivos', requireAuth, requireAdmin, async (req, res) => {
  const { data: devs, error } = await supabase
    .from('dispositivos')
    .select('device_id, usuario_id, monto, tiempo, ubicacion_direccion, vinculado_en, mp_pos_id, comision_servicio, etiqueta')
    .order('device_id');
  if (error) {
    return res.status(500).json({ error: error.message + ' (¿agregaste la columna comision_servicio en Supabase?)' });
  }
  const ids = Array.from(new Set((devs || []).map(function(d) { return d.usuario_id; }).filter(Boolean)));
  let emails = {};
  if (ids.length) {
    const { data: us } = await supabase.from('usuarios').select('id, email, mp_user_id').in('id', ids);
    (us || []).forEach(function(u) { emails[u.id] = u; });
  }
  res.json({
    dispositivos: (devs || []).map(function(d) {
      const u = emails[d.usuario_id] || {};
      return Object.assign({}, d, { email: u.email || null, mp_vinculado: Boolean(u.mp_user_id) });
    })
  });
});

app.post('/admin/api/comision', requireAuth, requireAdmin, async (req, res) => {
  const deviceId = String(req.body.deviceId || '');
  const comision = Number(req.body.comision);
  if (!deviceId || !Number.isFinite(comision) || comision < 0 || comision >= 100) {
    return res.status(400).json({ error: 'La comisión debe ser un número entre 0 y 99,99' });
  }
  const { data, error } = await supabase
    .from('dispositivos')
    .update({ comision_servicio: Number(comision.toFixed(2)) })
    .eq('device_id', deviceId)
    .select('device_id, comision_servicio');
  if (error) {
    console.error('[ADMIN] error guardando comisión:', error.message);
    return res.status(400).json({ error: 'Supabase: ' + error.message });
  }
  if (!data || data.length === 0) {
    return res.status(400).json({ error: 'No se actualizó ninguna fila (revisá que el equipo exista y que SUPABASE_SERVICE_ROLE_KEY esté configurada en Render)' });
  }
  console.log('[ADMIN] ' + req.user.email + ' fijó comisión ' + comision + '% en ' + deviceId);
  try {
    // El equipo pide un QR nuevo para que la comisión rija desde ya
    await pusher.trigger('device-' + deviceId, 'config-actualizada', { comision: comision });
  } catch (e) {
    console.error('Error avisando al equipo:', e.message);
  }
  res.json({ success: true, guardado: data[0].comision_servicio });
});

// ==========================================
// OAUTH MERCADO PAGO: CALLBACK + CREACIÓN AUTOMÁTICA DE SUCURSAL Y CAJA
// ==========================================
app.get('/api/auth/callback', async (req, res) => {
const { code, state } = req.query;
if (!code || !state) return res.status(400).send('Faltan parámetros OAuth obligatorios.');
const userId = verificarState(state);
if (!userId) return res.status(400).send('State inválido o vencido. Volvé a intentar desde el panel.');
try {
const response = await fetch(MP_API + '/oauth/token', {
method: 'POST',
headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
body: new URLSearchParams({
client_secret: process.env.MERCADO_PAGO_CLIENT_SECRET,
client_id: process.env.MERCADO_PAGO_CLIENT_ID,
grant_type: 'authorization_code',
code: code,
redirect_uri: MP_REDIRECT_URI
})
});
const tokenData = await response.json();
if (!response.ok || tokenData.error) {
throw new Error(tokenData.message || 'Error en el intercambio de tokens');
}
const mpUserId = String(tokenData.user_id);
const { error: dbErr } = await supabase
.from('usuarios')
.update({
mp_access_token: tokenData.access_token,
mp_refresh_token: tokenData.refresh_token,
mp_token_expires_at: new Date(Date.now() + Number(tokenData.expires_in || 21600) * 1000).toISOString(),
mp_user_id: mpUserId
})
.eq('id', userId);
if (dbErr) throw new Error(dbErr.message);
// Crear sucursal y caja para todos los dispositivos vinculados del usuario
const { data: dispositivos } = await supabase
.from('dispositivos')
.select('*')
.eq('usuario_id', userId);
for (const dev of (dispositivos || [])) {
try {
await configurarSucursalYCajaMP(dev, mpUserId, tokenData.access_token);
emitirLog(userId, 'SERVER', 'Sucursal y Caja creadas en MP para ' + dev.device_id);
} catch (e) {
console.error('Error configurando MP para ' + dev.device_id + ':', e.message);
emitirLog(userId, 'ERROR', 'No se pudo crear Sucursal/Caja para ' + dev.device_id + ': ' + e.message);
}
}
res.redirect('/paneldecontrol?mp_connected=true');
} catch (error) {
console.error('Error OAuth MP:', error);
res.redirect('/paneldecontrol?error=mp_auth_failed');
}
});
// ==========================================
// API PRIVADA DEL PANEL
// ==========================================
// Métricas consultadas desde pagos_procesados (persistente, no depende del navegador).
app.get('/paneldecontrol/api/metricas/:deviceId', requireAuth, async (req, res) => {
  const deviceId = String(req.params.deviceId || '').trim().toLowerCase();
  const { data: device, error: deviceError } = await supabase.from('dispositivos')
    .select('device_id').eq('device_id', deviceId).eq('usuario_id', req.user.id).maybeSingle();
  if (deviceError || !device) return res.status(404).json({ error: 'Dispositivo no encontrado' });
  const { data: reset } = await supabase.from('metricas_reinicio')
    .select('reiniciado_en').eq('usuario_id', req.user.id).eq('device_id', deviceId).maybeSingle();
  let query = supabase.from('pagos_procesados')
    .select('estado,monto_bruto,monto_neto,comision_servicio,created_at,despacho_estado')
    .eq('device_id', deviceId).in('estado', ['processed', 'failed']).order('created_at', { ascending: true });
  if (reset && reset.reiniciado_en) query = query.gt('created_at', reset.reiniciado_en);
  const { data: pagos, error } = await query;
  if (error) return res.status(500).json({ error: 'No se pudieron consultar los pagos: ' + error.message });
  const rows = pagos || [];
  const esReembolsado = p => p.despacho_estado === 'reembolsado' || p.despacho_estado === 'reembolsando';
  const aprobados = rows.filter(p => p.estado === 'processed' && !esReembolsado(p));
  const reembolsados = rows.filter(p => p.estado === 'processed' && esReembolsado(p));
  const rechazados = rows.filter(p => p.estado === 'failed');
  const netIncome = aprobados.reduce((sum, p) => sum + Number(p.monto_neto || 0), 0);
  const porcentajes = aprobados.map(p => Number(p.monto_bruto || 0) > 0
    ? Number(((Number(p.comision_servicio || 0) / Number(p.monto_bruto)) * 100).toFixed(2)) : 0);
  const feeSum = porcentajes.reduce((sum, n) => sum + n, 0);
  res.json({ metricas: {
    totalOps: rows.length, netIncome: Number(netIncome.toFixed(2)),
    approved: aprobados.length, rejected: rechazados.length, refunded: reembolsados.length,
    lastFeePercent: porcentajes.length ? porcentajes[porcentajes.length - 1] : 0,
    avgFeePercent: porcentajes.length ? Number((feeSum / porcentajes.length).toFixed(2)) : 0,
    feeSum: Number(feeSum.toFixed(2))
  }});
});
// Historial de pagos por fecha (días en horario de Argentina, UTC-3). No depende del "reinicio de período".
const ZONA_AR = 'America/Argentina/Buenos_Aires';
function fechaLocalAR(iso) {
  return new Date(iso).toLocaleDateString('en-CA', { timeZone: ZONA_AR });   // YYYY-MM-DD
}
app.get('/paneldecontrol/api/historial/:deviceId', requireAuth, async (req, res) => {
  try {
    const deviceId = String(req.params.deviceId || '').trim().toLowerCase();
    const { data: device } = await supabase.from('dispositivos')
      .select('device_id').eq('device_id', deviceId).eq('usuario_id', req.user.id).maybeSingle();
    if (!device) return res.status(404).json({ error: 'Dispositivo no encontrado' });

    const reFecha = /^\d{4}-\d{2}-\d{2}$/;
    const hoy = fechaLocalAR(new Date().toISOString());
    let hasta = reFecha.test(String(req.query.hasta || '')) ? String(req.query.hasta) : hoy;
    let desde = reFecha.test(String(req.query.desde || '')) ? String(req.query.desde)
      : fechaLocalAR(new Date(Date.now() - 29 * 24 * 60 * 60 * 1000).toISOString());
    if (desde > hasta) { const t = desde; desde = hasta; hasta = t; }
    const ini = new Date(desde + 'T00:00:00-03:00');
    const fin = new Date(hasta + 'T23:59:59.999-03:00');
    if (!Number.isFinite(ini.getTime()) || !Number.isFinite(fin.getTime())) return res.status(400).json({ error: 'Fechas inválidas' });
    if (fin - ini > 366 * 24 * 60 * 60 * 1000) return res.status(400).json({ error: 'El rango máximo es de 1 año' });

    const { data: pagos, error } = await supabase.from('pagos_procesados')
      .select('order_id,estado,despacho_estado,monto_bruto,monto_neto,comision_servicio,created_at,reembolso_error')
      .eq('device_id', deviceId).in('estado', ['processed', 'failed'])
      .gte('created_at', ini.toISOString()).lte('created_at', fin.toISOString())
      .order('created_at', { ascending: false }).limit(5000);
    if (error) return res.status(500).json({ error: 'No se pudo consultar el historial: ' + error.message });

    const filas = pagos || [];
    const esReemb = function(p) { return p.despacho_estado === 'reembolsado' || p.despacho_estado === 'reembolsando'; };
    const dias = {};
    const total = { operaciones: 0, aprobados: 0, reembolsados: 0, rechazados: 0, bruto: 0, neto: 0, comision: 0 };
    filas.forEach(function(p) {
      const f = fechaLocalAR(p.created_at);
      const d = dias[f] || (dias[f] = { fecha: f, operaciones: 0, aprobados: 0, reembolsados: 0, rechazados: 0, bruto: 0, neto: 0, comision: 0 });
      [d, total].forEach(function(acc) {
        acc.operaciones++;
        if (p.estado === 'processed' && esReemb(p)) acc.reembolsados++;
        else if (p.estado === 'processed') {
          acc.aprobados++;
          acc.bruto += Number(p.monto_bruto || 0);
          acc.neto += Number(p.monto_neto || 0);
          acc.comision += Number(p.comision_servicio || 0);
        } else acc.rechazados++;
      });
    });
    const redondear = function(o) { ['bruto', 'neto', 'comision'].forEach(function(k) { o[k] = Number(o[k].toFixed(2)); }); return o; };
    res.json({
      desde: desde, hasta: hasta,
      total: redondear(total),
      dias: Object.keys(dias).sort().reverse().map(function(k) { return redondear(dias[k]); }),
      pagos: filas.slice(0, 300),
      truncado: filas.length > 300
    });
  } catch (e) {
    console.error('[HISTORIAL]', e.message);
    res.status(500).json({ error: 'Error interno' });
  }
});

// Devolución manual desde el panel (para pagos que no se devolvieron solos o que el dueño decide devolver)
app.post('/paneldecontrol/api/reembolsar', requireAuth, async (req, res) => {
  try {
    if (!permitirIntento('reemb:' + req.user.id, 20, 10 * 60 * 1000)) {
      return res.status(429).json({ error: 'Demasiados intentos. Esperá unos minutos.' });
    }
    const orderId = String(req.body.orderId || '').trim();
    if (!orderId) return res.status(400).json({ error: 'Falta la orden' });
    const { data: pago } = await supabase.from('pagos_procesados')
      .select('order_id, device_id, estado, despacho_estado, monto_bruto, reembolso_intentos')
      .eq('order_id', orderId).maybeSingle();
    if (!pago) return res.status(404).json({ error: 'Pago no encontrado' });
    const { data: device } = await supabase.from('dispositivos')
      .select('device_id').eq('device_id', pago.device_id).eq('usuario_id', req.user.id).maybeSingle();
    if (!device) return res.status(404).json({ error: 'Pago no encontrado' });
    if (pago.estado !== 'processed') return res.status(400).json({ error: 'Solo se pueden devolver pagos aprobados' });
    if (pago.despacho_estado === 'reembolsado') return res.status(400).json({ error: 'Este pago ya fue reembolsado' });
    if (pago.despacho_estado === 'reembolsando') return res.status(409).json({ error: 'El reembolso de este pago está en curso' });

    // Tomar el pago de forma atómica: si el equipo todavía lo podía reclamar, deja de poder hacerlo
    const { data: tomado } = await supabase.from('pagos_procesados')
      .update({ despacho_estado: 'reembolsando', reembolso_ultimo_intento: new Date().toISOString() })
      .eq('order_id', orderId)
      .in('despacho_estado', ['pendiente', 'no_despachado', 'reembolso_fallido', 'confirmado', 'no_aplica'])
      .select('order_id');
    if (!tomado || !tomado.length) return res.status(409).json({ error: 'El pago cambió de estado. Actualizá la lista.' });

    emitirLog(req.user.id, 'PANEL', 'Devolución manual solicitada: orden ' + orderId + ' ($' + (pago.monto_bruto != null ? pago.monto_bruto : '?') + ')', pago.device_id);
    const r = await ejecutarReembolso(pago, { manual: true });
    if (!r || !r.ok) return res.status(502).json({ error: 'Mercado Pago no pudo devolver el pago: ' + ((r && r.error) || 'error desconocido') });
    res.json({ success: true });
  } catch (e) {
    console.error('[REEMBOLSAR]', e.message);
    res.status(500).json({ error: 'Error interno' });
  }
});

app.post('/paneldecontrol/api/metricas/:deviceId/reiniciar', requireAuth, async (req, res) => {
  const deviceId = String(req.params.deviceId || '').trim().toLowerCase();
  const { data: device } = await supabase.from('dispositivos')
    .select('device_id').eq('device_id', deviceId).eq('usuario_id', req.user.id).maybeSingle();
  if (!device) return res.status(404).json({ error: 'Dispositivo no encontrado' });
  const { error } = await supabase.from('metricas_reinicio').upsert({
    usuario_id: req.user.id, device_id: deviceId, reiniciado_en: new Date().toISOString()
  }, { onConflict: 'usuario_id,device_id' });
  if (error) return res.status(500).json({ error: 'No se pudo reiniciar el período: ' + error.message });
  res.json({ success: true });
});

// ==========================================
// HISTORIAL DE PAGOS POR EQUIPO (para el panel y el PDF)
// ==========================================
app.get('/paneldecontrol/api/historial/:deviceId', requireAuth, async (req, res) => {
  const deviceId = String(req.params.deviceId || '').trim().toLowerCase();
  const { data: device } = await supabase.from('dispositivos')
    .select('device_id').eq('device_id', deviceId).eq('usuario_id', req.user.id).maybeSingle();
  if (!device) return res.status(404).json({ error: 'Dispositivo no encontrado' });

  // Rango: por defecto, del 1° del mes en curso a hoy (zona Argentina)
  const ZONA_AR = 'America/Argentina/Buenos_Aires';
  const hoyAR = new Date().toLocaleDateString('en-CA', { timeZone: ZONA_AR }); // YYYY-MM-DD
  const primeroMes = hoyAR.slice(0, 8) + '01';
  const desde = String(req.query.desde || primeroMes).slice(0, 10);
  const hasta = String(req.query.hasta || hoyAR).slice(0, 10);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(desde) || !/^\d{4}-\d{2}-\d{2}$/.test(hasta)) {
    return res.status(400).json({ error: 'Fechas inválidas (formato YYYY-MM-DD)' });
  }
  if (desde > hasta) return res.status(400).json({ error: 'La fecha "desde" no puede ser posterior a "hasta"' });

  // Límites en UTC: desde 00:00 AR del día "desde" hasta 23:59:59 AR del día "hasta"
  // Argentina es UTC-3 fijo, así que 00:00 AR = 03:00 UTC del mismo día.
  const desdeUtc = new Date(desde + 'T03:00:00.000Z').toISOString();
  const hastaUtc = new Date(hasta + 'T02:59:59.999Z');
  hastaUtc.setUTCDate(hastaUtc.getUTCDate() + 1); // 23:59:59 AR del día "hasta" = 02:59:59 UTC del día siguiente
  const hastaIso = hastaUtc.toISOString();

  const { data: pagos, error } = await supabase.from('pagos_procesados')
    .select('order_id, device_id, estado, monto_bruto, monto_neto, comision_servicio, despacho_estado, despacho_confirmado_en, reembolsado_en, reembolso_error, pagado_en, created_at, tiempo_despacho')
    .eq('device_id', deviceId)
    .gte('created_at', desdeUtc)
    .lte('created_at', hastaIso)
    .order('created_at', { ascending: false });
  if (error) return res.status(500).json({ error: 'No se pudo consultar el historial: ' + error.message });

  const rows = pagos || [];
  const esReembolsado = (p) => p.despacho_estado === 'reembolsado' || p.despacho_estado === 'reembolsando';
  const aprobados = rows.filter(p => p.estado === 'processed' && !esReembolsado(p));
  const reembolsados = rows.filter(p => p.estado === 'processed' && esReembolsado(p));
  const rechazados = rows.filter(p => p.estado === 'failed');

  const total = {
    aprobados: aprobados.length,
    reembolsados: reembolsados.length,
    rechazados: rechazados.length,
    bruto: Number(aprobados.reduce((s, p) => s + Number(p.monto_bruto || 0), 0).toFixed(2)),
    comision: Number(aprobados.reduce((s, p) => s + Number(p.comision_servicio || 0), 0).toFixed(2)),
    neto: Number(aprobados.reduce((s, p) => s + Number(p.monto_neto || 0), 0).toFixed(2))
  };

  // Agrupar por día (zona Argentina) usando pagado_en (momento real del pago)
  const porDia = {};
  rows.forEach(p => {
    const iso = p.pagado_en || p.created_at;
    const dia = new Date(iso).toLocaleDateString('en-CA', { timeZone: ZONA_AR });
    if (!porDia[dia]) porDia[dia] = { fecha: dia, aprobados: 0, reembolsados: 0, rechazados: 0, bruto: 0, comision: 0, neto: 0 };
    const d = porDia[dia];
    if (p.estado === 'processed' && !esReembolsado(p)) {
      d.aprobados++;
      d.bruto += Number(p.monto_bruto || 0);
      d.comision += Number(p.comision_servicio || 0);
      d.neto += Number(p.monto_neto || 0);
    } else if (p.estado === 'processed' && esReembolsado(p)) {
      d.reembolsados++;
    } else if (p.estado === 'failed') {
      d.rechazados++;
    }
  });
  const dias = Object.values(porDia).map(d => ({
    fecha: d.fecha,
    aprobados: d.aprobados,
    reembolsados: d.reembolsados,
    rechazados: d.rechazados,
    bruto: Number(d.bruto.toFixed(2)),
    comision: Number(d.comision.toFixed(2)),
    neto: Number(d.neto.toFixed(2))
  })).sort((a, b) => (a.fecha < b.fecha ? 1 : -1)); // más reciente primero

  // Pagos: los 300 más recientes (los totales incluyen todos)
  const LIMITE = 300;
  const truncado = rows.length > LIMITE;
  const pagosOut = rows.slice(0, LIMITE).map(p => ({
    order_id: p.order_id,
    created_at: p.created_at,
    pagado_en: p.pagado_en,
    monto_bruto: p.monto_bruto,
    monto_neto: p.monto_neto,
    comision_servicio: p.comision_servicio,
    estado: p.estado,
    despacho_estado: p.despacho_estado,
    reembolso_error: p.reembolso_error,
    device_id: p.device_id
  }));

  res.json({ total, dias, pagos: pagosOut, truncado, desde, hasta });
});

app.post('/paneldecontrol/api/pusher-auth', requireAuth, (req, res) => {
const { socket_id, channel_name } = req.body;
if (channel_name !== 'private-user-' + req.user.id) {
return res.status(403).json({ error: 'Canal no permitido' });
}
res.send(pusher.authorizeChannel(socket_id, channel_name));
});
app.get('/paneldecontrol/api/mis-datos', requireAuth, async (req, res) => {
await asegurarUsuario(req.user);
const { data: usuario } = await supabase
.from('usuarios').select('mp_access_token').eq('id', req.user.id).maybeSingle();
const { data: dispositivos } = await supabase
.from('dispositivos')
.select('device_id, monto, tiempo, ubicacion_direccion, external_pos_id, etiqueta')
.eq('usuario_id', req.user.id);
const tieneDispositivos = (dispositivos || []).length > 0;
const mpVinculado = Boolean(usuario && usuario.mp_access_token);
let oauthUrl = null;
if (tieneDispositivos && !mpVinculado) {
oauthUrl = 'https://auth.mercadopago.com.ar/authorization?client_id=' + encodeURIComponent(process.env.MERCADO_PAGO_CLIENT_ID) +
'&response_type=code&platform_id=mp' +
'&state=' + encodeURIComponent(firmarState(req.user.id)) +
'&redirect_uri=' + encodeURIComponent(MP_REDIRECT_URI);
}
res.json({
user_id: req.user.id,
mp_vinculado: mpVinculado,
mp_oauth_url: oauthUrl,
dispositivos: dispositivos || []
});
});
// Paso 1: Vincular dispositivo + GUARDAR UBICACIÓN ELEGIDA
app.get('/paneldecontrol/api/ciudades', requireAuth, async (req, res) => {
  const ml = await obtenerCiudadesMLdeProvincia(normalizarProvinciaMP(req.query.provincia));
  res.json({ ciudades: ml ? ml.ciudades : [] });
});
app.post('/paneldecontrol/api/vincular-dispositivo', requireAuth, async (req, res) => {
const deviceId = String(req.body.deviceId || '').trim().toLowerCase();
const codigo = canonico(req.body.codigo);
const { lat, lng } = req.body;
const limpiar = function(v) { return String(v || '').replace(/,/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 80); };
const calle = limpiar(req.body.calle);
const numero = limpiar(req.body.numero) || 'S/N';
const ciudad = limpiar(req.body.ciudad);
const provincia = limpiar(req.body.provincia);
const alternativas = (Array.isArray(req.body.ciudades_alternativas) ? req.body.ciudades_alternativas : []).map(limpiar).filter(Boolean).slice(0, 6);
if (!/^[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/.test(deviceId)) {
return res.status(400).json({ error: 'Formato de ID inválido. Debe ser xxxx-xxxx-xxxx' });
}
if (!codigo) return res.status(400).json({ error: 'Ingresá el código de vinculación' });
if (!lat || !lng || !calle || !ciudad || !provincia) {
return res.status(400).json({ error: 'Seleccioná la ubicación donde funcionará el equipo (calle, ciudad y provincia)' });
}
const direccion = calle + ' ' + numero + ', ' + ciudad + ', ' + provincia;
if (!permitirIntento('vincular:' + req.user.id)) {
return res.status(429).json({ error: 'Demasiados intentos. Probá de nuevo en unos minutos.' });
}
const errorGenerico = { error: 'ID o código incorrecto, vencido, o el equipo ya está vinculado' };
const { data: device } = await supabase
.from('dispositivos')
.select('device_id, usuario_id, codigo_vinculacion_hash, codigo_expira, codigo_intentos')
.eq('device_id', deviceId)
.maybeSingle();
const vigente = device && !device.usuario_id && device.codigo_vinculacion_hash &&
device.codigo_expira && new Date(device.codigo_expira) > new Date() &&
(device.codigo_intentos || 0) < MAX_INTENTOS_CODIGO;
if (!vigente) return res.status(400).json(errorGenerico);
if (!hashesIguales(device.codigo_vinculacion_hash, sha256(codigo))) {
const numIntentos = (device.codigo_intentos || 0) + 1;
const cambios = numIntentos >= MAX_INTENTOS_CODIGO
? { codigo_vinculacion_hash: null, codigo_expira: null, codigo_intentos: 0 }
: { codigo_intentos: numIntentos };
await supabase.from('dispositivos').update(cambios).eq('device_id', deviceId).is('usuario_id', null);
return res.status(400).json(errorGenerico);
}
await asegurarUsuario(req.user);
  const { data: actualizado, error } = await supabase
    .from('dispositivos')
    .update({
      usuario_id: req.user.id,
      vinculado_en: new Date().toISOString(),
      codigo_vinculacion_hash: null,
      codigo_expira: null,
      codigo_intentos: 0,
      ubicacion_direccion: String(direccion),
      ubicacion_lat: Number(lat),
      ubicacion_lng: Number(lng)
    })
    .eq('device_id', deviceId)
    .is('usuario_id', null)
    .select('*');

if (error || !actualizado || actualizado.length === 0) return res.status(400).json(errorGenerico);
// Si el usuario YA tenía Mercado Pago vinculado, crear sucursal y caja de inmediato
const { data: usuario } = await supabase
.from('usuarios')
.select('mp_access_token, mp_user_id')
.eq('id', req.user.id)
.maybeSingle();
if (usuario && usuario.mp_access_token && usuario.mp_user_id) {
const tokenMPVigente = await obtenerTokenMP(req.user.id);
// Probar la ciudad elegida y, si Mercado Pago la rechaza, las alternativas de OpenStreetMap
let candidatas = [ciudad].concat(alternativas).filter(function(v, i, arr) { return arr.indexOf(v) === i; });
const ml = await obtenerCiudadesMLdeProvincia(normalizarProvinciaMP(provincia));
if (ml) {
// Priorizar las candidatas que figuran en la lista oficial (con su nombre exacto)
const validas = [];
candidatas.forEach(function(c) {
const hit = ml.ciudades.find(function(n) { return sinAcentos(n) === sinAcentos(c); });
if (hit && validas.indexOf(hit) === -1) validas.push(hit);
});
if (validas.length) candidatas = validas;
}
let creada = false;
let ultimoError = '';
for (const cand of candidatas) {
const dirCand = calle + ' ' + numero + ', ' + cand + ', ' + provincia;
try {
await configurarSucursalYCajaMP(Object.assign({}, actualizado[0], { ubicacion_direccion: dirCand }), usuario.mp_user_id, tokenMPVigente);
if (cand !== ciudad) {
await supabase.from('dispositivos').update({ ubicacion_direccion: dirCand }).eq('device_id', deviceId);
emitirLog(req.user.id, 'SERVER', 'Mercado Pago aceptó la ciudad "' + cand + '" (se rechazó "' + ciudad + '")');
}
creada = true;
break;
} catch (e) {
ultimoError = e.message;
if (!/city_name/i.test(e.message)) break;
}
}
if (creada) {
emitirLog(req.user.id, 'SERVER', 'Sucursal y Caja creadas en MP para ' + deviceId);
} else {
const sugerencia = (ml && /city_name/i.test(ultimoError))
? ' Ciudades de ' + ml.estado + ' según Mercado Libre: ' + ml.ciudades.slice(0, 80).join(', ') + '. Desvinculá y volvé a vincular eligiendo una.'
: '';
emitirLog(req.user.id, 'ERROR', 'Equipo vinculado, pero falló creación de Sucursal/Caja: ' + ultimoError + sugerencia);
}
}
emitirLog(req.user.id, 'PANEL', 'Equipo ' + deviceId + ' vinculado en ' + direccion);
res.json({ success: true });
});
app.post('/paneldecontrol/api/desvincular-dispositivo', requireAuth, async (req, res) => {
const deviceId = String(req.body.deviceId || '').trim().toLowerCase();
const { data: previo } = await supabase.from('dispositivos')
.select('orden_abierta_id').eq('device_id', deviceId).eq('usuario_id', req.user.id).maybeSingle();
const { data: actualizado, error } = await supabase
.from('dispositivos')
.update({
orden_abierta_id: null,
orden_abierta_expira: null,
fuera_de_servicio: false,
usuario_id: null,
vinculado_en: null,
codigo_vinculacion_hash: null,
codigo_expira: null,
codigo_intentos: 0,
monto: MONTO_POR_DEFECTO,
tiempo: TIEMPO_POR_DEFECTO,
mp_store_id: null,
mp_pos_id: null,
external_pos_id: null,
ubicacion_direccion: null,
ubicacion_lat: null,
ubicacion_lng: null
})
.eq('device_id', deviceId)
.eq('usuario_id', req.user.id)
.select('device_id');
if (error || !actualizado || actualizado.length === 0) {
return res.status(400).json({ error: 'No se pudo desvincular el equipo' });
}
if (previo && previo.orden_abierta_id) cancelarOrdenAbierta(deviceId, req.user.id, previo.orden_abierta_id, 'equipo desvinculado');
emitirLog(req.user.id, 'PANEL', 'Equipo ' + deviceId + ' desvinculado de tu cuenta');
res.json({ success: true });
});

app.post('/paneldecontrol/api/configurar-parametros', requireAuth, async (req, res) => {
  const { monto, tiempo } = req.body;
  const deviceId = String(req.body.deviceId || '').trim().toLowerCase();
  const etiqueta = String(req.body.etiqueta || '').replace(/[\r\n\t]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 60);
  const montoNum = Number(monto);
  const tiempoNum = Math.round(Number(tiempo));
  if (!Number.isFinite(montoNum) || montoNum <= 0 || !Number.isFinite(tiempoNum) || tiempoNum <= 0) {
    return res.status(400).json({ error: 'Monto y tiempo deben ser números mayores a 0' });
  }
  if (montoNum > MONTO_MAXIMO || tiempoNum > TIEMPO_MAXIMO) {
    return res.status(400).json({ error: 'El monto máximo es $' + MONTO_MAXIMO + ' y el tiempo máximo es ' + TIEMPO_MAXIMO + ' segundos' });
  }
  const { data: usuario } = await supabase
    .from('usuarios').select('mp_access_token').eq('id', req.user.id).maybeSingle();
  if (!usuario || !usuario.mp_access_token) {
    return res.status(403).json({ error: 'Primero vinculá tu cuenta de Mercado Pago' });
  }
  const cambios = { monto: montoNum, tiempo: tiempoNum };
  if (etiqueta) cambios.etiqueta = etiqueta;
  else cambios.etiqueta = null;   // permitir borrar la etiqueta dejando el campo vacío
  const { data: actualizado, error } = await supabase
    .from('dispositivos')
    .update(cambios)
    .eq('device_id', deviceId)
    .eq('usuario_id', req.user.id)
    .select('device_id, etiqueta');
  if (error || !actualizado || actualizado.length === 0) {
    return res.status(400).json({ error: 'No se pudo actualizar el equipo' });
  }
  try {
    await pusher.trigger('device-' + actualizado[0].device_id, 'config-actualizada', { monto: montoNum, tiempo: tiempoNum });
  } catch (e) {
    console.error('Error avisando al equipo:', e.message);
  }
  emitirLog(req.user.id, 'PANEL', 'Parámetros actualizados: $' + montoNum + ' / ' + tiempoNum + ' s' + (etiqueta ? ' · Etiqueta: ' + etiqueta : '') + '. Se pidió QR nuevo al equipo.', actualizado[0].device_id);
  res.json({ success: true, etiqueta: actualizado[0].etiqueta || null });
});
// ==========================================
// ESP32: CÓDIGO DE VINCULACIÓN DINÁMICO Y ESTADO
// ==========================================
app.post('/paneldecontrol/api/solicitar-codigo', async (req, res) => {
const deviceId = String(req.body.deviceId || '');
const device = await autenticarEquipo(deviceId, req.headers['x-device-secret']);
if (!device) return res.status(401).json({ error: 'Dispositivo no autorizado', code: 'NO_AUTORIZADO' });
if (device.usuario_id) {
return res.status(409).json({ error: 'El equipo ya está vinculado a una cuenta', code: 'YA_VINCULADO' });
}
if (!permitirIntento('codigo:' + deviceId, 10, 10 * 60 * 1000)) {
return res.status(429).json({ error: 'Demasiados pedidos de código', code: 'DEMASIADOS' });
}
const codigo = generarCodigo();
const { error } = await supabase
.from('dispositivos')
.update({
codigo_vinculacion_hash: sha256(canonico(codigo)),
codigo_expira: new Date(Date.now() + CODIGO_VIDA_MS).toISOString(),
codigo_intentos: 0
})
.eq('device_id', deviceId)
.is('usuario_id', null);
if (error) {
return res.status(500).json({ error: 'No se pudo generar el código' });
}
res.json({
success: true,
codigo: codigo,
expira_en: CODIGO_VIDA_MS / 1000,
url: BASE_URL + '/paneldecontrol?vincular=' + encodeURIComponent(deviceId) + '&codigo=' + encodeURIComponent(codigo)
});
});
app.post('/paneldecontrol/api/estado-equipo', async (req, res) => {
const device = await autenticarEquipo(String(req.body.deviceId || ''), req.headers['x-device-secret']);
if (!device) return res.status(401).json({ error: 'Dispositivo no autorizado', code: 'NO_AUTORIZADO' });
res.json({ success: true, vinculado: Boolean(device.usuario_id) });
});
// ==========================================
// ESP32: LATIDO + RECLAMO DE DESPACHO
// Cada ~15 s (y al instante cuando llega un aviso de pago) el equipo llama acá. El servidor:
//  - registra que está vivo,
//  - si el equipo dice que está fuera de servicio, cancela su QR abierto,
//  - le entrega (una sola vez, de forma atómica) el pago pendiente de despacho, si hay uno de menos de 2 min,
//  - le informa si su QR sigue siendo cobrable.
// ==========================================
app.post('/paneldecontrol/api/latido', async (req, res) => {
  try {
    const deviceId = String(req.body.deviceId || '');
    const device = await autenticarEquipo(deviceId, req.headers['x-device-secret']);
    if (!device) return res.status(401).json({ error: 'Dispositivo no autorizado', code: 'NO_AUTORIZADO' });
    if (!device.usuario_id) return res.json({ success: true, vinculado: false, despacho: null, qr_vigente: false });

    const fuera = req.body.fuera === true;
    registrarLatido(device, fuera);

    if (fuera && device.orden_abierta_id) {
      const ordenId = device.orden_abierta_id;
      supabase.from('dispositivos')
        .update({ orden_abierta_id: null, fuera_de_servicio: true })
        .eq('device_id', deviceId).eq('orden_abierta_id', ordenId)
        .then(function() { return cancelarOrdenAbierta(deviceId, device.usuario_id, ordenId, 'el equipo está fuera de servicio'); });
    } else if (fuera && !device.fuera_de_servicio) {
      supabase.from('dispositivos').update({ fuera_de_servicio: true }).eq('device_id', deviceId).then(function() {});
    }

    const despacho = await reclamarDespacho(device);
    if (despacho) {
      emitirLog(device.usuario_id, 'SERVER', 'El equipo reclamó el despacho de la orden ' + despacho.order_id + ': activa ' + despacho.tiempo + ' s', deviceId);
    }

    const vigente = !fuera && !!device.orden_abierta_id && !!device.orden_abierta_expira &&
      Date.parse(device.orden_abierta_expira) > Date.now() + 2 * 60 * 1000;
    res.json({ success: true, vinculado: true, despacho: despacho, qr_vigente: Boolean(vigente) });
  } catch (e) {
    console.error('[LATIDO]', e.message);
    res.status(500).json({ error: 'Error interno' });
  }
});

// ==========================================
// TAREAS PERIÓDICAS
// ==========================================
setInterval(vigilarEquipos, 20 * 1000);
setInterval(procesarReembolsos, 30 * 1000);
setInterval(function() {
  // Limpieza de memoria: estructuras que crecían indefinidamente
  const ahora = Date.now();
  Object.keys(feePorOrdenTs).forEach(function(k) {
    if (ahora - feePorOrdenTs[k] > 2 * 60 * 60 * 1000) { delete feePorOrden[k]; delete feePorOrdenTs[k]; }
  });
  intentos.forEach(function(lista, clave) {
    const vivos = lista.filter(function(t) { return ahora - t < 10 * 60 * 1000; });
    if (vivos.length) intentos.set(clave, vivos); else intentos.delete(clave);
  });
  if (pagosProcesados.size > 5000) pagosProcesados.clear();   // la base evita duplicados igual
}, 10 * 60 * 1000);
console.log('[BOOT] reembolso automático: ' + (AUTO_REFUND ? 'ACTIVADO' : 'desactivado (AUTO_REFUND=false)'));

// ==========================================
// INICIALIZACIÓN
// ==========================================
['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'MERCADO_PAGO_CLIENT_ID', 'MERCADO_PAGO_CLIENT_SECRET', 'PUSHER_APP_ID', 'PUSHER_KEY', 'PUSHER_SECRET', 'PUSHER_CLUSTER']
.forEach(v => { if (!process.env[v]) console.warn('[CONFIG] Falta la variable de entorno ' + v); });
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => console.log('[SERVER] Multi-tenant In-Store operativo en puerto ' + PORT));
