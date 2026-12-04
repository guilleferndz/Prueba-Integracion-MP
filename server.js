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

const BUILD = '2026-12-02-comisiones-v3';
const feePorOrden = {};   // orden -> comisión de servicio pedida al crear el QR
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
app.post('/paneldecontrol/api/crear-qr', async (req, res) => {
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
    if (feeAplicada && mpData.id) feePorOrden[mpData.id] = feeNum;
res.json({
      success: true,
      qr_data: mpData.type_response.qr_data,
      monto: Number(device.monto),
      tiempo: Number(device.tiempo || TIEMPO_POR_DEFECTO)
    });
} catch (error) {
console.error(error);
res.status(500).json({ success: false, error: error.message });
}
});
// ==========================================
// WEBHOOK DE MERCADO PAGO (ORDERS IN-STORE)
// ==========================================
const pagosProcesados = new Set();
const dormir = function(ms) { return new Promise(function(r) { setTimeout(r, ms); }); };
app.post('/api/webhook', async (req, res) => {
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
    if (pagosProcesados.has(String(orderId))) return;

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
      .select('device_id, usuario_id, tiempo')
      .eq('device_id', deviceId)
      .single();

    if (!device) { console.error('[WEBHOOK] equipo no encontrado: ' + deviceId); return; }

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
    const rechazado = orderInfo.status === 'failed' || orderInfo.status === 'canceled';
    const detalle = orderInfo.status_detail || '-';

    if (aprobado || rechazado) {
      // Evitar procesar dos veces la misma orden (también tras reinicios del servidor)
      const { error: insErr } = await supabase.from('pagos_procesados').insert({
        order_id: String(orderId),
        device_id: deviceId,
        estado: orderInfo.status,
        monto_bruto: montoBruto,
        monto_neto: montoNeto,
        comision_servicio: comisionServicioMonto
      });
      if (insErr && insErr.code === '23505') {
        console.log('[WEBHOOK] orden ' + orderId + ' ya procesada, se ignora');
        pagosProcesados.add(String(orderId));
        return;
      }
      if (insErr) console.error('[WEBHOOK] no se pudo registrar en pagos_procesados:', insErr.message);
      pagosProcesados.add(String(orderId));

      // Enviar métricas financieras en tiempo real al panel del usuario
      await pusher.trigger('private-user-' + device.usuario_id, 'metrica-pago', {
        device_id: deviceId,
        aprobado: aprobado,
        monto_bruto: montoBruto,
        monto_neto: montoNeto,
        porcentaje_comision: porcentajeComision,
        estado: orderInfo.status
      });
    }

    emitirLog(
      device.usuario_id,
      'MP_WEBHOOK',
      'Orden ' + orderId + ' - Estado: ' + orderInfo.status + ' (' + detalle + ') [' + (action || 'sin acción') + '] fee en orden: ' + (orderInfo.marketplace_fee != null ? orderInfo.marketplace_fee : 'ausente') + (aprobado ? (' | Bruto: $' + montoBruto + ' | Neto: $' + montoNeto + ' | Comisión servicio: ' + porcentajeComision + '%') : ''),
      deviceId
    );

    if (aprobado) {
      // No activar la salida por pagos viejos (p. ej. notificaciones reenviadas por Mercado Pago)
      const fechaOrden = Date.parse(orderInfo.last_updated_date || orderInfo.created_date || '');
      const edadMin = Number.isFinite(fechaOrden) ? (Date.now() - fechaOrden) / 60000 : 0;
      if (edadMin > 10) {
        emitirLog(device.usuario_id, 'SERVER', 'Pago aprobado de hace ' + Math.round(edadMin) + ' min (orden ' + orderInfo.id + '): contabilizado, pero NO se activa la salida.', deviceId);
      } else {
        const tiempoActivacion = device.tiempo || 5;
        await pusher.trigger('device-' + deviceId, 'pago-aprobado', {
          status: 'approved',
          amount: montoBruto,
          tiempo: tiempoActivacion
        });
        emitirLog(device.usuario_id, 'SERVER', 'Activación de ' + tiempoActivacion + 's enviada a ' + deviceId, deviceId);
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
    .select('device_id, usuario_id, monto, tiempo, ubicacion_direccion, vinculado_en, mp_pos_id, comision_servicio')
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
    .select('estado,monto_bruto,monto_neto,comision_servicio,created_at')
    .eq('device_id', deviceId).order('created_at', { ascending: true });
  if (reset && reset.reiniciado_en) query = query.gt('created_at', reset.reiniciado_en);
  const { data: pagos, error } = await query;
  if (error) return res.status(500).json({ error: 'No se pudieron consultar los pagos: ' + error.message });
  const rows = pagos || [];
  const aprobados = rows.filter(p => p.estado === 'processed');
  const rechazados = rows.filter(p => p.estado === 'failed' || p.estado === 'canceled');
  const netIncome = aprobados.reduce((sum, p) => sum + Number(p.monto_neto || 0), 0);
  const porcentajes = aprobados.map(p => Number(p.monto_bruto || 0) > 0
    ? Number(((Number(p.comision_servicio || 0) / Number(p.monto_bruto)) * 100).toFixed(2)) : 0);
  const feeSum = porcentajes.reduce((sum, n) => sum + n, 0);
  res.json({ metricas: {
    totalOps: rows.length, netIncome: Number(netIncome.toFixed(2)),
    approved: aprobados.length, rejected: rechazados.length,
    lastFeePercent: porcentajes.length ? porcentajes[porcentajes.length - 1] : 0,
    avgFeePercent: porcentajes.length ? Number((feeSum / porcentajes.length).toFixed(2)) : 0,
    feeSum: Number(feeSum.toFixed(2))
  }});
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
.select('device_id, monto, tiempo, ubicacion_direccion, external_pos_id')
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
const { data: actualizado, error } = await supabase
.from('dispositivos')
.update({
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
emitirLog(req.user.id, 'PANEL', 'Equipo ' + deviceId + ' desvinculado de tu cuenta');
res.json({ success: true });
});
app.post('/paneldecontrol/api/configurar-parametros', requireAuth, async (req, res) => {
const { deviceId, monto, tiempo } = req.body;
const montoNum = Number(monto);
const tiempoNum = Number(tiempo);
if (!Number.isFinite(montoNum) || montoNum <= 0 || !Number.isFinite(tiempoNum) || tiempoNum <= 0) {
return res.status(400).json({ error: 'Monto y tiempo deben ser números mayores a 0' });
}
const { data: usuario } = await supabase
.from('usuarios').select('mp_access_token').eq('id', req.user.id).maybeSingle();
if (!usuario || !usuario.mp_access_token) {
return res.status(403).json({ error: 'Primero vinculá tu cuenta de Mercado Pago' });
}
const { data: actualizado, error } = await supabase
.from('dispositivos')
.update({ monto: montoNum, tiempo: tiempoNum })
.eq('device_id', deviceId)
.eq('usuario_id', req.user.id)
.select('device_id');
if (error || !actualizado || actualizado.length === 0) {
return res.status(400).json({ error: 'No se pudo actualizar el equipo' });
}
// Avisar al equipo para que pida un QR nuevo con el monto actualizado
try {
await pusher.trigger('device-' + actualizado[0].device_id, 'config-actualizada', { monto: montoNum, tiempo: tiempoNum });
} catch (e) {
console.error('Error avisando al equipo:', e.message);
}
emitirLog(req.user.id, 'PANEL', 'Parámetros actualizados: $' + montoNum + ' / ' + tiempoNum + ' s. Se pidió QR nuevo al equipo.', actualizado[0].device_id);
res.json({ success: true });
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
// INICIALIZACIÓN
// ==========================================
['SUPABASE_URL', 'SUPABASE_SERVICE_ROLE_KEY', 'MERCADO_PAGO_CLIENT_ID', 'MERCADO_PAGO_CLIENT_SECRET', 'PUSHER_APP_ID', 'PUSHER_KEY', 'PUSHER_SECRET', 'PUSHER_CLUSTER']
.forEach(v => { if (!process.env[v]) console.warn('[CONFIG] Falta la variable de entorno ' + v); });
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => console.log('[SERVER] Multi-tenant In-Store operativo en puerto ' + PORT));
