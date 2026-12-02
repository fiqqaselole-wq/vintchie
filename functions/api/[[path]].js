// Cloudflare Pages Functions — Handle semua route /api/*

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json',
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization, x-gate-token',
      'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS',
    },
  });
}

// ==========================================
// CRYPTO HELPERS (Web Crypto API Native)
// ==========================================
function bytesToHex(bytes) {
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
  }
  return bytes;
}

function b64UrlEncodeBytes(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlEncodeStr(str) {
  return b64UrlEncodeBytes(new TextEncoder().encode(str));
}

function b64UrlDecodeBytes(str) {
  const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + pad;
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function signJwt(payload, secret, expiresInSeconds) {
  const header = b64UrlEncodeStr(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const exp = Math.floor(Date.now() / 1000) + expiresInSeconds;
  const body = b64UrlEncodeStr(JSON.stringify({ ...payload, exp }));
  const data = `${header}.${body}`;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return `${data}.${b64UrlEncodeBytes(new Uint8Array(sig))}`;
}

async function verifyJwt(token, secret) {
  const parts = (token || '').split('.');
  if (parts.length !== 3) throw new Error('Invalid token');
  const [header, body, sig] = parts;

  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['verify']
  );
  const ok = await crypto.subtle.verify(
    'HMAC',
    key,
    b64UrlDecodeBytes(sig),
    new TextEncoder().encode(`${header}.${body}`)
  );
  if (!ok) throw new Error('Invalid signature');

  const payload = JSON.parse(new TextDecoder().decode(b64UrlDecodeBytes(body)));
  if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
    throw new Error('Expired');
  }
  return payload;
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' },
    key,
    256
  );
  return `pbkdf2$100000$${bytesToHex(salt)}$${bytesToHex(new Uint8Array(bits))}`;
}

async function verifyPassword(password, stored) {
  const parts = (stored || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = parseInt(parts[1], 10);
  const salt = hexToBytes(parts[2]);
  const expectedHex = parts[3];

  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    key,
    256
  );
  return bytesToHex(new Uint8Array(bits)) === expectedHex;
}

// ==========================================
// FIREBASE REALTIME DB HELPER
// ==========================================
async function rtdb(env, nodePath, method = 'GET', body = null) {
  const baseUrl = (env.FIREBASE_DATABASE_URL || '').replace(/\/+$/, '');
  const secret = env.FIREBASE_DATABASE_SECRET || '';
  if (!baseUrl || !secret) {
    throw new Error('FIREBASE_DATABASE_URL atau FIREBASE_DATABASE_SECRET belum diatur di Cloudflare Environment Variables!');
  }

  const url = `${baseUrl}/${nodePath}.json?auth=${encodeURIComponent(secret)}`;
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body !== null ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `Firebase RTDB Error (${res.status})`);
  }
  return data;
}

function toArraySorted(obj) {
  if (!obj || typeof obj !== 'object') return [];
  return Object.entries(obj)
    .map(([id, val]) => ({ id, ...val }))
    .sort((a, b) => new Date(b.createdAt || 0) - new Date(a.createdAt || 0));
}

async function writeLog(env, action, detail, actor = 'System', type = 'info') {
  try {
    await rtdb(env, 'activity_logs', 'POST', {
      action,
      detail,
      actor,
      type,
      createdAt: new Date().toISOString(),
    });
  } catch (_) {}
}

function generateRandomKey(prefix = 'KEY') {
  const hex = bytesToHex(crypto.getRandomValues(new Uint8Array(6))).toUpperCase();
  const cleanPrefix = (prefix || 'KEY').replace(/[^A-Z0-9]/gi, '').toUpperCase() || 'KEY';
  return `${cleanPrefix}-${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}`;
}

function calculateExpiryDate(durationType, customDate) {
  const now = new Date();
  switch (durationType) {
    case '1d': return new Date(now.getTime() + 1 * 24 * 60 * 60 * 1000).toISOString();
    case '7d': return new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();
    case '30d': return new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
    case '90d': return new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString();
    case '365d': return new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000).toISOString();
    case 'lifetime': return null;
    case 'custom': {
      if (!customDate) return null;
      const parsed = new Date(customDate);
      return isNaN(parsed.getTime()) ? null : parsed.toISOString();
    }
    default: return new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
  }
}

async function checkGate(request, env, body) {
  const gateToken = request.headers.get('x-gate-token') || body?.gateToken;
  if (!gateToken) throw new Error('Verifikasi Cloudflare Turnstile diperlukan!');
  const decoded = await verifyJwt(gateToken, env.JWT_SECRET || 'fallback-secret');
  if (!decoded.cfVerified) throw new Error('Token Turnstile tidak valid.');
  return decoded;
}

async function checkAdmin(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) throw new Error('UNAUTHORIZED');
  return await verifyJwt(auth.slice(7), env.JWT_SECRET || 'fallback-secret');
}

// ==========================================
// MAIN ROUTER
// ==========================================
export async function onRequest(context) {
  const { request, env, params } = context;

  if (request.method === 'OPTIONS') {
    return json({ ok: true });
  }

  const method = request.method;
  const segments = params.path || [];
  const route = '/' + segments.join('/');
  const jwtSecret = env.JWT_SECRET || 'fallback-secret';

  let body = {};
  if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
    try {
      body = await request.json();
    } catch {
      body = {};
    }
  }

  try {
    // 1. PUBLIC CONFIG
    if (method === 'GET' && route === '/public-config') {
      return json({
        turnstileSiteKey: env.TURNSTILE_SITE_KEY || '1x00000000000000000000AA',
        firebaseConfig: {
          apiKey: env.FIREBASE_API_KEY || '',
          authDomain: env.FIREBASE_AUTH_DOMAIN || '',
          projectId: env.FIREBASE_PROJECT_ID || '',
          databaseURL: env.FIREBASE_DATABASE_URL || '',
        },
      });
    }

    // 2. VERIFY TURNSTILE
    if (method === 'POST' && route === '/verify-turnstile') {
      const token = body.token;
      if (!token) return json({ success: false, message: 'Token Turnstile kosong.' }, 400);

      const secret = env.TURNSTILE_SECRET_KEY || '0x4AAAAAAGZIht6dN8dmjflfmxTQpccfvk0';
      const formData = new URLSearchParams();
      formData.append('secret', secret);
      formData.append('response', token);

      const cfRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        body: formData,
      });
      const cfData = await cfRes.json();

      if (!cfData.success) {
        return json({ success: false, message: 'Verifikasi Cloudflare gagal.', codes: cfData['error-codes'] || [] }, 403);
      }

      const gateToken = await signJwt({ cfVerified: true, ts: Date.now() }, jwtSecret, 7200);
      return json({ success: true, gateToken });
    }

    // 3. LOGIN
    if (method === 'POST' && route === '/auth/login') {
      try {
        await checkGate(request, env, body);
      } catch (err) {
        return json({ success: false, message: err.message }, 403);
      }

      const { username, password } = body;
      if (!username || !password) {
        return json({ success: false, message: 'Username dan password wajib diisi.' }, 400);
      }

      const admins = toArraySorted(await rtdb(env, 'admins'));
      const adminData = admins.find((a) => a.username === username.trim());
      if (!adminData) {
        await writeLog(env, 'LOGIN_FAILED', `Percobaan login gagal untuk username: ${username}`, username, 'warning');
        return json({ success: false, message: 'Username atau password salah!' }, 401);
      }

      const isMatch = await verifyPassword(password, adminData.password);
      if (!isMatch) {
        await writeLog(env, 'LOGIN_FAILED', `Password salah untuk admin: ${username}`, username, 'warning');
        return json({ success: false, message: 'Username atau password salah!' }, 401);
      }

      const now = new Date().toISOString();
      await rtdb(env, `admins/${adminData.id}`, 'PATCH', { lastLogin: now });

      const authToken = await signJwt(
        {
          id: adminData.id,
          username: adminData.username,
          displayName: adminData.displayName || adminData.username,
          role: adminData.role || 'Administrator',
        },
        jwtSecret,
        43200
      );

      await writeLog(env, 'ADMIN_LOGIN', `Admin "${adminData.username}" berhasil login ke panel.`, adminData.username, 'success');

      return json({
        success: true,
        authToken,
        profile: {
          id: adminData.id,
          username: adminData.username,
          displayName: adminData.displayName || adminData.username,
          role: adminData.role || 'Administrator',
          createdAt: adminData.createdAt,
          lastLogin: now,
        },
      });
    }

    // 4. CLIENT VERIFY API (TANPA AUTH ADMIN)
    if (method === 'POST' && route === '/client/verify') {
      const { licenseKey, username, password, hwid } = body;
      if (!hwid || !hwid.trim()) return json({ valid: false, message: 'HWID perangkat wajib dikirim.' }, 400);

      const cleanHwid = hwid.trim();
      const bl = toArraySorted(await rtdb(env, 'blacklist_hwid'));
      const blocked = bl.find((b) => b.hwid === cleanHwid);
      if (blocked) {
        await writeLog(env, 'CLIENT_BLOCKED', `HWID terblacklist mencoba akses: ${cleanHwid}`, 'ClientAPI', 'danger');
        return json({ valid: false, code: 'HWID_BLACKLISTED', message: `Perangkat diblokir: ${blocked.reason}` }, 403);
      }

      const keys = toArraySorted(await rtdb(env, 'keys'));
      let keyData = null;
      if (licenseKey && licenseKey.trim()) {
        keyData = keys.find((k) => k.licenseKey === licenseKey.trim());
      } else if (username && password) {
        keyData = keys.find((k) => k.username === username.trim() && k.password === password);
      }

      if (!keyData) return json({ valid: false, code: 'INVALID_CREDENTIALS', message: 'Key atau Username/Password tidak valid.' }, 404);
      if (keyData.banned) return json({ valid: false, code: 'KEY_BANNED', message: 'Lisensi ini telah di-BAN oleh Admin.' }, 403);
      if (keyData.expiresAt && new Date(keyData.expiresAt) < new Date()) {
        return json({ valid: false, code: 'KEY_EXPIRED', message: 'Masa aktif lisensi telah habis (Expired).' }, 403);
      }

      const hwids = Array.isArray(keyData.hwids) ? [...keyData.hwids] : [];
      if (!hwids.includes(cleanHwid)) {
        if (keyData.maxDevices > 0 && hwids.length >= keyData.maxDevices) {
          await writeLog(env, 'MAX_DEVICE', `Key ${keyData.licenseKey} ditolak (Max device ${keyData.maxDevices} penuh) oleh HWID ${cleanHwid}`, 'ClientAPI', 'warning');
          return json({
            valid: false,
            code: 'MAX_DEVICE_REACHED',
            message: `Batas maksimal perangkat (${keyData.maxDevices}) sudah penuh. Hubungi admin untuk reset HWID.`,
          }, 403);
        }
        hwids.push(cleanHwid);
      }

      await rtdb(env, `keys/${keyData.id}`, 'PATCH', { hwids, lastUsedAt: new Date().toISOString() });
      await writeLog(env, 'CLIENT_VERIFY', `Verifikasi sukses untuk ${keyData.licenseKey} (HWID: ${cleanHwid})`, 'ClientAPI', 'success');

      return json({
        valid: true,
        message: 'Lisensi valid!',
        licenseKey: keyData.licenseKey,
        mode: keyData.mode,
        expiresAt: keyData.expiresAt || 'Lifetime',
        usedDevices: hwids.length,
        maxDevices: keyData.maxDevices === 0 ? 'Unlimited' : keyData.maxDevices,
      });
    }

    // ==========================================
    // PROTECTED ADMIN ROUTES
    // ==========================================
    let adminUser;
    try {
      adminUser = await checkAdmin(request, env);
    } catch {
      return json({ success: false, message: 'Sesi login tidak valid atau telah berakhir.' }, 401);
    }

    if (method === 'GET' && route === '/auth/verify-session') {
      const data = await rtdb(env, `admins/${adminUser.id}`);
      if (!data) return json({ success: false, message: 'Akun admin tidak ditemukan lagi.' }, 401);
      return json({
        success: true,
        profile: {
          id: adminUser.id,
          username: data.username,
          displayName: data.displayName || data.username,
          role: data.role || 'Administrator',
          createdAt: data.createdAt,
          lastLogin: data.lastLogin,
        },
      });
    }

    if (method === 'POST' && route === '/auth/change-password') {
      const { oldPassword, newPassword } = body;
      if (!oldPassword || !newPassword || newPassword.length < 6) {
        return json({ success: false, message: 'Password baru minimal 6 karakter.' }, 400);
      }
      const data = await rtdb(env, `admins/${adminUser.id}`);
      if (!data) return json({ success: false, message: 'Akun tidak ditemukan.' }, 404);
      const match = await verifyPassword(oldPassword, data.password);
      if (!match) return json({ success: false, message: 'Password lama salah!' }, 400);

      const hashedPassword = await hashPassword(newPassword);
      await rtdb(env, `admins/${adminUser.id}`, 'PATCH', { password: hashedPassword });
      await writeLog(env, 'CHANGE_PASSWORD', `Admin "${adminUser.username}" mengubah password akun.`, adminUser.username, 'info');
      return json({ success: true, message: 'Password berhasil diperbarui!' });
    }

    // KEYS
    if (method === 'GET' && route === '/keys') {
      const keys = toArraySorted(await rtdb(env, 'keys'));
      return json({ success: true, keys });
    }

    if (method === 'POST' && route === '/keys') {
      const { mode, customKey, prefix, username, password, hwid, maxDevices, durationType, customDate, note, quantity } = body;
      const existingKeys = toArraySorted(await rtdb(env, 'keys'));
      const qty = mode === 'user_pass' ? 1 : Math.min(Math.max(parseInt(quantity) || 1, 1), 25);
      const maxDev = parseInt(maxDevices) >= 0 ? parseInt(maxDevices) : 1;
      const expiresAt = calculateExpiryDate(durationType, customDate);
      const createdKeys = [];

      if (mode === 'user_pass') {
        if (!username || !password) return json({ success: false, message: 'Username dan Password wajib diisi.' }, 400);
        if (existingKeys.some((k) => k.username === username.trim())) {
          return json({ success: false, message: `Username "${username}" sudah digunakan!` }, 400);
        }
      }

      const initialHwids = hwid && hwid.trim() ? [hwid.trim()] : [];
      if (initialHwids.length > 0) {
        const bl = toArraySorted(await rtdb(env, 'blacklist_hwid'));
        if (bl.some((b) => b.hwid === initialHwids[0])) {
          return json({ success: false, message: `HWID "${initialHwids[0]}" sedang masuk daftar Blacklist!` }, 400);
        }
      }

      for (let i = 0; i < qty; i++) {
        let finalKey = customKey && qty === 1 && customKey.trim()
          ? customKey.trim()
          : generateRandomKey(prefix || 'KEY');

        if (existingKeys.some((k) => k.licenseKey === finalKey) || createdKeys.some((k) => k.licenseKey === finalKey)) {
          if (customKey && qty === 1) return json({ success: false, message: `License Key "${finalKey}" sudah ada!` }, 400);
          finalKey = generateRandomKey(prefix || 'KEY');
        }

        const payload = {
          mode: mode === 'user_pass' ? 'user_pass' : 'key_only',
          licenseKey: finalKey,
          username: mode === 'user_pass' ? username.trim() : null,
          password: mode === 'user_pass' ? password.trim() : null,
          hwids: [...initialHwids],
          maxDevices: maxDev,
          expiresAt,
          banned: false,
          note: (note || '').trim(),
          createdBy: adminUser.username,
          createdAt: new Date().toISOString(),
          lastUsedAt: null,
        };

        const pushed = await rtdb(env, 'keys', 'POST', payload);
        createdKeys.push({ id: pushed.name, ...payload });
      }

      const logMsg = mode === 'user_pass'
        ? `Membuat User & Password "${username}" (Key: ${createdKeys[0].licenseKey})`
        : `Membuat ${createdKeys.length} License Key baru (${createdKeys[0].licenseKey}${createdKeys.length > 1 ? ', ...' : ''})`;
      await writeLog(env, 'GENERATE_KEY', logMsg, adminUser.username, 'success');
      return json({ success: true, keys: createdKeys, message: `${createdKeys.length} key berhasil dibuat!` });
    }

    if (method === 'PUT' && segments[0] === 'keys' && segments.length === 2) {
      const id = segments[1];
      const current = await rtdb(env, `keys/${id}`);
      if (!current) return json({ success: false, message: 'Key tidak ditemukan.' }, 404);

      const { licenseKey, username, password, maxDevices, expiresAt, addDays, hwidInput, note } = body;
      const updates = {};

      if (licenseKey && licenseKey.trim() && licenseKey.trim() !== current.licenseKey) {
        const allKeys = toArraySorted(await rtdb(env, 'keys'));
        if (allKeys.some((k) => k.id !== id && k.licenseKey === licenseKey.trim())) {
          return json({ success: false, message: 'License Key baru sudah digunakan.' }, 400);
        }
        updates.licenseKey = licenseKey.trim();
      }
      if (current.mode === 'user_pass') {
        if (username !== undefined && username.trim()) updates.username = username.trim();
        if (password !== undefined && password.trim()) updates.password = password.trim();
      }
      if (maxDevices !== undefined) {
        const parsedMax = parseInt(maxDevices);
        if (!isNaN(parsedMax) && parsedMax >= 0) updates.maxDevices = parsedMax;
      }
      if (addDays && parseInt(addDays) !== 0) {
        const baseTime = current.expiresAt && new Date(current.expiresAt) > new Date()
          ? new Date(current.expiresAt).getTime()
          : Date.now();
        updates.expiresAt = new Date(baseTime + parseInt(addDays) * 24 * 60 * 60 * 1000).toISOString();
      } else if (expiresAt !== undefined) {
        updates.expiresAt = expiresAt === 'lifetime' || expiresAt === null || expiresAt === ''
          ? null
          : new Date(expiresAt).toISOString();
      }
      if (hwidInput !== undefined) updates.hwids = hwidInput.split(',').map((s) => s.trim()).filter(Boolean);
      if (note !== undefined) updates.note = note.trim();

      await rtdb(env, `keys/${id}`, 'PATCH', updates);
      await writeLog(env, 'EDIT_KEY', `Mengedit key ${updates.licenseKey || current.licenseKey}`, adminUser.username, 'info');
      return json({ success: true, message: 'Key berhasil diperbarui!' });
    }

    if (method === 'POST' && segments[0] === 'keys' && segments.length === 3 && segments[2] === 'reset-hwid') {
      const id = segments[1];
      const current = await rtdb(env, `keys/${id}`);
      if (!current) return json({ success: false, message: 'Key tidak ditemukan.' }, 404);
      await rtdb(env, `keys/${id}`, 'PATCH', { hwids: [] });
      await writeLog(env, 'RESET_HWID', `Reset HWID untuk key ${current.licenseKey}`, adminUser.username, 'info');
      return json({ success: true, message: 'HWID berhasil di-reset.' });
    }

    if (method === 'POST' && segments[0] === 'keys' && segments.length === 3 && segments[2] === 'toggle-ban') {
      const id = segments[1];
      const current = await rtdb(env, `keys/${id}`);
      if (!current) return json({ success: false, message: 'Key tidak ditemukan.' }, 404);
      const newStatus = !current.banned;
      await rtdb(env, `keys/${id}`, 'PATCH', { banned: newStatus });
      await writeLog(
        env,
        newStatus ? 'BAN_KEY' : 'UNBAN_KEY',
        `${newStatus ? 'Mem-ban' : 'Membuka ban'} key ${current.licenseKey}`,
        adminUser.username,
        newStatus ? 'warning' : 'success'
      );
      return json({ success: true, banned: newStatus, message: newStatus ? 'Key telah di-BAN!' : 'Status BAN dibuka!' });
    }

    if (method === 'DELETE' && segments[0] === 'keys' && segments.length === 2) {
      const id = segments[1];
      const current = await rtdb(env, `keys/${id}`);
      if (!current) return json({ success: false, message: 'Key tidak ditemukan.' }, 404);
      await rtdb(env, `keys/${id}`, 'DELETE');
      await writeLog(env, 'DELETE_KEY', `Menghapus key ${current.licenseKey}`, adminUser.username, 'danger');
      return json({ success: true, message: 'Key berhasil dihapus.' });
    }

    if (method === 'DELETE' && route === '/keys') {
      const existing = toArraySorted(await rtdb(env, 'keys'));
      await rtdb(env, 'keys', 'DELETE');
      await writeLog(env, 'DELETE_ALL_KEYS', `Menghapus SEMUA (${existing.length}) keys dari database!`, adminUser.username, 'danger');
      return json({ success: true, message: `Semua (${existing.length}) keys berhasil dihapus.` });
    }

    // BLACKLIST
    if (method === 'GET' && route === '/blacklist') {
      const list = toArraySorted(await rtdb(env, 'blacklist_hwid'));
      return json({ success: true, list });
    }

    if (method === 'POST' && route === '/blacklist') {
      const { hwid, reason } = body;
      if (!hwid || !hwid.trim()) return json({ success: false, message: 'HWID wajib diisi.' }, 400);

      const cleanHwid = hwid.trim();
      const list = toArraySorted(await rtdb(env, 'blacklist_hwid'));
      if (list.some((b) => b.hwid === cleanHwid)) return json({ success: false, message: 'HWID sudah ada di Blacklist.' }, 400);

      const payload = {
        hwid: cleanHwid,
        reason: (reason || 'Melanggar ketentuan').trim(),
        addedBy: adminUser.username,
        createdAt: new Date().toISOString(),
      };
      const pushed = await rtdb(env, 'blacklist_hwid', 'POST', payload);
      await writeLog(env, 'BLACKLIST_HWID', `Memblokir HWID: ${cleanHwid} (${payload.reason})`, adminUser.username, 'danger');
      return json({ success: true, item: { id: pushed.name, ...payload }, message: 'HWID berhasil diblokir!' });
    }

    if (method === 'DELETE' && segments[0] === 'blacklist' && segments.length === 2) {
      const id = segments[1];
      const current = await rtdb(env, `blacklist_hwid/${id}`);
      if (!current) return json({ success: false, message: 'Data tidak ditemukan.' }, 404);
      await rtdb(env, `blacklist_hwid/${id}`, 'DELETE');
      await writeLog(env, 'UNBLACKLIST_HWID', `Menghapus HWID ${current.hwid} dari Blacklist`, adminUser.username, 'info');
      return json({ success: true, message: 'HWID dihapus dari Blacklist.' });
    }

    // LOGS
    if (method === 'GET' && route === '/logs') {
      const logs = toArraySorted(await rtdb(env, 'activity_logs')).slice(0, 150);
      return json({ success: true, logs });
    }

    if (method === 'DELETE' && route === '/logs') {
      await rtdb(env, 'activity_logs', 'DELETE');
      await writeLog(env, 'CLEAR_LOGS', `Membersihkan seluruh riwayat activity logs.`, adminUser.username, 'warning');
      return json({ success: true, message: 'Activity logs berhasil dibersihkan.' });
    }

    return json({ success: false, message: 'Endpoint API tidak ditemukan.' }, 404);
  } catch (err) {
    return json({ success: false, message: err.message || 'Server error.' }, 500);
  }
}
