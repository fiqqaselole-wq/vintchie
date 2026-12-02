const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback-dev-secret-change-in-env';
const ROOT_DIR = path.join(__dirname, '..');

const DB_URL = (process.env.FIREBASE_DATABASE_URL || '').replace(/\/+$/, '');
const DB_SECRET = process.env.FIREBASE_DATABASE_SECRET || '';

if (!DB_URL || !DB_SECRET) {
  console.error('❌ FATAL: FIREBASE_DATABASE_URL dan FIREBASE_DATABASE_SECRET di backend/.env belum diisi!');
  process.exit(1);
}

app.use(cors());
app.use(express.json());

// Hanya folder css & js yang boleh diakses browser (folder backend/.env tetap aman!)
app.use('/css', express.static(path.join(ROOT_DIR, 'css')));
app.use('/js', express.static(path.join(ROOT_DIR, 'js')));

// Helper: Request ke Firebase Realtime Database menggunakan Database Secret
async function rtdb(nodePath, method = 'GET', body = null) {
  const url = `${DB_URL}/${nodePath}.json?auth=${encodeURIComponent(DB_SECRET)}`;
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

async function writeLog(action, detail, actor = 'System', type = 'info') {
  try {
    await rtdb('activity_logs', 'POST', {
      action,
      detail,
      actor,
      type,
      createdAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error('Gagal menulis log:', err.message);
  }
}

function generateRandomKey(prefix = 'KEY') {
  const seg = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  const cleanPrefix = (prefix || 'KEY').replace(/[^A-Z0-9]/gi, '').toUpperCase() || 'KEY';
  return `${cleanPrefix}-${seg()}-${seg()}-${seg()}`;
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

function requireTurnstileGate(req, res, next) {
  const gateToken = req.headers['x-gate-token'] || req.body.gateToken;
  if (!gateToken) {
    return res.status(403).json({ success: false, message: 'Verifikasi Cloudflare Turnstile diperlukan!' });
  }
  try {
    const decoded = jwt.verify(gateToken, JWT_SECRET);
    if (!decoded.cfVerified) return res.status(403).json({ success: false, message: 'Token Turnstile tidak valid.' });
    next();
  } catch {
    return res.status(403).json({ success: false, message: 'Sesi Turnstile kedaluwarsa, silakan verifikasi ulang.' });
  }
}

function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Akses ditolak. Silakan login terlebih dahulu.' });
  }
  try {
    req.admin = jwt.verify(authHeader.split(' ')[1], JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ success: false, message: 'Sesi login tidak valid atau telah berakhir.' });
  }
}

// ==========================================
// 1. PUBLIC CONFIG & CLOUDFLARE TURNSTILE
// ==========================================
app.get('/api/public-config', (req, res) => {
  res.json({
    turnstileSiteKey: process.env.TURNSTILE_SITE_KEY || '1x00000000000000000000AA',
    firebaseConfig: {
      apiKey: process.env.FIREBASE_API_KEY || '',
      authDomain: process.env.FIREBASE_AUTH_DOMAIN || '',
      projectId: process.env.FIREBASE_PROJECT_ID || '',
      databaseURL: DB_URL,
    },
  });
});

app.post('/api/verify-turnstile', async (req, res) => {
  const { token } = req.body;
  if (!token) return res.status(400).json({ success: false, message: 'Token Turnstile kosong.' });

  try {
    const secret = process.env.TURNSTILE_SECRET_KEY || '1x0000000000000000000000000000000AA';
    const formData = new URLSearchParams();
    formData.append('secret', secret);
    formData.append('response', token);

    const cfRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: formData,
    });
    const cfData = await cfRes.json();

    if (!cfData.success) {
      return res.status(403).json({ success: false, message: 'Verifikasi Cloudflare gagal.', codes: cfData['error-codes'] || [] });
    }

    const gateToken = jwt.sign({ cfVerified: true, ts: Date.now() }, JWT_SECRET, { expiresIn: '2h' });
    res.json({ success: true, gateToken });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal menghubungi server Cloudflare.' });
  }
});

// ==========================================
// 2. AUTHENTICATION
// ==========================================
app.post('/api/auth/login', requireTurnstileGate, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Username dan password wajib diisi.' });
  }

  try {
    const admins = toArraySorted(await rtdb('admins'));
    const adminData = admins.find((a) => a.username === username.trim());

    if (!adminData) {
      await writeLog('LOGIN_FAILED', `Percobaan login gagal untuk username: ${username}`, username, 'warning');
      return res.status(401).json({ success: false, message: 'Username atau password salah!' });
    }

    const isMatch = await bcrypt.compare(password, adminData.password);
    if (!isMatch) {
      await writeLog('LOGIN_FAILED', `Password salah untuk admin: ${username}`, username, 'warning');
      return res.status(401).json({ success: false, message: 'Username atau password salah!' });
    }

    const now = new Date().toISOString();
    await rtdb(`admins/${adminData.id}`, 'PATCH', { lastLogin: now });

    const authToken = jwt.sign(
      {
        id: adminData.id,
        username: adminData.username,
        displayName: adminData.displayName || adminData.username,
        role: adminData.role || 'Administrator',
      },
      JWT_SECRET,
      { expiresIn: '12h' }
    );

    await writeLog('ADMIN_LOGIN', `Admin "${adminData.username}" berhasil login ke panel.`, adminData.username, 'success');

    res.json({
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
  } catch (err) {
    console.error('Login Error:', err);
    res.status(500).json({ success: false, message: 'Terjadi kesalahan server saat login.' });
  }
});

app.get('/api/auth/verify-session', requireAdminAuth, async (req, res) => {
  try {
    const data = await rtdb(`admins/${req.admin.id}`);
    if (!data) return res.status(401).json({ success: false, message: 'Akun admin tidak ditemukan lagi.' });

    res.json({
      success: true,
      profile: {
        id: req.admin.id,
        username: data.username,
        displayName: data.displayName || data.username,
        role: data.role || 'Administrator',
        createdAt: data.createdAt,
        lastLogin: data.lastLogin,
      },
    });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal memverifikasi sesi.' });
  }
});

app.post('/api/auth/change-password', requireAdminAuth, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword || newPassword.length < 6) {
    return res.status(400).json({ success: false, message: 'Password baru minimal 6 karakter.' });
  }

  try {
    const data = await rtdb(`admins/${req.admin.id}`);
    if (!data) return res.status(404).json({ success: false, message: 'Akun tidak ditemukan.' });

    const match = await bcrypt.compare(oldPassword, data.password);
    if (!match) return res.status(400).json({ success: false, message: 'Password lama salah!' });

    const hashedPassword = await bcrypt.hash(newPassword, 12);
    await rtdb(`admins/${req.admin.id}`, 'PATCH', { password: hashedPassword });
    await writeLog('CHANGE_PASSWORD', `Admin "${req.admin.username}" mengubah password akun.`, req.admin.username, 'info');

    res.json({ success: true, message: 'Password berhasil diperbarui!' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal mengubah password.' });
  }
});

// ==========================================
// 3. KEY GENERATOR & MANAGEMENT
// ==========================================
app.get('/api/keys', requireAdminAuth, async (req, res) => {
  try {
    const keys = toArraySorted(await rtdb('keys'));
    res.json({ success: true, keys });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal mengambil data keys.' });
  }
});

app.post('/api/keys', requireAdminAuth, async (req, res) => {
  const { mode, customKey, prefix, username, password, hwid, maxDevices, durationType, customDate, note, quantity } = req.body;

  try {
    const existingKeys = toArraySorted(await rtdb('keys'));
    const qty = mode === 'user_pass' ? 1 : Math.min(Math.max(parseInt(quantity) || 1, 1), 25);
    const maxDev = parseInt(maxDevices) >= 0 ? parseInt(maxDevices) : 1;
    const expiresAt = calculateExpiryDate(durationType, customDate);
    const createdKeys = [];

    if (mode === 'user_pass') {
      if (!username || !password) {
        return res.status(400).json({ success: false, message: 'Username dan Password wajib diisi untuk mode User & Password.' });
      }
      if (existingKeys.some((k) => k.username === username.trim())) {
        return res.status(400).json({ success: false, message: `Username "${username}" sudah digunakan!` });
      }
    }

    const initialHwids = hwid && hwid.trim() ? [hwid.trim()] : [];
    if (initialHwids.length > 0) {
      const bl = toArraySorted(await rtdb('blacklist_hwid'));
      if (bl.some((b) => b.hwid === initialHwids[0])) {
        return res.status(400).json({ success: false, message: `HWID "${initialHwids[0]}" sedang masuk daftar Blacklist!` });
      }
    }

    for (let i = 0; i < qty; i++) {
      let finalKey = customKey && qty === 1 && customKey.trim()
        ? customKey.trim()
        : generateRandomKey(prefix || 'KEY');

      if (existingKeys.some((k) => k.licenseKey === finalKey) || createdKeys.some((k) => k.licenseKey === finalKey)) {
        if (customKey && qty === 1) {
          return res.status(400).json({ success: false, message: `License Key "${finalKey}" sudah ada!` });
        }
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
        createdBy: req.admin.username,
        createdAt: new Date().toISOString(),
        lastUsedAt: null,
      };

      const pushed = await rtdb('keys', 'POST', payload);
      createdKeys.push({ id: pushed.name, ...payload });
    }

    const logMsg = mode === 'user_pass'
      ? `Membuat User & Password "${username}" (Key: ${createdKeys[0].licenseKey})`
      : `Membuat ${createdKeys.length} License Key baru (${createdKeys[0].licenseKey}${createdKeys.length > 1 ? ', ...' : ''})`;

    await writeLog('GENERATE_KEY', logMsg, req.admin.username, 'success');
    res.json({ success: true, keys: createdKeys, message: `${createdKeys.length} key berhasil dibuat!` });
  } catch (err) {
    console.error('Create Key Error:', err);
    res.status(500).json({ success: false, message: 'Gagal membuat key baru.' });
  }
});

app.put('/api/keys/:id', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const { licenseKey, username, password, maxDevices, expiresAt, addDays, hwidInput, note } = req.body;

  try {
    const current = await rtdb(`keys/${id}`);
    if (!current) return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });

    const updates = {};
    if (licenseKey && licenseKey.trim() && licenseKey.trim() !== current.licenseKey) {
      const allKeys = toArraySorted(await rtdb('keys'));
      if (allKeys.some((k) => k.id !== id && k.licenseKey === licenseKey.trim())) {
        return res.status(400).json({ success: false, message: 'License Key baru sudah digunakan oleh data lain.' });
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

    if (hwidInput !== undefined) {
      updates.hwids = hwidInput.split(',').map((s) => s.trim()).filter(Boolean);
    }

    if (note !== undefined) updates.note = note.trim();

    await rtdb(`keys/${id}`, 'PATCH', updates);
    await writeLog('EDIT_KEY', `Mengedit key ${updates.licenseKey || current.licenseKey}`, req.admin.username, 'info');

    res.json({ success: true, message: 'Key berhasil diperbarui!' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal memperbarui key.' });
  }
});

app.post('/api/keys/:id/reset-hwid', requireAdminAuth, async (req, res) => {
  try {
    const current = await rtdb(`keys/${req.params.id}`);
    if (!current) return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });

    await rtdb(`keys/${req.params.id}`, 'PATCH', { hwids: [] });
    await writeLog('RESET_HWID', `Reset HWID untuk key ${current.licenseKey}`, req.admin.username, 'info');
    res.json({ success: true, message: 'HWID berhasil di-reset.' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal reset HWID.' });
  }
});

app.post('/api/keys/:id/toggle-ban', requireAdminAuth, async (req, res) => {
  try {
    const current = await rtdb(`keys/${req.params.id}`);
    if (!current) return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });

    const newStatus = !current.banned;
    await rtdb(`keys/${req.params.id}`, 'PATCH', { banned: newStatus });
    await writeLog(
      newStatus ? 'BAN_KEY' : 'UNBAN_KEY',
      `${newStatus ? 'Mem-ban' : 'Membuka ban'} key ${current.licenseKey}`,
      req.admin.username,
      newStatus ? 'warning' : 'success'
    );

    res.json({ success: true, banned: newStatus, message: newStatus ? 'Key telah di-BAN!' : 'Status BAN dibuka!' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal mengubah status ban.' });
  }
});

app.delete('/api/keys/:id', requireAdminAuth, async (req, res) => {
  try {
    const current = await rtdb(`keys/${req.params.id}`);
    if (!current) return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });

    await rtdb(`keys/${req.params.id}`, 'DELETE');
    await writeLog('DELETE_KEY', `Menghapus key ${current.licenseKey}`, req.admin.username, 'danger');
    res.json({ success: true, message: 'Key berhasil dihapus.' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal menghapus key.' });
  }
});

app.delete('/api/keys', requireAdminAuth, async (req, res) => {
  try {
    const existing = toArraySorted(await rtdb('keys'));
    await rtdb('keys', 'DELETE');
    await writeLog('DELETE_ALL_KEYS', `Menghapus SEMUA (${existing.length}) keys dari database!`, req.admin.username, 'danger');
    res.json({ success: true, message: `Semua (${existing.length}) keys berhasil dihapus.` });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal menghapus semua keys.' });
  }
});

// ==========================================
// 4. HWID BLACKLIST
// ==========================================
app.get('/api/blacklist', requireAdminAuth, async (req, res) => {
  try {
    const list = toArraySorted(await rtdb('blacklist_hwid'));
    res.json({ success: true, list });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal mengambil data blacklist HWID.' });
  }
});

app.post('/api/blacklist', requireAdminAuth, async (req, res) => {
  const { hwid, reason } = req.body;
  if (!hwid || !hwid.trim()) return res.status(400).json({ success: false, message: 'HWID wajib diisi.' });

  try {
    const cleanHwid = hwid.trim();
    const list = toArraySorted(await rtdb('blacklist_hwid'));
    if (list.some((b) => b.hwid === cleanHwid)) {
      return res.status(400).json({ success: false, message: 'HWID ini sudah ada di daftar Blacklist.' });
    }

    const payload = {
      hwid: cleanHwid,
      reason: (reason || 'Melanggar ketentuan').trim(),
      addedBy: req.admin.username,
      createdAt: new Date().toISOString(),
    };

    const pushed = await rtdb('blacklist_hwid', 'POST', payload);
    await writeLog('BLACKLIST_HWID', `Memblokir HWID: ${cleanHwid} (${payload.reason})`, req.admin.username, 'danger');
    res.json({ success: true, item: { id: pushed.name, ...payload }, message: 'HWID berhasil dimasukkan ke Blacklist!' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal menambahkan HWID ke blacklist.' });
  }
});

app.delete('/api/blacklist/:id', requireAdminAuth, async (req, res) => {
  try {
    const current = await rtdb(`blacklist_hwid/${req.params.id}`);
    if (!current) return res.status(404).json({ success: false, message: 'Data blacklist tidak ditemukan.' });

    await rtdb(`blacklist_hwid/${req.params.id}`, 'DELETE');
    await writeLog('UNBLACKLIST_HWID', `Menghapus HWID ${current.hwid} dari Blacklist`, req.admin.username, 'info');
    res.json({ success: true, message: 'HWID dihapus dari daftar Blacklist.' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal menghapus HWID dari blacklist.' });
  }
});

// ==========================================
// 5. ACTIVITY LOGS
// ==========================================
app.get('/api/logs', requireAdminAuth, async (req, res) => {
  try {
    const logs = toArraySorted(await rtdb('activity_logs')).slice(0, 150);
    res.json({ success: true, logs });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal mengambil activity logs.' });
  }
});

app.delete('/api/logs', requireAdminAuth, async (req, res) => {
  try {
    await rtdb('activity_logs', 'DELETE');
    await writeLog('CLEAR_LOGS', `Membersihkan seluruh riwayat activity logs.`, req.admin.username, 'warning');
    res.json({ success: true, message: 'Activity logs berhasil dibersihkan.' });
  } catch {
    res.status(500).json({ success: false, message: 'Gagal membersihkan logs.' });
  }
});

// ==========================================
// 6. CLIENT VERIFICATION API
// ==========================================
app.post('/api/client/verify', async (req, res) => {
  const { licenseKey, username, password, hwid } = req.body;
  if (!hwid || !hwid.trim()) return res.status(400).json({ valid: false, message: 'HWID perangkat wajib dikirim.' });

  const cleanHwid = hwid.trim();

  try {
    const bl = toArraySorted(await rtdb('blacklist_hwid'));
    const blocked = bl.find((b) => b.hwid === cleanHwid);
    if (blocked) {
      await writeLog('CLIENT_BLOCKED', `HWID terblacklist mencoba akses: ${cleanHwid}`, 'ClientAPI', 'danger');
      return res.status(403).json({ valid: false, code: 'HWID_BLACKLISTED', message: `Perangkat diblokir: ${blocked.reason}` });
    }

    const keys = toArraySorted(await rtdb('keys'));
    let keyData = null;

    if (licenseKey && licenseKey.trim()) {
      keyData = keys.find((k) => k.licenseKey === licenseKey.trim());
    } else if (username && password) {
      keyData = keys.find((k) => k.username === username.trim() && k.password === password);
    }

    if (!keyData) {
      return res.status(404).json({ valid: false, code: 'INVALID_CREDENTIALS', message: 'Key atau Username/Password tidak valid.' });
    }

    if (keyData.banned) {
      return res.status(403).json({ valid: false, code: 'KEY_BANNED', message: 'Lisensi ini telah di-BAN oleh Admin.' });
    }

    if (keyData.expiresAt && new Date(keyData.expiresAt) < new Date()) {
      return res.status(403).json({ valid: false, code: 'KEY_EXPIRED', message: 'Masa aktif lisensi telah habis (Expired).' });
    }

    const hwids = Array.isArray(keyData.hwids) ? [...keyData.hwids] : [];
    if (!hwids.includes(cleanHwid)) {
      if (keyData.maxDevices > 0 && hwids.length >= keyData.maxDevices) {
        await writeLog('MAX_DEVICE', `Key ${keyData.licenseKey} ditolak (Max device ${keyData.maxDevices} penuh) oleh HWID ${cleanHwid}`, 'ClientAPI', 'warning');
        return res.status(403).json({
          valid: false,
          code: 'MAX_DEVICE_REACHED',
          message: `Batas maksimal perangkat (${keyData.maxDevices}) sudah penuh. Hubungi admin untuk reset HWID.`,
        });
      }
      hwids.push(cleanHwid);
    }

    await rtdb(`keys/${keyData.id}`, 'PATCH', { hwids, lastUsedAt: new Date().toISOString() });
    await writeLog('CLIENT_VERIFY', `Verifikasi sukses untuk ${keyData.licenseKey} (HWID: ${cleanHwid})`, 'ClientAPI', 'success');

    return res.json({
      valid: true,
      message: 'Lisensi valid!',
      licenseKey: keyData.licenseKey,
      mode: keyData.mode,
      expiresAt: keyData.expiresAt || 'Lifetime',
      usedDevices: hwids.length,
      maxDevices: keyData.maxDevices === 0 ? 'Unlimited' : keyData.maxDevices,
    });
  } catch (err) {
    console.error('Client Verify Error:', err);
    return res.status(500).json({ valid: false, message: 'Server error.' });
  }
});

// Serve index.html dari luar (root) untuk semua rute non-API
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ success: false, message: 'Endpoint API tidak ditemukan.' });
  }
  res.sendFile(path.join(ROOT_DIR, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`\n🚀 Admin Panel Key Generator berjalan di: http://localhost:${PORT}\n`);
});