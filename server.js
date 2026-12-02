require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const admin = require('firebase-admin');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'fallback-dev-secret-change-in-env';

// Validasi Environment Variables
if (!process.env.FIREBASE_PROJECT_ID || !process.env.FIREBASE_CLIENT_EMAIL || !process.env.FIREBASE_PRIVATE_KEY) {
  console.error('❌ FATAL: Konfigurasi Firebase di .env belum lengkap!');
  process.exit(1);
}

// Inisialisasi Firebase Admin SDK
admin.initializeApp({
  credential: admin.credential.cert({
    projectId: process.env.FIREBASE_PROJECT_ID,
    clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
    privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
  }),
});

const db = admin.firestore();

// Middleware Global
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Helper: Catat Activity Log ke Firestore
async function writeLog(action, detail, actor = 'System', type = 'info') {
  try {
    await db.collection('activity_logs').add({
      action,
      detail,
      actor,
      type, // info, success, warning, danger
      createdAt: new Date().toISOString(),
    });
  } catch (err) {
    console.error('Gagal menulis log:', err.message);
  }
}

// Helper: Generate Random License Key
function generateRandomKey(prefix = 'KEY') {
  const seg = () => crypto.randomBytes(2).toString('hex').toUpperCase();
  const cleanPrefix = (prefix || 'KEY').replace(/[^A-Z0-9]/gi, '').toUpperCase() || 'KEY';
  return `${cleanPrefix}-${seg()}-${seg()}-${seg()}`;
}

// Helper: Hitung Tanggal Expired
function calculateExpiryDate(durationType, customDate) {
  const now = new Date();
  switch (durationType) {
    case '1d':
      return new Date(now.getTime() + 1 * 24 * 60 * 60 * 1000).toISOString();
    case '7d':
      return new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000).toISOString();
    case '30d':
      return new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
    case '90d':
      return new Date(now.getTime() + 90 * 24 * 60 * 60 * 1000).toISOString();
    case '365d':
      return new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000).toISOString();
    case 'lifetime':
      return null; // null = tidak pernah expired
    case 'custom':
      if (!customDate) return null;
      const parsed = new Date(customDate);
      return isNaN(parsed.getTime()) ? null : parsed.toISOString();
    default:
      return new Date(now.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString();
  }
}

// Middleware: Verifikasi Token Cloudflare Gate
function requireTurnstileGate(req, res, next) {
  const gateToken = req.headers['x-gate-token'] || req.body.gateToken;
  if (!gateToken) {
    return res.status(403).json({ success: false, message: 'Verifikasi Cloudflare Turnstile diperlukan!' });
  }
  try {
    const decoded = jwt.verify(gateToken, JWT_SECRET);
    if (!decoded.cfVerified) {
      return res.status(403).json({ success: false, message: 'Token Turnstile tidak valid.' });
    }
    next();
  } catch (err) {
    return res.status(403).json({ success: false, message: 'Sesi Turnstile kedaluwarsa, silakan verifikasi ulang.' });
  }
}

// Middleware: Verifikasi Token Admin (Dashboard)
function requireAdminAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ success: false, message: 'Akses ditolak. Silakan login terlebih dahulu.' });
  }

  const token = authHeader.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.admin = decoded;
    next();
  } catch (err) {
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
    },
  });
});

app.post('/api/verify-turnstile', async (req, res) => {
  const { token } = req.body;
  if (!token) {
    return res.status(400).json({ success: false, message: 'Token Turnstile kosong.' });
  }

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
      return res.status(403).json({
        success: false,
        message: 'Verifikasi Cloudflare gagal. Silakan coba lagi.',
        codes: cfData['error-codes'] || [],
      });
    }

    const gateToken = jwt.sign(
      { cfVerified: true, ts: Date.now() },
      JWT_SECRET,
      { expiresIn: '2h' }
    );

    res.json({ success: true, gateToken });
  } catch (err) {
    console.error('Turnstile Error:', err);
    res.status(500).json({ success: false, message: 'Gagal menghubungi server Cloudflare.' });
  }
});

// ==========================================
// 2. AUTHENTICATION (LOGIN & AUTO VERIFY)
// ==========================================
app.post('/api/auth/login', requireTurnstileGate, async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.status(400).json({ success: false, message: 'Username dan password wajib diisi.' });
  }

  try {
    const snap = await db.collection('admins').where('username', '==', username.trim()).limit(1).get();
    if (snap.empty) {
      await writeLog('LOGIN_FAILED', `Percobaan login gagal untuk username: ${username}`, username, 'warning');
      return res.status(401).json({ success: false, message: 'Username atau password salah!' });
    }

    const adminDoc = snap.docs[0];
    const adminData = adminDoc.data();

    const isMatch = await bcrypt.compare(password, adminData.password);
    if (!isMatch) {
      await writeLog('LOGIN_FAILED', `Password salah untuk admin: ${username}`, username, 'warning');
      return res.status(401).json({ success: false, message: 'Username atau password salah!' });
    }

    const now = new Date().toISOString();
    await adminDoc.ref.update({ lastLogin: now });

    const authToken = jwt.sign(
      {
        id: adminDoc.id,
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
        id: adminDoc.id,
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
    const adminDoc = await db.collection('admins').doc(req.admin.id).get();
    if (!adminDoc.exists) {
      return res.status(401).json({ success: false, message: 'Akun admin tidak ditemukan lagi.' });
    }
    const data = adminDoc.data();
    res.json({
      success: true,
      profile: {
        id: adminDoc.id,
        username: data.username,
        displayName: data.displayName || data.username,
        role: data.role || 'Administrator',
        createdAt: data.createdAt,
        lastLogin: data.lastLogin,
      },
    });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal memverifikasi sesi.' });
  }
});

app.post('/api/auth/change-password', requireAdminAuth, async (req, res) => {
  const { oldPassword, newPassword } = req.body;
  if (!oldPassword || !newPassword || newPassword.length < 6) {
    return res.status(400).json({ success: false, message: 'Password baru minimal 6 karakter.' });
  }

  try {
    const adminRef = db.collection('admins').doc(req.admin.id);
    const adminDoc = await adminRef.get();
    if (!adminDoc.exists) {
      return res.status(404).json({ success: false, message: 'Akun tidak ditemukan.' });
    }

    const match = await bcrypt.compare(oldPassword, adminDoc.data().password);
    if (!match) {
      return res.status(400).json({ success: false, message: 'Password lama salah!' });
    }

    const hashedPassword = await bcrypt.hash(newPassword, 12);
    await adminRef.update({ password: hashedPassword });
    await writeLog('CHANGE_PASSWORD', `Admin "${req.admin.username}" mengubah password akun.`, req.admin.username, 'info');

    res.json({ success: true, message: 'Password berhasil diperbarui!' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal mengubah password.' });
  }
});

// ==========================================
// 3. KEY GENERATOR & MANAGEMENT
// ==========================================
app.get('/api/keys', requireAdminAuth, async (req, res) => {
  try {
    const snap = await db.collection('keys').orderBy('createdAt', 'desc').get();
    const keys = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    res.json({ success: true, keys });
  } catch (err) {
    console.error('Get Keys Error:', err);
    res.status(500).json({ success: false, message: 'Gagal mengambil data keys.' });
  }
});

app.post('/api/keys', requireAdminAuth, async (req, res) => {
  const {
    mode, // 'key_only' | 'user_pass'
    customKey,
    prefix,
    username,
    password,
    hwid,
    maxDevices,
    durationType,
    customDate,
    note,
    quantity,
  } = req.body;

  try {
    const qty = mode === 'user_pass' ? 1 : Math.min(Math.max(parseInt(quantity) || 1, 1), 25);
    const maxDev = parseInt(maxDevices) >= 0 ? parseInt(maxDevices) : 1;
    const expiresAt = calculateExpiryDate(durationType, customDate);
    const createdKeys = [];

    if (mode === 'user_pass') {
      if (!username || !password) {
        return res.status(400).json({ success: false, message: 'Username dan Password wajib diisi untuk mode User & Password.' });
      }
      const dupUser = await db.collection('keys').where('username', '==', username.trim()).get();
      if (!dupUser.empty) {
        return res.status(400).json({ success: false, message: `Username "${username}" sudah digunakan!` });
      }
    }

    // Cek apakah initial HWID ada di blacklist
    const initialHwids = hwid && hwid.trim() ? [hwid.trim()] : [];
    if (initialHwids.length > 0) {
      const blSnap = await db.collection('blacklist_hwid').where('hwid', '==', initialHwids[0]).get();
      if (!blSnap.empty) {
        return res.status(400).json({ success: false, message: `HWID "${initialHwids[0]}" sedang masuk dalam daftar Blacklist!` });
      }
    }

    for (let i = 0; i < qty; i++) {
      let finalKey = customKey && qty === 1 && customKey.trim()
        ? customKey.trim()
        : generateRandomKey(prefix || 'KEY');

      // Pastikan key unik
      const dupKey = await db.collection('keys').where('licenseKey', '==', finalKey).get();
      if (!dupKey.empty) {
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

      const ref = await db.collection('keys').add(payload);
      createdKeys.push({ id: ref.id, ...payload });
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

// Edit Key (key, username, password, waktu, maxDevices, hwids)
app.put('/api/keys/:id', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const { licenseKey, username, password, maxDevices, expiresAt, addDays, hwidInput, note } = req.body;

  try {
    const docRef = db.collection('keys').doc(id);
    const docSnap = await docRef.get();
    if (!docSnap.exists) {
      return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });
    }

    const current = docSnap.data();
    const updates = {};

    if (licenseKey && licenseKey.trim() && licenseKey.trim() !== current.licenseKey) {
      const dup = await db.collection('keys').where('licenseKey', '==', licenseKey.trim()).get();
      if (!dup.empty) {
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
      if (!isNaN(parsedMax) && parsedMax >= 0) {
        updates.maxDevices = parsedMax;
      }
    }

    // Pengaturan waktu expired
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
      updates.hwids = hwidInput
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    }

    if (note !== undefined) {
      updates.note = note.trim();
    }

    await docRef.update(updates);
    await writeLog('EDIT_KEY', `Mengedit key ${updates.licenseKey || current.licenseKey}`, req.admin.username, 'info');

    res.json({ success: true, message: 'Key berhasil diperbarui!' });
  } catch (err) {
    console.error('Update Key Error:', err);
    res.status(500).json({ success: false, message: 'Gagal memperbarui key.' });
  }
});

// Reset HWID / Reset Key Devices
app.post('/api/keys/:id/reset-hwid', requireAdminAuth, async (req, res) => {
  try {
    const docRef = db.collection('keys').doc(req.params.id);
    const snap = await docRef.get();
    if (!snap.exists) {
      return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });
    }

    await docRef.update({ hwids: [] });
    await writeLog('RESET_HWID', `Reset HWID untuk key ${snap.data().licenseKey}`, req.admin.username, 'info');

    res.json({ success: true, message: 'HWID berhasil di-reset. User dapat login di perangkat baru.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal reset HWID.' });
  }
});

// Ban / Unban Key
app.post('/api/keys/:id/toggle-ban', requireAdminAuth, async (req, res) => {
  try {
    const docRef = db.collection('keys').doc(req.params.id);
    const snap = await docRef.get();
    if (!snap.exists) {
      return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });
    }

    const newStatus = !snap.data().banned;
    await docRef.update({ banned: newStatus });
    await writeLog(
      newStatus ? 'BAN_KEY' : 'UNBAN_KEY',
      `${newStatus ? 'Mem-ban' : 'Membuka ban'} key ${snap.data().licenseKey}`,
      req.admin.username,
      newStatus ? 'warning' : 'success'
    );

    res.json({ success: true, banned: newStatus, message: newStatus ? 'Key telah di-BAN!' : 'Status BAN dibuka!' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal mengubah status ban.' });
  }
});

// Delete Single Key
app.delete('/api/keys/:id', requireAdminAuth, async (req, res) => {
  try {
    const docRef = db.collection('keys').doc(req.params.id);
    const snap = await docRef.get();
    if (!snap.exists) {
      return res.status(404).json({ success: false, message: 'Key tidak ditemukan.' });
    }

    const keyName = snap.data().licenseKey;
    await docRef.delete();
    await writeLog('DELETE_KEY', `Menghapus key ${keyName}`, req.admin.username, 'danger');

    res.json({ success: true, message: 'Key berhasil dihapus.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal menghapus key.' });
  }
});

// Delete ALL Keys
app.delete('/api/keys', requireAdminAuth, async (req, res) => {
  try {
    const snap = await db.collection('keys').get();
    if (snap.empty) {
      return res.json({ success: true, message: 'Tidak ada key untuk dihapus.' });
    }

    const docs = snap.docs;
    for (let i = 0; i < docs.length; i += 400) {
      const batch = db.batch();
      docs.slice(i, i + 400).forEach((d) => batch.delete(d.ref));
      await batch.commit();
    }

    await writeLog('DELETE_ALL_KEYS', `Menghapus SEMUA (${docs.length}) keys dari database!`, req.admin.username, 'danger');
    res.json({ success: true, message: `Semua (${docs.length}) keys berhasil dihapus.` });
  } catch (err) {
    console.error('Delete All Keys Error:', err);
    res.status(500).json({ success: false, message: 'Gagal menghapus semua keys.' });
  }
});

// ==========================================
// 4. HWID BLACKLIST
// ==========================================
app.get('/api/blacklist', requireAdminAuth, async (req, res) => {
  try {
    const snap = await db.collection('blacklist_hwid').orderBy('createdAt', 'desc').get();
    const list = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    res.json({ success: true, list });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal mengambil data blacklist HWID.' });
  }
});

app.post('/api/blacklist', requireAdminAuth, async (req, res) => {
  const { hwid, reason } = req.body;
  if (!hwid || !hwid.trim()) {
    return res.status(400).json({ success: false, message: 'HWID wajib diisi.' });
  }

  try {
    const cleanHwid = hwid.trim();
    const dup = await db.collection('blacklist_hwid').where('hwid', '==', cleanHwid).get();
    if (!dup.empty) {
      return res.status(400).json({ success: false, message: 'HWID ini sudah ada di daftar Blacklist.' });
    }

    const payload = {
      hwid: cleanHwid,
      reason: (reason || 'Melanggar ketentuan').trim(),
      addedBy: req.admin.username,
      createdAt: new Date().toISOString(),
    };

    const ref = await db.collection('blacklist_hwid').add(payload);
    await writeLog('BLACKLIST_HWID', `Memblokir HWID: ${cleanHwid} (${payload.reason})`, req.admin.username, 'danger');

    res.json({ success: true, item: { id: ref.id, ...payload }, message: 'HWID berhasil dimasukkan ke Blacklist!' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal menambahkan HWID ke blacklist.' });
  }
});

app.delete('/api/blacklist/:id', requireAdminAuth, async (req, res) => {
  try {
    const ref = db.collection('blacklist_hwid').doc(req.params.id);
    const snap = await ref.get();
    if (!snap.exists) {
      return res.status(404).json({ success: false, message: 'Data blacklist tidak ditemukan.' });
    }

    const hwid = snap.data().hwid;
    await ref.delete();
    await writeLog('UNBLACKLIST_HWID', `Menghapus HWID ${hwid} dari Blacklist`, req.admin.username, 'info');

    res.json({ success: true, message: 'HWID dihapus dari daftar Blacklist.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal menghapus HWID dari blacklist.' });
  }
});

// ==========================================
// 5. ACTIVITY LOGS
// ==========================================
app.get('/api/logs', requireAdminAuth, async (req, res) => {
  try {
    const snap = await db.collection('activity_logs').orderBy('createdAt', 'desc').limit(150).get();
    const logs = snap.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    res.json({ success: true, logs });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal mengambil activity logs.' });
  }
});

app.delete('/api/logs', requireAdminAuth, async (req, res) => {
  try {
    const snap = await db.collection('activity_logs').get();
    const docs = snap.docs;
    for (let i = 0; i < docs.length; i += 400) {
      const batch = db.batch();
      docs.slice(i, i + 400).forEach((d) => batch.delete(d.ref));
      await batch.commit();
    }
    await writeLog('CLEAR_LOGS', `Membersihkan seluruh riwayat activity logs.`, req.admin.username, 'warning');
    res.json({ success: true, message: 'Activity logs berhasil dibersihkan.' });
  } catch (err) {
    res.status(500).json({ success: false, message: 'Gagal membersihkan logs.' });
  }
});

// ==========================================
// 6. CLIENT VERIFICATION API (UNTUK APLIKASI TARGET)
// ==========================================
app.post('/api/client/verify', async (req, res) => {
  const { licenseKey, username, password, hwid } = req.body;

  if (!hwid || !hwid.trim()) {
    return res.status(400).json({ valid: false, message: 'HWID perangkat wajib dikirim.' });
  }

  const cleanHwid = hwid.trim();

  try {
    // 1. Cek Blacklist HWID dulu
    const blSnap = await db.collection('blacklist_hwid').where('hwid', '==', cleanHwid).limit(1).get();
    if (!blSnap.empty) {
      await writeLog('CLIENT_BLOCKED', `HWID terblacklist mencoba akses: ${cleanHwid}`, 'ClientAPI', 'danger');
      return res.status(403).json({
        valid: false,
        code: 'HWID_BLACKLISTED',
        message: `Perangkat diblokir: ${blSnap.docs[0].data().reason}`,
      });
    }

    // 2. Cari berdasarkan License Key ATAU Username
    let docSnap = null;
    if (licenseKey && licenseKey.trim()) {
      const q = await db.collection('keys').where('licenseKey', '==', licenseKey.trim()).limit(1).get();
      if (!q.empty) docSnap = q.docs[0];
    } else if (username && password) {
      const q = await db.collection('keys').where('username', '==', username.trim()).limit(1).get();
      if (!q.empty) {
        const candidate = q.docs[0];
        if (candidate.data().password === password) {
          docSnap = candidate;
        }
      }
    }

    if (!docSnap) {
      return res.status(404).json({ valid: false, code: 'INVALID_CREDENTIALS', message: 'Key atau Username/Password tidak valid.' });
    }

    const keyData = docSnap.data();

    // 3. Cek Status Ban
    if (keyData.banned) {
      return res.status(403).json({ valid: false, code: 'KEY_BANNED', message: 'Lisensi ini telah di-BAN oleh Admin.' });
    }

    // 4. Cek Expired
    if (keyData.expiresAt && new Date(keyData.expiresAt) < new Date()) {
      return res.status(403).json({ valid: false, code: 'KEY_EXPIRED', message: 'Masa aktif lisensi telah habis (Expired).' });
    }

    // 5. Cek HWID & Max Device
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

    await docSnap.ref.update({
      hwids,
      lastUsedAt: new Date().toISOString(),
    });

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

// Fallback ke index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`\n🚀 Admin Panel Key Generator berjalan di: http://localhost:${PORT}`);
  console.log(`🛡️  Cloudflare Turnstile Gate aktif sebelum halaman login.\n`);
});