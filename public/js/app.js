(() => {
  const state = {
    gateToken: null,
    authToken: localStorage.getItem('ks_auth_token') || null,
    profile: null,
    keys: [],
    blacklist: [],
    logs: [],
  };

  // Helper: Toast Notification
  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 3500);
  }

  // Helper: API Request
  async function api(url, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (state.gateToken) headers['x-gate-token'] = state.gateToken;
    if (state.authToken) headers['Authorization'] = `Bearer ${state.authToken}`;

    const res = await fetch(url, { ...options, headers });
    const data = await res.json();

    if (res.status === 401 && url !== '/api/auth/login') {
      logoutUser(false);
    }

    if (!res.ok) {
      throw new Error(data.message || 'Terjadi kesalahan permintaan.');
    }
    return data;
  }

  // Format Tanggal
  function formatDate(iso) {
    if (!iso) return 'Lifetime';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '-';
    return d.toLocaleString('id-ID', {
      day: '2-digit', month: 'short', year: 'numeric',
      hour: '2-digit', minute: '2-digit',
    });
  }

  function toDatetimeLocal(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    const offset = d.getTimezoneOffset() * 60000;
    return new Date(d.getTime() - offset).toISOString().slice(0, 16);
  }

  function escapeHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // ===================================================
  // 1. CLOUDFLARE TURNSTILE GATE (LAYAR HITAM)
  // ===================================================
  async function initTurnstileGate() {
    const statusEl = document.getElementById('turnstile-status');
    try {
      const cfg = await fetch('/api/public-config').then((r) => r.json());

      const waitForTurnstile = setInterval(() => {
        if (window.turnstile) {
          clearInterval(waitForTurnstile);
          window.turnstile.render('#cf-turnstile-widget', {
            sitekey: cfg.turnstileSiteKey,
            theme: 'dark',
            callback: async (token) => {
              statusEl.textContent = 'Memverifikasi keamanan Cloudflare...';
              try {
                const res = await fetch('/api/verify-turnstile', {
                  method: 'POST',
                  headers: { 'Content-Type': 'application/json' },
                  body: JSON.stringify({ token }),
                });
                const data = await res.json();
                if (!res.ok || !data.success) {
                  statusEl.textContent = data.message || 'Verifikasi gagal.';
                  window.turnstile.reset('#cf-turnstile-widget');
                  return;
                }

                state.gateToken = data.gateToken;
                document.getElementById('turnstile-gate').classList.add('hidden');
                await checkExistingSessionOrShowLogin();
              } catch (err) {
                statusEl.textContent = 'Koneksi gagal, coba lagi.';
              }
            },
            'error-callback': () => {
              statusEl.textContent = 'Widget Cloudflare error. Refresh halaman.';
            },
          });
        }
      }, 150);
    } catch (err) {
      statusEl.textContent = 'Gagal memuat konfigurasi server.';
    }
  }

  // ===================================================
  // 2. LOGIN & AUTO-VERIFIKASI SESI
  // ===================================================
  async function checkExistingSessionOrShowLogin() {
    const loginScreen = document.getElementById('login-screen');
    loginScreen.classList.remove('hidden');

    if (state.authToken) {
      await runAutoVerifyAndEnterDashboard();
    }
  }

  async function runAutoVerifyAndEnterDashboard() {
    const form = document.getElementById('login-form');
    const verifyBox = document.getElementById('auto-verify-box');
    form.classList.add('hidden');
    verifyBox.classList.remove('hidden');

    try {
      const res = await api('/api/auth/verify-session');
      state.profile = res.profile;

      setTimeout(() => {
        document.getElementById('login-screen').classList.add('hidden');
        document.getElementById('dashboard-screen').classList.remove('hidden');
        renderProfileInfo();
        loadAllDashboardData();
      }, 700);
    } catch (err) {
      localStorage.removeItem('ks_auth_token');
      state.authToken = null;
      verifyBox.classList.add('hidden');
      form.classList.remove('hidden');
    }
  }

  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const errBox = document.getElementById('login-error');
    const btn = document.getElementById('btn-login-submit');

    errBox.classList.add('hidden');
    btn.disabled = true;

    try {
      const data = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ username, password }),
      });

      state.authToken = data.authToken;
      state.profile = data.profile;
      localStorage.setItem('ks_auth_token', data.authToken);

      await runAutoVerifyAndEnterDashboard();
    } catch (err) {
      errBox.textContent = err.message;
      errBox.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  function logoutUser(reload = true) {
    localStorage.removeItem('ks_auth_token');
    state.authToken = null;
    state.profile = null;
    if (reload) {
      window.location.reload();
    }
  }

  document.getElementById('btn-logout').addEventListener('click', () => logoutUser(true));

  // ===================================================
  // 3. SIDEBAR NAVIGATION (TAB 1, TAB 2, TAB 3)
  // ===================================================
  const tabMeta = {
    'tab-generator': {
      title: 'Key Generator',
      subtitle: 'Buat license key, akun user & password, kelola HWID blacklist, dan pantau log aktivitas.',
    },
    'tab-management': {
      title: 'Users & Keys Management',
      subtitle: 'Lihat pemakai key, edit key/waktu/max device, ban, reset HWID, dan hapus key.',
    },
    'tab-profile': {
      title: 'Profil Menu',
      subtitle: 'Informasi akun administrator, ubah password, dan simulasi verifikasi Client API.',
    },
  };

  document.querySelectorAll('.nav-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.tab;
      document.querySelectorAll('.nav-tab').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');

      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
      document.getElementById(target).classList.remove('hidden');

      document.getElementById('page-title').textContent = tabMeta[target].title;
      document.getElementById('page-subtitle').textContent = tabMeta[target].subtitle;

      if (target === 'tab-management') fetchKeys();
      if (target === 'tab-generator') {
        fetchBlacklist();
        fetchLogs();
      }
    });
  });

  // ===================================================
  // 4. LOAD ALL DATA
  // ===================================================
  async function loadAllDashboardData() {
    await Promise.all([fetchKeys(), fetchBlacklist(), fetchLogs()]);
  }

  // ===================================================
  // 5. TAB 1: KEY GENERATOR, BLACKLIST & LOGS
  // ===================================================
  document.querySelectorAll('.mode-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.mode-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      const mode = btn.dataset.mode;
      document.getElementById('gen-mode').value = mode;

      const userPassFields = document.getElementById('user-pass-fields');
      const qtyGroup = document.getElementById('qty-group');
      if (mode === 'user_pass') {
        userPassFields.classList.remove('hidden');
        qtyGroup.classList.add('hidden');
      } else {
        userPassFields.classList.add('hidden');
        qtyGroup.classList.remove('hidden');
      }
    });
  });

  document.getElementById('btn-rand-pass').addEventListener('click', () => {
    const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#';
    let pass = '';
    for (let i = 0; i < 10; i++) pass += chars[Math.floor(Math.random() * chars.length)];
    document.getElementById('gen-password').value = pass;
  });

  document.getElementById('gen-duration').addEventListener('change', (e) => {
    const customGroup = document.getElementById('custom-date-group');
    if (e.target.value === 'custom') customGroup.classList.remove('hidden');
    else customGroup.classList.add('hidden');
  });

  document.getElementById('generator-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      mode: document.getElementById('gen-mode').value,
      username: document.getElementById('gen-username').value,
      password: document.getElementById('gen-password').value,
      prefix: document.getElementById('gen-prefix').value,
      customKey: document.getElementById('gen-custom-key').value,
      maxDevices: document.getElementById('gen-max-device').value,
      quantity: document.getElementById('gen-quantity').value,
      durationType: document.getElementById('gen-duration').value,
      customDate: document.getElementById('gen-custom-date').value,
      hwid: document.getElementById('gen-hwid').value,
      note: document.getElementById('gen-note').value,
    };

    try {
      const data = await api('/api/keys', { method: 'POST', body: JSON.stringify(payload) });
      showToast(data.message, 'success');

      const lines = data.keys.map((k) => {
        if (k.mode === 'user_pass') {
          return `User: ${k.username} | Pass: ${k.password} | Key: ${k.licenseKey} | Exp: ${formatDate(k.expiresAt)}`;
        }
        return `${k.licenseKey} | MaxDev: ${k.maxDevices === 0 ? 'Unlimited' : k.maxDevices} | Exp: ${formatDate(k.expiresAt)}`;
      });

      document.getElementById('generated-output').textContent = lines.join('\n');
      document.getElementById('generated-result').classList.remove('hidden');

      document.getElementById('gen-username').value = '';
      document.getElementById('gen-password').value = '';
      document.getElementById('gen-custom-key').value = '';
      document.getElementById('gen-hwid').value = '';
      document.getElementById('gen-note').value = '';

      await loadAllDashboardData();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('btn-copy-result').addEventListener('click', () => {
    const txt = document.getElementById('generated-output').textContent;
    navigator.clipboard.writeText(txt);
    showToast('Hasil key disalin ke clipboard!', 'success');
  });

  // Blacklist
  async function fetchBlacklist() {
    try {
      const data = await api('/api/blacklist');
      state.blacklist = data.list || [];
      renderBlacklist();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderBlacklist() {
    const tbody = document.getElementById('blacklist-tbody');
    document.getElementById('blacklist-count').textContent = `${state.blacklist.length} Diblokir`;

    if (state.blacklist.length === 0) {
      tbody.innerHTML = '<tr><td colspan="3" class="empty-cell">Belum ada HWID yang diblokir.</td></tr>';
      return;
    }

    tbody.innerHTML = state.blacklist.map((item) => `
      <tr>
        <td class="mono">${escapeHtml(item.hwid)}</td>
        <td>${escapeHtml(item.reason)}</td>
        <td>
          <button class="btn btn-outline btn-xs" onclick="window.unblacklistHwid('${item.id}')">Hapus</button>
        </td>
      </tr>
    `).join('');
  }

  document.getElementById('blacklist-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const hwid = document.getElementById('bl-hwid').value.trim();
    const reason = document.getElementById('bl-reason').value.trim();

    try {
      const data = await api('/api/blacklist', {
        method: 'POST',
        body: JSON.stringify({ hwid, reason }),
      });
      showToast(data.message, 'success');
      document.getElementById('bl-hwid').value = '';
      document.getElementById('bl-reason').value = '';
      await Promise.all([fetchBlacklist(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  window.unblacklistHwid = async (id) => {
    try {
      const data = await api(`/api/blacklist/${id}`, { method: 'DELETE' });
      showToast(data.message, 'success');
      await Promise.all([fetchBlacklist(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  // Activity Logs
  async function fetchLogs() {
    try {
      const data = await api('/api/logs');
      state.logs = data.logs || [];
      renderLogs();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderLogs() {
    const tbody = document.getElementById('logs-tbody');
    if (state.logs.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" class="empty-cell">Belum ada aktivitas tercatat.</td></tr>';
      return;
    }

    tbody.innerHTML = state.logs.map((log) => {
      let badgeCls = 'badge-blue';
      if (log.type === 'success') badgeCls = 'badge-success';
      if (log.type === 'warning') badgeCls = 'badge-warning';
      if (log.type === 'danger') badgeCls = 'badge-danger';

      return `
        <tr>
          <td style="white-space:nowrap;">${formatDate(log.createdAt)}</td>
          <td><span class="badge ${badgeCls}">${escapeHtml(log.action)}</span></td>
          <td>${escapeHtml(log.detail)}</td>
          <td><strong>${escapeHtml(log.actor)}</strong></td>
        </tr>
      `;
    }).join('');
  }

  document.getElementById('btn-refresh-logs').addEventListener('click', fetchLogs);
  document.getElementById('btn-clear-logs').addEventListener('click', async () => {
    if (!confirm('Yakin ingin menghapus seluruh riwayat Activity Logs?')) return;
    try {
      const data = await api('/api/logs', { method: 'DELETE' });
      showToast(data.message, 'success');
      fetchLogs();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // ===================================================
  // 6. TAB 2: USERS & KEY MANAGEMENT
  // ===================================================
  async function fetchKeys() {
    try {
      const data = await api('/api/keys');
      state.keys = data.keys || [];
      renderKeys();
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function getKeyStatus(k) {
    if (k.banned) return 'banned';
    if (k.expiresAt && new Date(k.expiresAt) < new Date()) return 'expired';
    return 'active';
  }

  function renderKeys() {
    const query = document.getElementById('search-keys').value.toLowerCase().trim();
    const filter = document.getElementById('filter-keys').value;

    let total = state.keys.length;
    let activeCount = 0;
    let bannedCount = 0;
    let expiredCount = 0;

    state.keys.forEach((k) => {
      const st = getKeyStatus(k);
      if (st === 'active') activeCount++;
      else if (st === 'banned') bannedCount++;
      else if (st === 'expired') expiredCount++;
    });

    document.getElementById('stat-total').textContent = total;
    document.getElementById('stat-active').textContent = activeCount;
    document.getElementById('stat-banned').textContent = bannedCount;
    document.getElementById('stat-expired').textContent = expiredCount;

    const filtered = state.keys.filter((k) => {
      const st = getKeyStatus(k);
      if (filter === 'active' && st !== 'active') return false;
      if (filter === 'banned' && st !== 'banned') return false;
      if (filter === 'expired' && st !== 'expired') return false;
      if (filter === 'user_pass' && k.mode !== 'user_pass') return false;
      if (filter === 'key_only' && k.mode !== 'key_only') return false;

      if (query) {
        const hay = `${k.licenseKey} ${k.username || ''} ${k.note || ''} ${(k.hwids || []).join(' ')}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    const tbody = document.getElementById('keys-tbody');
    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-cell">Tidak ada data key yang cocok.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((k) => {
      const st = getKeyStatus(k);
      const hwids = Array.isArray(k.hwids) ? k.hwids : [];
      const maxDevText = k.maxDevices === 0 ? 'Unlimited' : k.maxDevices;

      let statusBadge = '<span class="badge badge-success">Active</span>';
      if (st === 'banned') statusBadge = '<span class="badge badge-danger">Banned</span>';
      if (st === 'expired') statusBadge = '<span class="badge badge-warning">Expired</span>';

      const accountInfo = k.mode === 'user_pass'
        ? `<div class="mono"><strong>${escapeHtml(k.licenseKey)}</strong></div>
           <div style="font-size:12px;color:#475569;">User: <b>${escapeHtml(k.username)}</b> | Pass: <code>${escapeHtml(k.password)}</code></div>`
        : `<div class="mono"><strong>${escapeHtml(k.licenseKey)}</strong></div>`;

      const noteInfo = k.note ? `<div style="font-size:11.5px;color:#64748b;">Catatan: ${escapeHtml(k.note)}</div>` : '';

      return `
        <tr>
          <td>
            ${accountInfo}
            ${noteInfo}
          </td>
          <td>
            <span class="badge badge-blue">${k.mode === 'user_pass' ? 'User & Pass' : 'Key Only'}</span>
          </td>
          <td>
            <div><strong>${hwids.length} / ${maxDevText}</strong> devices</div>
            <div class="mono" style="font-size:11px;color:#64748b;">
              ${hwids.length ? escapeHtml(hwids.join(', ')) : 'Belum terikat'}
            </div>
          </td>
          <td style="white-space:nowrap;">${formatDate(k.expiresAt)}</td>
          <td>${statusBadge}</td>
          <td>
            <div class="action-btns">
              <button class="btn btn-outline btn-xs" onclick="window.copyKeyText('${escapeHtml(k.licenseKey)}')">Copy</button>
              <button class="btn btn-outline btn-xs" onclick="window.openEditModal('${k.id}')">Edit</button>
              <button class="btn btn-outline btn-xs" onclick="window.resetKeyHwid('${k.id}')">Reset HWID</button>
              <button class="btn btn-warning-outline btn-xs" onclick="window.toggleBanKey('${k.id}')">${k.banned ? 'Unban' : 'Ban'}</button>
              <button class="btn btn-danger-outline btn-xs" onclick="window.deleteSingleKey('${k.id}')">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  document.getElementById('search-keys').addEventListener('input', renderKeys);
  document.getElementById('filter-keys').addEventListener('change', renderKeys);
  document.getElementById('btn-refresh-keys').addEventListener('click', fetchKeys);

  window.copyKeyText = (txt) => {
    navigator.clipboard.writeText(txt);
    showToast(`Key ${txt} disalin!`, 'success');
  };

  window.resetKeyHwid = async (id) => {
    if (!confirm('Reset semua HWID yang terikat pada key ini?')) return;
    try {
      const data = await api(`/api/keys/${id}/reset-hwid`, { method: 'POST' });
      showToast(data.message, 'success');
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  window.toggleBanKey = async (id) => {
    try {
      const data = await api(`/api/keys/${id}/toggle-ban`, { method: 'POST' });
      showToast(data.message, data.banned ? 'info' : 'success');
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  window.deleteSingleKey = async (id) => {
    if (!confirm('Hapus key ini secara permanen?')) return;
    try {
      const data = await api(`/api/keys/${id}`, { method: 'DELETE' });
      showToast(data.message, 'success');
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  };

  document.getElementById('btn-delete-all-keys').addEventListener('click', async () => {
    const confirmText = prompt('PERINGATAN: Ini akan menghapus SEMUA key di database!\nKetik "DELETE ALL" untuk konfirmasi:');
    if (confirmText !== 'DELETE ALL') {
      showToast('Penghapusan semua key dibatalkan.', 'info');
      return;
    }

    try {
      const data = await api('/api/keys', { method: 'DELETE' });
      showToast(data.message, 'success');
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // Modal Edit Key
  window.openEditModal = (id) => {
    const k = state.keys.find((item) => item.id === id);
    if (!k) return;

    document.getElementById('edit-id').value = k.id;
    document.getElementById('edit-license-key').value = k.licenseKey;
    document.getElementById('edit-max-devices').value = k.maxDevices;
    document.getElementById('edit-add-days').value = 0;
    document.getElementById('edit-expires-at').value = toDatetimeLocal(k.expiresAt);
    document.getElementById('edit-hwids').value = (k.hwids || []).join(', ');
    document.getElementById('edit-note').value = k.note || '';

    const upWrap = document.getElementById('edit-userpass-wrap');
    if (k.mode === 'user_pass') {
      upWrap.classList.remove('hidden');
      document.getElementById('edit-username').value = k.username || '';
      document.getElementById('edit-password').value = k.password || '';
    } else {
      upWrap.classList.add('hidden');
    }

    document.getElementById('edit-modal').classList.remove('hidden');
  };

  function closeEditModal() {
    document.getElementById('edit-modal').classList.add('hidden');
  }

  document.getElementById('btn-close-modal').addEventListener('click', closeEditModal);
  document.getElementById('btn-cancel-modal').addEventListener('click', closeEditModal);

  document.getElementById('edit-key-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('edit-id').value;
    const payload = {
      licenseKey: document.getElementById('edit-license-key').value,
      username: document.getElementById('edit-username').value,
      password: document.getElementById('edit-password').value,
      maxDevices: document.getElementById('edit-max-devices').value,
      addDays: document.getElementById('edit-add-days').value,
      expiresAt: document.getElementById('edit-expires-at').value || 'lifetime',
      hwidInput: document.getElementById('edit-hwids').value,
      note: document.getElementById('edit-note').value,
    };

    try {
      const data = await api(`/api/keys/${id}`, {
        method: 'PUT',
        body: JSON.stringify(payload),
      });
      showToast(data.message, 'success');
      closeEditModal();
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  // ===================================================
  // 7. TAB 3: PROFIL MENU & CLIENT API TESTER
  // ===================================================
  function renderProfileInfo() {
    if (!state.profile) return;
    const p = state.profile;
    document.getElementById('topbar-admin-name').textContent = p.displayName || p.username;
    document.getElementById('profile-display-name').textContent = p.displayName || p.username;
    document.getElementById('profile-username').textContent = `@${p.username}`;
    document.getElementById('profile-role').textContent = p.role || 'Administrator';
    document.getElementById('profile-last-login').textContent = formatDate(p.lastLogin);
    document.getElementById('profile-avatar').textContent = (p.username || 'A')[0].toUpperCase();
  }

  document.getElementById('change-pass-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const oldPassword = document.getElementById('old-admin-pass').value;
    const newPassword = document.getElementById('new-admin-pass').value;

    try {
      const data = await api('/api/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ oldPassword, newPassword }),
      });
      showToast(data.message, 'success');
      document.getElementById('old-admin-pass').value = '';
      document.getElementById('new-admin-pass').value = '';
      fetchLogs();
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  document.getElementById('api-tester-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = document.getElementById('api-test-output');
    out.classList.remove('hidden');
    out.textContent = 'Menguji API...';

    try {
      const res = await fetch('/api/client/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          licenseKey: document.getElementById('test-key').value,
          username: document.getElementById('test-user').value,
          password: document.getElementById('test-pass').value,
          hwid: document.getElementById('test-hwid').value,
        }),
      });
      const json = await res.json();
      out.textContent = JSON.stringify(json, null, 2);
      await Promise.all([fetchKeys(), fetchLogs()]);
    } catch (err) {
      out.textContent = 'Error: ' + err.message;
    }
  });

  // Start Turnstile Gate on Load
  initTurnstileGate();
})();
