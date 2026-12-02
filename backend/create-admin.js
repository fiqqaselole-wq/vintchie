const path = require('path');
require('dotenv').config({ path: path.join(__dirname, '.env') });
const bcrypt = require('bcryptjs');
const readline = require('readline');

const DB_URL = (process.env.FIREBASE_DATABASE_URL || '').replace(/\/+$/, '');
const DB_SECRET = process.env.FIREBASE_DATABASE_SECRET || '';

if (!DB_URL || !DB_SECRET) {
  console.error('❌ Error: Pastikan FIREBASE_DATABASE_URL dan FIREBASE_DATABASE_SECRET sudah diisi di backend/.env');
  process.exit(1);
}

async function rtdb(nodePath, method = 'GET', body = null) {
  const url = `${DB_URL}/${nodePath}.json?auth=${encodeURIComponent(DB_SECRET)}`;
  const res = await fetch(url, {
    method,
    headers: { 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}

const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
const ask = (q) => new Promise((resolve) => rl.question(q, resolve));

async function main() {
  console.log('\n===========================================');
  console.log('   PEMBUATAN AKUN ADMIN (DATABASE SECRET)');
  console.log('===========================================\n');

  const username = (await ask('Masukkan Username Admin baru : ')).trim();
  const password = (await ask('Masukkan Password Admin baru : ')).trim();
  const displayName = (await ask('Masukkan Nama Tampilan (opsional): ')).trim() || 'Super Admin';

  if (!username || password.length < 6) {
    console.error('❌ Username wajib diisi dan password minimal 6 karakter!');
    rl.close();
    process.exit(1);
  }

  const existing = (await rtdb('admins')) || {};
  const duplicate = Object.values(existing).find((a) => a.username === username);
  if (duplicate) {
    console.error(`❌ Username "${username}" sudah terdaftar di Firebase!`);
    rl.close();
    process.exit(1);
  }

  const hashedPassword = await bcrypt.hash(password, 12);

  await rtdb('admins', 'POST', {
    username,
    password: hashedPassword,
    displayName,
    role: 'Administrator',
    createdAt: new Date().toISOString(),
    lastLogin: null,
  });

  console.log('\n✅ Akun Admin berhasil dibuat dan disimpan ke Realtime Database!');
  console.log(`   Username : ${username}`);
  console.log(`   Nama     : ${displayName}\n`);

  rl.close();
  process.exit(0);
}

main().catch((err) => {
  console.error('❌ Terjadi kesalahan:', err.message);
  rl.close();
  process.exit(1);
});