require('dotenv').config();
const admin = require('firebase-admin');
const bcrypt = require('bcryptjs');
const readline = require('readline');

function initFirebase() {
  if (!process.env.FIREBASE_PROJECT_ID || !process.env.FIREBASE_CLIENT_EMAIL || !process.env.FIREBASE_PRIVATE_KEY) {
    console.error('❌ Error: Pastikan FIREBASE_PROJECT_ID, FIREBASE_CLIENT_EMAIL, dan FIREBASE_PRIVATE_KEY sudah diisi di file .env');
    process.exit(1);
  }

  admin.initializeApp({
    credential: admin.credential.cert({
      projectId: process.env.FIREBASE_PROJECT_ID,
      clientEmail: process.env.FIREBASE_CLIENT_EMAIL,
      privateKey: process.env.FIREBASE_PRIVATE_KEY.replace(/\\n/g, '\n'),
    }),
  });

  return admin.firestore();
}

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
});

const ask = (question) => new Promise((resolve) => rl.question(question, resolve));

async function main() {
  console.log('\n===========================================');
  console.log('   PEMBUATAN AKUN ADMIN KEY GENERATOR');
  console.log('===========================================\n');

  const db = initFirebase();

  const username = (await ask('Masukkan Username Admin baru : ')).trim();
  const password = (await ask('Masukkan Password Admin baru : ')).trim();
  const displayName = (await ask('Masukkan Nama Tampilan (opsional): ')).trim() || 'Super Admin';

  if (!username || password.length < 6) {
    console.error('❌ Username wajib diisi dan password minimal 6 karakter!');
    rl.close();
    process.exit(1);
  }

  const existing = await db.collection('admins').where('username', '==', username).get();
  if (!existing.empty) {
    console.error(`❌ Username "${username}" sudah terdaftar di Firebase!`);
    rl.close();
    process.exit(1);
  }

  const hashedPassword = await bcrypt.hash(password, 12);

  await db.collection('admins').add({
    username,
    password: hashedPassword,
    displayName,
    role: 'Administrator',
    createdAt: new Date().toISOString(),
    lastLogin: null,
  });

  console.log('\n✅ Akun Admin berhasil dibuat dan disimpan ke Firebase!');
  console.log(`   Username : ${username}`);
  console.log(`   Nama     : ${displayName}`);
  console.log('   Sekarang kamu bisa login di website.\n');

  rl.close();
  process.exit(0);
}

main().catch((err) => {
  console.error('❌ Terjadi kesalahan:', err.message);
  rl.close();
  process.exit(1);
});