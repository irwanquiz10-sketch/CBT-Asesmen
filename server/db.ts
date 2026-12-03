import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  createSeedPackages,
  createSeedQuestions,
  createSeedSettings,
  createSeedUsers,
  type SeedSettings
} from './seed.ts';

const dataDir = path.resolve(process.cwd(), 'data');
fs.mkdirSync(dataDir, { recursive: true });
const dbPath = path.resolve(dataDir, 'cbt.db');

export const db = new DatabaseSync(dbPath);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');

db.exec(`
  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL DEFAULT '',
    password_is_nisn INTEGER NOT NULL DEFAULT 1,
    pin_display TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    nis TEXT NOT NULL DEFAULT '',
    nisn TEXT NOT NULL DEFAULT '',
    class_name TEXT NOT NULL DEFAULT '',
    no_absen TEXT NOT NULL DEFAULT '',
    tempat_lahir TEXT NOT NULL DEFAULT '',
    tanggal_lahir TEXT NOT NULL DEFAULT '',
    email TEXT NOT NULL DEFAULT '',
    foto TEXT NOT NULL DEFAULT '',
    alamat TEXT NOT NULL DEFAULT '',
    no_hp TEXT NOT NULL DEFAULT '',
    jenis_kelamin TEXT NOT NULL DEFAULT '',
    status_siswa TEXT NOT NULL DEFAULT 'Aktif',
    wali_kelas TEXT NOT NULL DEFAULT '',
    guru_bk TEXT NOT NULL DEFAULT '',
    tahun_ajaran TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    extra_time_pct INTEGER NOT NULL DEFAULT 0,
    assigned_packages_json TEXT NOT NULL DEFAULT '[]',
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS packages (
    id TEXT PRIMARY KEY,
    data_json TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS questions (
    id TEXT PRIMARY KEY,
    package_id TEXT NOT NULL,
    data_json TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    student_id TEXT NOT NULL,
    package_id TEXT NOT NULL,
    data_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS results (
    id TEXT PRIMARY KEY,
    student_id TEXT NOT NULL,
    package_id TEXT NOT NULL,
    data_json TEXT NOT NULL,
    submitted_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS broadcasts (
    id TEXT PRIMARY KEY,
    data_json TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    role TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sync_config (
    id TEXT PRIMARY KEY,
    target_url TEXT NOT NULL DEFAULT '',
    mode TEXT NOT NULL DEFAULT 'config_and_data_keep_results',
    auto_sync INTEGER NOT NULL DEFAULT 0,
    remote_token TEXT NOT NULL DEFAULT '',
    remote_username TEXT NOT NULL DEFAULT '',
    last_sync_at TEXT NOT NULL DEFAULT '',
    last_sync_status TEXT NOT NULL DEFAULT '',
    last_sync_message TEXT NOT NULL DEFAULT ''
  );
`);

export interface DbUserRow {
  id: string;
  role: 'admin' | 'student';
  username: string;
  password_hash: string;
  password_is_nisn: number;
  pin_display: string;
  name: string;
  nis: string;
  nisn: string;
  class_name: string;
  no_absen: string;
  tempat_lahir: string;
  tanggal_lahir: string;
  email: string;
  foto: string;
  alamat: string;
  no_hp: string;
  jenis_kelamin: string;
  status_siswa: string;
  wali_kelas: string;
  guru_bk: string;
  tahun_ajaran: string;
  category: string;
  extra_time_pct: number;
  assigned_packages_json: string;
  sort_order: number;
}

export interface ApiUser {
  id: string;
  role: 'admin' | 'student';
  username: string;
  password: string;
  passwordIsNisn: boolean;
  pin: string;
  name: string;
  nis: string;
  nisn: string;
  className: string;
  noAbsen: string;
  tempatLahir: string;
  tanggalLahir: string;
  email: string;
  foto: string;
  alamat: string;
  noHp: string;
  jenisKelamin: string;
  statusSiswa: string;
  waliKelas: string;
  guruBk: string;
  tahunAjaran: string;
  category: string;
  extraTimePct: number;
  assignedPackages: string[];
}

export function hashPassword(plain: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(plain, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(plain: string, storedHash: string): boolean {
  if (!plain || !storedHash || !storedHash.includes(':')) return false;
  const [salt, expectedHex] = storedHash.split(':');
  if (!salt || !expectedHex) return false;
  const actualBuf = crypto.scryptSync(plain, salt, 64);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

export function sha256Hex(val: string): string {
  return crypto.createHash('sha256').update(val).digest('hex');
}

export function timingSafeEqualText(a: string, b: string): boolean {
  const bufA = crypto.createHash('sha256').update(a).digest();
  const bufB = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(bufA, bufB);
}

export function rowToApiUser(row: DbUserRow): ApiUser {
  let assigned: string[] = [];
  try {
    const parsed = JSON.parse(row.assigned_packages_json || '[]');
    if (Array.isArray(parsed)) assigned = parsed;
  } catch {
    assigned = [];
  }
  const isStudent = row.role === 'student';
  const isNisn = Boolean(row.password_is_nisn);
  return {
    id: row.id,
    role: row.role,
    username: row.username,
    password: isStudent ? (isNisn && row.nisn ? row.nisn : '••••••') : '••••••',
    passwordIsNisn: isNisn,
    pin: isStudent ? (isNisn && row.nisn ? row.nisn : row.pin_display || '') : '',
    name: row.name,
    nis: row.nis,
    nisn: row.nisn,
    className: row.class_name,
    noAbsen: row.no_absen,
    tempatLahir: row.tempat_lahir,
    tanggalLahir: row.tanggal_lahir,
    email: row.email,
    foto: row.foto,
    alamat: row.alamat,
    noHp: row.no_hp,
    jenisKelamin: row.jenis_kelamin,
    statusSiswa: row.status_siswa || 'Aktif',
    waliKelas: row.wali_kelas,
    guruBk: row.guru_bk,
    tahunAjaran: row.tahun_ajaran,
    category: row.category,
    extraTimePct: Number(row.extra_time_pct) || 0,
    assignedPackages: assigned
  };
}

export function getSettings(): SeedSettings {
  const row = db.prepare('SELECT value_json FROM settings WHERE key = ?').get('app') as
    | { value_json: string }
    | undefined;
  const def = createSeedSettings();
  if (!row) return def;
  try {
    return { ...def, ...JSON.parse(row.value_json) };
  } catch {
    return def;
  }
}

export function saveSettings(settings: Partial<SeedSettings>): SeedSettings {
  const merged = { ...getSettings(), ...settings };
  db.prepare(
    'INSERT INTO settings (key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json'
  ).run('app', JSON.stringify(merged));
  return merged;
}

export function getAllUserRows(): DbUserRow[] {
  return db
    .prepare('SELECT * FROM users ORDER BY sort_order ASC, rowid ASC')
    .all() as unknown as DbUserRow[];
}

export function getUserRowById(id: string): DbUserRow | undefined {
  return db.prepare('SELECT * FROM users WHERE id = ?').get(id) as unknown as DbUserRow | undefined;
}

export function getEnvAdminPasscode(): string {
  return String(process.env.ADMIN_PASSCODE || '').trim();
}

export function isAdminSetupRequired(): boolean {
  if (getEnvAdminPasscode().length > 0) return false;
  const adm = getUserRowById('adm_1');
  if (!adm) return true;
  return !adm.password_hash;
}

const PUBLIC_SNAPSHOT_FILENAME = 'cbt-published-snapshot.json';

export function getPublishedSnapshotCandidatePaths(): string[] {
  return [
    path.resolve(process.cwd(), 'public', PUBLIC_SNAPSHOT_FILENAME),
    path.resolve(process.cwd(), 'dist', PUBLIC_SNAPSHOT_FILENAME)
  ];
}

export function loadPublishedSnapshotFromDisk(): any | null {
  for (const filePath of getPublishedSnapshotCandidatePaths()) {
    try {
      if (!fs.existsSync(filePath)) continue;
      const raw = fs.readFileSync(filePath, 'utf8');
      if (!raw.trim()) continue;
      const parsed = JSON.parse(raw);
      if (
        parsed &&
        typeof parsed === 'object' &&
        parsed.settings &&
        Array.isArray(parsed.users) &&
        Array.isArray(parsed.packages)
      ) {
        return parsed;
      }
    } catch {
      // Ignore malformed candidate file and try next
    }
  }
  return null;
}

export function exportPublishedSnapshotToPublic(): {
  ok: boolean;
  exportedAt: string;
  sizeBytes: number;
  summary?: ReturnType<typeof getPublicSyncStatus>['summary'];
} {
  try {
    const snapshot = buildSyncSnapshot();
    const json = JSON.stringify(snapshot);
    const sizeBytes = Buffer.byteLength(json, 'utf8');
    const publicDir = path.resolve(process.cwd(), 'public');
    fs.mkdirSync(publicDir, { recursive: true });
    fs.writeFileSync(path.resolve(publicDir, PUBLIC_SNAPSHOT_FILENAME), json, 'utf8');

    const distDir = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distDir)) {
      try {
        fs.writeFileSync(path.resolve(distDir, PUBLIC_SNAPSHOT_FILENAME), json, 'utf8');
      } catch {
        // Ignore if dist is read-only
      }
    }

    return {
      ok: true,
      exportedAt: snapshot.exportedAt,
      sizeBytes,
      summary: getPublicSyncStatus().summary
    };
  } catch (err) {
    console.warn('Gagal menulis cbt-published-snapshot.json:', (err as any)?.message || err);
    return {
      ok: false,
      exportedAt: new Date().toISOString(),
      sizeBytes: 0
    };
  }
}

export function ensureSeeded(): void {
  const userCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number };
  const pkgCountRow = db.prepare('SELECT COUNT(*) AS cnt FROM packages').get() as { cnt: number };

  // On a brand new database (e.g., freshly published server), hydrate from committed repo snapshot if available
  if ((userCountRow?.cnt || 0) === 0 && (pkgCountRow?.cnt || 0) === 0) {
    const publishedSnap = loadPublishedSnapshotFromDisk();
    if (publishedSnap) {
      syncAdminFullState(publishedSnap, 'adm_1', { skipPublicExport: true });
      db.prepare(
        "UPDATE users SET category = 'Koordinator CBT' WHERE id = 'adm_1' AND category = 'Admin' AND class_name = 'Koordinator CBT'"
      ).run();
      return;
    }
  }

  const existingSettings = db.prepare('SELECT key FROM settings WHERE key = ?').get('app');
  if (!existingSettings) {
    saveSettings(createSeedSettings());
  }

  if ((userCountRow?.cnt || 0) === 0) {
    const seedUsers = createSeedUsers();
    const insertUser = db.prepare(`
      INSERT INTO users (
        id, role, username, password_hash, password_is_nisn, pin_display,
        name, nis, nisn, class_name, no_absen, tempat_lahir, tanggal_lahir,
        email, foto, alamat, no_hp, jenis_kelamin, status_siswa, wali_kelas,
        guru_bk, tahun_ajaran, category, extra_time_pct, assigned_packages_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    seedUsers.forEach((u, idx) => {
      const pwHash = u.role === 'student' && u.defaultPlainPassword && u.defaultPlainPassword !== u.nisn
        ? hashPassword(u.defaultPlainPassword)
        : '';
      const isNisn = u.role === 'student' ? 1 : 0;
      insertUser.run(
        u.id,
        u.role,
        u.username,
        pwHash,
        isNisn,
        u.pin || '',
        u.name,
        u.nis,
        u.nisn,
        u.className,
        u.noAbsen || '',
        u.tempatLahir || '',
        u.tanggalLahir || '',
        u.email || '',
        u.foto || '',
        u.alamat || '',
        u.noHp || '',
        u.jenisKelamin || '',
        u.statusSiswa || 'Aktif',
        u.waliKelas || '',
        u.guruBk || '',
        u.tahunAjaran || '2026/2027',
        u.category,
        u.extraTimePct,
        JSON.stringify(u.assignedPackages || []),
        idx
      );
    });
  } else {
    // Normalize any legacy seed or siswa<nis> accounts automatically to NIS / NISN
    const rows = getAllUserRows();
    const updateCred = db.prepare(`
      UPDATE users
      SET username = ?, password_hash = ?, password_is_nisn = 1, pin_display = ?, status_siswa = 'Aktif'
      WHERE id = ?
    `);
    rows.forEach((r) => {
      if (r.role === 'student' && r.nis && r.nisn) {
        const lowerUser = String(r.username || '').toLowerCase();
        const isLegacyUsername =
          ['ahmad', 'nadia', 'bagas', 'citra'].includes(lowerUser) ||
          lowerUser === `siswa${r.nis.toLowerCase()}`;
        if (isLegacyUsername) {
          const targetUsername = resolveUniqueUsername(r.nis, r.id);
          updateCred.run(targetUsername, '', r.nisn, r.id);
        }
      }
    });
  }

  if ((pkgCountRow?.cnt || 0) === 0) {
    const pkgs = createSeedPackages();
    const insPkg = db.prepare('INSERT INTO packages (id, data_json, sort_order) VALUES (?, ?, ?)');
    pkgs.forEach((p, idx) => insPkg.run(p.id, JSON.stringify(p), idx));

    const qs = createSeedQuestions();
    const insQ = db.prepare(
      'INSERT INTO questions (id, package_id, data_json, sort_order) VALUES (?, ?, ?, ?)'
    );
    qs.forEach((q, idx) => insQ.run(q.id, q.packageId, JSON.stringify(q), idx));
  } else {
    // Backfill default subject for seeded packages upgraded from older schema
    const defaultPkgSubjects = new Map(createSeedPackages().map((p) => [p.id, p.subject || '']));
    const existingPkgs = db.prepare('SELECT id, data_json FROM packages').all() as { id: string; data_json: string }[];
    const updPkg = db.prepare('UPDATE packages SET data_json = ? WHERE id = ?');
    existingPkgs.forEach((row) => {
      try {
        const parsed = JSON.parse(row.data_json);
        const fallbackSubj = defaultPkgSubjects.get(row.id);
        if (fallbackSubj && !String(parsed.subject || '').trim()) {
          parsed.subject = fallbackSubj;
          updPkg.run(JSON.stringify(parsed), row.id);
        }
      } catch {
        // ignore malformed row
      }
    });
  }

  // Keep primary coordinator category aligned with UI role preset
  db.prepare(
    "UPDATE users SET category = 'Koordinator CBT' WHERE id = 'adm_1' AND category = 'Admin' AND class_name = 'Koordinator CBT'"
  ).run();

  // Ensure repo snapshot exists on disk so Publish / Sync to GitHub carries current DB & settings
  const primaryPublicSnap = path.resolve(process.cwd(), 'public', PUBLIC_SNAPSHOT_FILENAME);
  if (!fs.existsSync(primaryPublicSnap)) {
    exportPublishedSnapshotToPublic();
  }
}

export function resolveUniqueUsername(desired: string, excludeUserId?: string): string {
  const base = String(desired || '').trim() || `user_${Date.now().toString(36)}`;
  let candidate = base;
  let suffix = 1;
  while (true) {
    const existing = db
      .prepare('SELECT id FROM users WHERE LOWER(username) = LOWER(?)')
      .get(candidate) as { id: string } | undefined;
    if (!existing || existing.id === excludeUserId) return candidate;
    suffix += 1;
    candidate = `${base}_${suffix}`;
  }
}

export function createAuthSession(userId: string, role: string): string {
  const rawToken = crypto.randomBytes(32).toString('hex');
  const tokenHash = sha256Hex(rawToken);
  const now = new Date();
  const expiresAt = new Date(now.getTime() + 1000 * 60 * 60 * 24 * 7); // 7 days
  db.prepare(
    'INSERT INTO auth_sessions (token_hash, user_id, role, expires_at, created_at) VALUES (?, ?, ?, ?, ?)'
  ).run(tokenHash, userId, role, expiresAt.toISOString(), now.toISOString());
  return rawToken;
}

export function verifyAuthToken(rawToken: string): DbUserRow | null {
  if (!rawToken) return null;
  const tokenHash = sha256Hex(rawToken);
  const sess = db
    .prepare('SELECT user_id, expires_at FROM auth_sessions WHERE token_hash = ?')
    .get(tokenHash) as { user_id: string; expires_at: string } | undefined;
  if (!sess) return null;
  if (new Date(sess.expires_at).getTime() <= Date.now()) {
    db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenHash);
    return null;
  }
  const user = getUserRowById(sess.user_id);
  return user || null;
}

export function revokeAuthToken(rawToken: string): void {
  if (!rawToken) return;
  db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(sha256Hex(rawToken));
}

export function getAllPackages(): any[] {
  const rows = db
    .prepare('SELECT data_json FROM packages ORDER BY sort_order ASC, rowid ASC')
    .all() as { data_json: string }[];
  return rows.map((r) => JSON.parse(r.data_json));
}

export function getAllQuestions(): any[] {
  const rows = db
    .prepare('SELECT data_json FROM questions ORDER BY sort_order ASC, rowid ASC')
    .all() as { data_json: string }[];
  return rows.map((r) => JSON.parse(r.data_json));
}

export function getAllSessions(): any[] {
  const rows = db
    .prepare('SELECT data_json FROM sessions ORDER BY updated_at DESC, rowid ASC')
    .all() as { data_json: string }[];
  return rows.map((r) => JSON.parse(r.data_json));
}

export function getAllResults(): any[] {
  const rows = db
    .prepare('SELECT data_json FROM results ORDER BY submitted_at DESC, rowid ASC')
    .all() as { data_json: string }[];
  return rows.map((r) => JSON.parse(r.data_json));
}

export function getAllBroadcasts(): any[] {
  const rows = db
    .prepare('SELECT data_json FROM broadcasts ORDER BY created_at ASC, rowid ASC')
    .all() as { data_json: string }[];
  return rows.map((r) => JSON.parse(r.data_json));
}

export function getFullAdminState() {
  return {
    settings: getSettings(),
    users: getAllUserRows().map(rowToApiUser),
    packages: getAllPackages(),
    questions: getAllQuestions(),
    sessions: getAllSessions(),
    results: getAllResults(),
    broadcasts: getAllBroadcasts()
  };
}

export function syncAdminFullState(
  payload: any,
  currentAdminId: string,
  options?: { skipPublicExport?: boolean }
): void {
  db.exec('BEGIN IMMEDIATE;');
  try {
    const prevSettings = getSettings();
    const prevAdm = getUserRowById('adm_1');

    if (payload.settings && typeof payload.settings === 'object') {
      const incomingCoord = String(payload.settings.coordinatorName || '').trim();
      const incomingAdm = Array.isArray(payload.users)
        ? payload.users.find((u: any) => u && u.id === 'adm_1')
        : null;
      const incomingAdmName = incomingAdm ? String(incomingAdm.name || '').trim() : '';

      if (incomingAdm && incomingAdmName && prevAdm) {
        const coordChanged = incomingCoord && incomingCoord !== prevSettings.coordinatorName;
        const admChanged = incomingAdmName !== prevAdm.name;
        if (admChanged && !coordChanged) {
          payload.settings.coordinatorName = incomingAdmName;
        } else if (coordChanged && !admChanged) {
          incomingAdm.name = incomingCoord;
        }
      }
      saveSettings(payload.settings);
    }

    if (Array.isArray(payload.users)) {
      const existingRows = getAllUserRows();
      const existingById = new Map(existingRows.map((r) => [r.id, r]));
      const incomingIds = new Set<string>();

      const upsertUser = db.prepare(`
        INSERT INTO users (
          id, role, username, password_hash, password_is_nisn, pin_display,
          name, nis, nisn, class_name, no_absen, tempat_lahir, tanggal_lahir,
          email, foto, alamat, no_hp, jenis_kelamin, status_siswa, wali_kelas,
          guru_bk, tahun_ajaran, category, extra_time_pct, assigned_packages_json, sort_order
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          role = excluded.role,
          username = excluded.username,
          password_hash = excluded.password_hash,
          password_is_nisn = excluded.password_is_nisn,
          pin_display = excluded.pin_display,
          name = excluded.name,
          nis = excluded.nis,
          nisn = excluded.nisn,
          class_name = excluded.class_name,
          no_absen = excluded.no_absen,
          tempat_lahir = excluded.tempat_lahir,
          tanggal_lahir = excluded.tanggal_lahir,
          email = excluded.email,
          foto = excluded.foto,
          alamat = excluded.alamat,
          no_hp = excluded.no_hp,
          jenis_kelamin = excluded.jenis_kelamin,
          status_siswa = excluded.status_siswa,
          wali_kelas = excluded.wali_kelas,
          guru_bk = excluded.guru_bk,
          tahun_ajaran = excluded.tahun_ajaran,
          category = excluded.category,
          extra_time_pct = excluded.extra_time_pct,
          assigned_packages_json = excluded.assigned_packages_json,
          sort_order = excluded.sort_order
      `);

      payload.users.forEach((u: any, idx: number) => {
        if (!u || !u.id) return;
        incomingIds.add(String(u.id));
        const prev = existingById.get(String(u.id));
        const role = u.role === 'admin' ? 'admin' : 'student';
        const nis = String(u.nis || '').trim();
        const nisn = String(u.nisn || '').trim();
        const desiredUser = String(u.username || (role === 'student' ? nis : '') || '').trim();
        const username = resolveUniqueUsername(desiredUser || String(u.id), String(u.id));

        const explicitPw =
          typeof u.newPassword === 'string' && u.newPassword.trim()
            ? u.newPassword.trim()
            : typeof u.password === 'string' &&
                u.password.trim() &&
                u.password.trim() !== '••••••'
              ? u.password.trim()
              : '';

        let pwHash = prev ? prev.password_hash : '';
        let pwIsNisn = prev ? prev.password_is_nisn : role === 'student' ? 1 : 0;
        let pinDisp = prev ? prev.pin_display : String(u.pin || '').trim();

        if (u.id === 'adm_1' && !u.newPassword) {
          // Preserve adm_1 password hash during generic state sync
          pwHash = prev ? prev.password_hash : '';
          pwIsNisn = 0;
        } else if (explicitPw) {
          if (
            prev &&
            role === 'student' &&
            prev.password_is_nisn === 1 &&
            explicitPw === nisn &&
            prev.nisn === nisn
          ) {
            pwHash = prev.password_hash;
            pwIsNisn = 1;
            pinDisp = nisn;
          } else if (role === 'student' && nisn && explicitPw === nisn) {
            // NISN default login verifies in constant time without blocking event loop with 1000+ scryptSync calls
            pwHash = '';
            pwIsNisn = 1;
            pinDisp = nisn;
          } else {
            pwHash = hashPassword(explicitPw);
            pwIsNisn = role === 'student' && nisn && explicitPw === nisn ? 1 : 0;
            pinDisp = role === 'student' ? String(u.pin || explicitPw) : '';
          }
        } else if (!prev && role === 'student') {
          const customPin = u.passwordIsNisn === false ? String(u.pin || '').trim() : '';
          if (customPin) {
            pwHash = hashPassword(customPin);
            pwIsNisn = 0;
            pinDisp = customPin;
          } else if (nisn) {
            pwHash = '';
            pwIsNisn = 1;
            pinDisp = nisn;
          } else {
            const fallbackPw = String(u.pin || '').trim() || nis || '123456';
            pwHash = hashPassword(fallbackPw);
            pwIsNisn = 0;
            pinDisp = fallbackPw;
          }
        } else if (prev && role === 'student' && prev.password_is_nisn === 1 && nisn && prev.nisn !== nisn) {
          pwHash = '';
          pwIsNisn = 1;
          pinDisp = nisn;
        }

        upsertUser.run(
          String(u.id),
          role,
          username,
          pwHash,
          pwIsNisn,
          pinDisp,
          String(u.name || ''),
          nis,
          nisn,
          String(u.className || ''),
          String(u.noAbsen || ''),
          String(u.tempatLahir || ''),
          String(u.tanggalLahir || ''),
          String(u.email || ''),
          String(u.foto || ''),
          String(u.alamat || ''),
          String(u.noHp || ''),
          String(u.jenisKelamin || ''),
          String(u.statusSiswa || 'Aktif'),
          String(u.waliKelas || ''),
          String(u.guruBk || ''),
          String(u.tahunAjaran || ''),
          String(u.category || (role === 'admin' ? 'Admin' : 'Saintek')),
          Number(u.extraTimePct) || 0,
          JSON.stringify(Array.isArray(u.assignedPackages) ? u.assignedPackages : []),
          idx
        );
      });

      const delUser = db.prepare('DELETE FROM users WHERE id = ?');
      const delAuth = db.prepare('DELETE FROM auth_sessions WHERE user_id = ?');
      existingRows.forEach((r) => {
        if (!incomingIds.has(r.id) && r.id !== currentAdminId && r.id !== 'adm_1') {
          delUser.run(r.id);
          delAuth.run(r.id);
        }
      });
    }

    if (Array.isArray(payload.packages)) {
      db.prepare('DELETE FROM packages').run();
      const insPkg = db.prepare('INSERT INTO packages (id, data_json, sort_order) VALUES (?, ?, ?)');
      payload.packages.forEach((p: any, idx: number) => {
        if (p && p.id) insPkg.run(String(p.id), JSON.stringify(p), idx);
      });
    }

    if (Array.isArray(payload.questions)) {
      db.prepare('DELETE FROM questions').run();
      const insQ = db.prepare(
        'INSERT INTO questions (id, package_id, data_json, sort_order) VALUES (?, ?, ?, ?)'
      );
      payload.questions.forEach((q: any, idx: number) => {
        if (q && q.id) insQ.run(String(q.id), String(q.packageId || ''), JSON.stringify(q), idx);
      });
    }

    if (Array.isArray(payload.sessions)) {
      db.prepare('DELETE FROM sessions').run();
      const insS = db.prepare(
        'INSERT INTO sessions (id, student_id, package_id, data_json, updated_at) VALUES (?, ?, ?, ?, ?)'
      );
      payload.sessions.forEach((s: any) => {
        if (s && s.id) {
          insS.run(
            String(s.id),
            String(s.studentId || ''),
            String(s.packageId || ''),
            JSON.stringify(s),
            String(s.updatedAt || new Date().toISOString())
          );
        }
      });
    }

    if (Array.isArray(payload.results)) {
      db.prepare('DELETE FROM results').run();
      const insR = db.prepare(
        'INSERT INTO results (id, student_id, package_id, data_json, submitted_at) VALUES (?, ?, ?, ?, ?)'
      );
      payload.results.forEach((r: any) => {
        if (r && r.id) {
          insR.run(
            String(r.id),
            String(r.studentId || ''),
            String(r.packageId || ''),
            JSON.stringify(r),
            String(r.submittedAt || new Date().toISOString())
          );
        }
      });
    }

    if (Array.isArray(payload.broadcasts)) {
      db.prepare('DELETE FROM broadcasts').run();
      const insB = db.prepare(
        'INSERT INTO broadcasts (id, data_json, created_at) VALUES (?, ?, ?)'
      );
      payload.broadcasts.forEach((b: any) => {
        if (b && b.id) {
          insB.run(
            String(b.id),
            JSON.stringify(b),
            String(b.createdAt || new Date().toISOString())
          );
        }
      });
    }

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  if (!options?.skipPublicExport) {
    exportPublishedSnapshotToPublic();
  }
}

export type SyncImportMode =
  | 'config_and_data_keep_results'
  | 'full_overwrite'
  | 'merge_results_only';

export interface SyncConfigRecord {
  targetUrl: string;
  mode: SyncImportMode;
  autoSync: boolean;
  remoteToken: string;
  remoteUsername: string;
  lastSyncAt: string;
  lastSyncStatus: string;
  lastSyncMessage: string;
}

export function getSyncConfig(): SyncConfigRecord {
  const row = db.prepare('SELECT * FROM sync_config WHERE id = ?').get('default') as
    | {
        target_url: string;
        mode: string;
        auto_sync: number;
        remote_token: string;
        remote_username: string;
        last_sync_at: string;
        last_sync_status: string;
        last_sync_message: string;
      }
    | undefined;
  const rawMode = row?.mode || 'config_and_data_keep_results';
  const mode: SyncImportMode =
    rawMode === 'full_overwrite' || rawMode === 'merge_results_only'
      ? rawMode
      : 'config_and_data_keep_results';
  return {
    targetUrl: row?.target_url || '',
    mode,
    autoSync: Boolean(row?.auto_sync),
    remoteToken: row?.remote_token || '',
    remoteUsername: row?.remote_username || '',
    lastSyncAt: row?.last_sync_at || '',
    lastSyncStatus: row?.last_sync_status || '',
    lastSyncMessage: row?.last_sync_message || ''
  };
}

export function saveSyncConfig(patch: Partial<SyncConfigRecord>): SyncConfigRecord {
  const cur = getSyncConfig();
  const next: SyncConfigRecord = {
    targetUrl: patch.targetUrl !== undefined ? patch.targetUrl : cur.targetUrl,
    mode: patch.mode !== undefined ? patch.mode : cur.mode,
    autoSync: patch.autoSync !== undefined ? patch.autoSync : cur.autoSync,
    remoteToken: patch.remoteToken !== undefined ? patch.remoteToken : cur.remoteToken,
    remoteUsername: patch.remoteUsername !== undefined ? patch.remoteUsername : cur.remoteUsername,
    lastSyncAt: patch.lastSyncAt !== undefined ? patch.lastSyncAt : cur.lastSyncAt,
    lastSyncStatus: patch.lastSyncStatus !== undefined ? patch.lastSyncStatus : cur.lastSyncStatus,
    lastSyncMessage: patch.lastSyncMessage !== undefined ? patch.lastSyncMessage : cur.lastSyncMessage
  };
  db.prepare(`
    INSERT INTO sync_config (
      id, target_url, mode, auto_sync, remote_token, remote_username,
      last_sync_at, last_sync_status, last_sync_message
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(id) DO UPDATE SET
      target_url = excluded.target_url,
      mode = excluded.mode,
      auto_sync = excluded.auto_sync,
      remote_token = excluded.remote_token,
      remote_username = excluded.remote_username,
      last_sync_at = excluded.last_sync_at,
      last_sync_status = excluded.last_sync_status,
      last_sync_message = excluded.last_sync_message
  `).run(
    'default',
    next.targetUrl,
    next.mode,
    next.autoSync ? 1 : 0,
    next.remoteToken,
    next.remoteUsername,
    next.lastSyncAt,
    next.lastSyncStatus,
    next.lastSyncMessage
  );
  return next;
}

export function getPublicSyncStatus() {
  const cfg = getSyncConfig();
  const users = getAllUserRows();
  const packages = getAllPackages();
  const questions = getAllQuestions();
  const results = getAllResults();
  const sessions = getAllSessions();
  const broadcasts = getAllBroadcasts();
  const readyPackages = packages.filter(
    (p) => p.launched !== false && questions.some((q) => q.packageId === p.id)
  ).length;
  return {
    targetUrl: cfg.targetUrl,
    mode: cfg.mode,
    autoSync: cfg.autoSync,
    connected: Boolean(cfg.remoteToken && cfg.targetUrl),
    remoteUsername: cfg.remoteUsername,
    lastSyncAt: cfg.lastSyncAt,
    lastSyncStatus: cfg.lastSyncStatus,
    lastSyncMessage: cfg.lastSyncMessage,
    summary: {
      students: users.filter((u) => u.role === 'student').length,
      admins: users.filter((u) => u.role === 'admin').length,
      packages: packages.length,
      readyPackages,
      draftPackages: Math.max(0, packages.length - readyPackages),
      questions: questions.length,
      results: results.length,
      sessions: sessions.length,
      broadcasts: broadcasts.length
    }
  };
}

export function buildSyncSnapshot() {
  const full = getFullAdminState();
  return {
    version: 1,
    exportedAt: new Date().toISOString(),
    ...full
  };
}

export function applySyncSnapshot(
  snapshot: any,
  mode: SyncImportMode,
  currentAdminId: string
): { appliedMode: SyncImportMode; summary: ReturnType<typeof getPublicSyncStatus>['summary'] } {
  if (!snapshot || typeof snapshot !== 'object') {
    throw new Error('Format snapshot sinkronisasi tidak valid.');
  }

  const incomingResults = Array.isArray(snapshot.results) ? snapshot.results : [];
  const incomingSessions = Array.isArray(snapshot.sessions) ? snapshot.sessions : [];

  if (mode === 'full_overwrite') {
    syncAdminFullState(snapshot, currentAdminId);
    return { appliedMode: mode, summary: getPublicSyncStatus().summary };
  }

  if (mode === 'merge_results_only') {
    db.exec('BEGIN IMMEDIATE;');
    try {
      const existingResults = getAllResults();
      const resultByPair = new Map<string, any>();
      existingResults.forEach((r) => {
        const key = `${r.studentId || ''}::${r.packageId || ''}`;
        resultByPair.set(key, r);
      });
      const upsertRes = db.prepare(
        `INSERT INTO results (id, student_id, package_id, data_json, submitted_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, submitted_at = excluded.submitted_at`
      );
      incomingResults.forEach((r: any) => {
        if (!r || !r.id) return;
        const key = `${r.studentId || ''}::${r.packageId || ''}`;
        const prev = resultByPair.get(key);
        if (!prev || new Date(r.submittedAt || 0).getTime() >= new Date(prev.submittedAt || 0).getTime()) {
          const targetId = prev ? prev.id : String(r.id);
          const mergedRec = { ...r, id: targetId };
          upsertRes.run(
            targetId,
            String(mergedRec.studentId || ''),
            String(mergedRec.packageId || ''),
            JSON.stringify(mergedRec),
            String(mergedRec.submittedAt || new Date().toISOString())
          );
        }
      });

      const existingSessions = getAllSessions();
      const sessByPair = new Map<string, any>();
      existingSessions.forEach((s) => {
        const key = `${s.studentId || ''}::${s.packageId || ''}`;
        sessByPair.set(key, s);
      });
      const upsertSess = db.prepare(
        `INSERT INTO sessions (id, student_id, package_id, data_json, updated_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at`
      );
      incomingSessions.forEach((s: any) => {
        if (!s || !s.id) return;
        const key = `${s.studentId || ''}::${s.packageId || ''}`;
        const prev = sessByPair.get(key);
        if (!prev || new Date(s.updatedAt || 0).getTime() >= new Date(prev.updatedAt || 0).getTime()) {
          const targetId = prev ? prev.id : String(s.id);
          const mergedSess = { ...s, id: targetId };
          upsertSess.run(
            targetId,
            String(mergedSess.studentId || ''),
            String(mergedSess.packageId || ''),
            JSON.stringify(mergedSess),
            String(mergedSess.updatedAt || new Date().toISOString())
          );
        }
      });

      db.exec('COMMIT;');
    } catch (err) {
      db.exec('ROLLBACK;');
      throw err;
    }
    exportPublishedSnapshotToPublic();
    return { appliedMode: mode, summary: getPublicSyncStatus().summary };
  }

  // Default: config_and_data_keep_results
  const existingResults = getAllResults();
  const mergedResultMap = new Map<string, any>();
  existingResults.forEach((r) => {
    const key = `${r.studentId || ''}::${r.packageId || ''}`;
    mergedResultMap.set(key, r);
  });
  incomingResults.forEach((r: any) => {
    if (!r || !r.id) return;
    const key = `${r.studentId || ''}::${r.packageId || ''}`;
    const prev = mergedResultMap.get(key);
    if (!prev) {
      mergedResultMap.set(key, r);
    } else if (new Date(r.submittedAt || 0).getTime() > new Date(prev.submittedAt || 0).getTime()) {
      mergedResultMap.set(key, { ...r, id: prev.id });
    }
  });

  const existingSessions = getAllSessions();
  const mergedSessionMap = new Map<string, any>();
  existingSessions.forEach((s) => {
    const key = `${s.studentId || ''}::${s.packageId || ''}`;
    mergedSessionMap.set(key, s);
  });
  incomingSessions.forEach((s: any) => {
    if (!s || !s.id) return;
    const key = `${s.studentId || ''}::${s.packageId || ''}`;
    const prev = mergedSessionMap.get(key);
    if (!prev) {
      mergedSessionMap.set(key, s);
    } else if (new Date(s.updatedAt || 0).getTime() > new Date(prev.updatedAt || 0).getTime()) {
      mergedSessionMap.set(key, { ...s, id: prev.id });
    }
  });

  syncAdminFullState(
    {
      settings: snapshot.settings,
      users: snapshot.users,
      packages: snapshot.packages,
      questions: snapshot.questions,
      broadcasts: snapshot.broadcasts,
      results: Array.from(mergedResultMap.values()),
      sessions: Array.from(mergedSessionMap.values())
    },
    currentAdminId
  );

  return { appliedMode: 'config_and_data_keep_results', summary: getPublicSyncStatus().summary };
}

export function activateStudentsToNisNisn(studentIds?: string[]): {
  updatedCount: number;
  users: ApiUser[];
} {
  const rows = getAllUserRows().filter((r) => r.role === 'student');
  const targetSet =
    Array.isArray(studentIds) && studentIds.length > 0 ? new Set(studentIds) : null;
  let updatedCount = 0;

  db.exec('BEGIN IMMEDIATE;');
  try {
    const upd = db.prepare(`
      UPDATE users
      SET username = ?, password_hash = ?, password_is_nisn = 1, pin_display = ?, status_siswa = 'Aktif', nis = ?, nisn = ?
      WHERE id = ?
    `);
    rows.forEach((r, idx) => {
      if (targetSet && !targetSet.has(r.id)) return;
      const nis = String(r.nis || '').trim() || String(24001 + idx);
      const nisn = String(r.nisn || '').trim() || nis;
      const username = resolveUniqueUsername(nis, r.id);
      upd.run(username, '', nisn, nis, nisn, r.id);
      updatedCount += 1;
    });
    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  exportPublishedSnapshotToPublic();
  return {
    updatedCount,
    users: getAllUserRows().map(rowToApiUser)
  };
}

export function resetDatabaseToSeedPreservingAdmin(): void {
  const admRow = getUserRowById('adm_1');
  const preservedHash = admRow ? admRow.password_hash : '';

  db.exec('BEGIN IMMEDIATE;');
  try {
    db.prepare('DELETE FROM users').run();
    db.prepare('DELETE FROM packages').run();
    db.prepare('DELETE FROM questions').run();
    db.prepare('DELETE FROM sessions').run();
    db.prepare('DELETE FROM results').run();
    db.prepare('DELETE FROM broadcasts').run();

    saveSettings(createSeedSettings());

    const seedUsers = createSeedUsers();
    const insUser = db.prepare(`
      INSERT INTO users (
        id, role, username, password_hash, password_is_nisn, pin_display,
        name, nis, nisn, class_name, no_absen, tempat_lahir, tanggal_lahir,
        email, foto, alamat, no_hp, jenis_kelamin, status_siswa, wali_kelas,
        guru_bk, tahun_ajaran, category, extra_time_pct, assigned_packages_json, sort_order
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    seedUsers.forEach((u, idx) => {
      const pwHash =
        u.id === 'adm_1'
          ? preservedHash
          : u.role === 'student' && u.defaultPlainPassword
            ? hashPassword(u.defaultPlainPassword)
            : '';
      insUser.run(
        u.id,
        u.role,
        u.username,
        pwHash,
        u.role === 'student' ? 1 : 0,
        u.pin || '',
        u.name,
        u.nis,
        u.nisn,
        u.className,
        u.noAbsen || '',
        u.tempatLahir || '',
        u.tanggalLahir || '',
        u.email || '',
        u.foto || '',
        u.alamat || '',
        u.noHp || '',
        u.jenisKelamin || '',
        u.statusSiswa || 'Aktif',
        u.waliKelas || '',
        u.guruBk || '',
        u.tahunAjaran || '2026/2027',
        u.category,
        u.extraTimePct,
        JSON.stringify(u.assignedPackages || []),
        idx
      );
    });

    const insPkg = db.prepare('INSERT INTO packages (id, data_json, sort_order) VALUES (?, ?, ?)');
    createSeedPackages().forEach((p, idx) => insPkg.run(p.id, JSON.stringify(p), idx));

    const insQ = db.prepare(
      'INSERT INTO questions (id, package_id, data_json, sort_order) VALUES (?, ?, ?, ?)'
    );
    createSeedQuestions().forEach((q, idx) => insQ.run(q.id, q.packageId, JSON.stringify(q), idx));

    db.exec('COMMIT;');
  } catch (err) {
    db.exec('ROLLBACK;');
    throw err;
  }

  exportPublishedSnapshotToPublic();
}

// --- Shared CBT Domain Logic (Targeting, Schedule, Scoring) ---
export function isPackageKeyVisible(pkg: any, settings: SeedSettings): boolean {
  if (pkg && (pkg.showKey === 'show' || pkg.showKey === true)) return true;
  if (pkg && (pkg.showKey === 'hide' || pkg.showKey === false)) return false;
  return Boolean(settings.showKeyToStudent);
}

export function isStudentTargetedByPackage(pkg: any, stu: ApiUser): boolean {
  if (!pkg || !stu) return false;
  const mode = pkg.targetMode || 'MANUAL';
  if (mode === 'ALL') return true;
  if (mode === 'CUSTOM') {
    const clsList: string[] = Array.isArray(pkg.targetClasses) ? pkg.targetClasses : [];
    const stuList: string[] = Array.isArray(pkg.targetStudentIds) ? pkg.targetStudentIds : [];
    const stuCls = String(stu.className || '').trim().toLowerCase();
    const matchCls = clsList.some((c) => String(c || '').trim().toLowerCase() === stuCls);
    const matchStu = stuList.includes(stu.id);
    return matchCls || matchStu;
  }
  return Array.isArray(stu.assignedPackages) && stu.assignedPackages.includes(pkg.id);
}

export function isQuestionVisibleToStudent(q: any, stu: ApiUser): boolean {
  if (!q || !stu) return true;
  const hasCls = Array.isArray(q.targetClasses) && q.targetClasses.length > 0;
  const hasStu = Array.isArray(q.targetStudentIds) && q.targetStudentIds.length > 0;
  if (!hasCls && !hasStu) return true;
  const stuCls = String(stu.className || '').trim().toLowerCase();
  const matchCls =
    hasCls && q.targetClasses.some((c: string) => String(c || '').trim().toLowerCase() === stuCls);
  const matchStu = hasStu && q.targetStudentIds.includes(stu.id);
  return matchCls || matchStu;
}

function parseTimeToSeconds(hhmm: string, fallback: number): number {
  const parts = String(hhmm || '').split(':');
  const h = Number(parts[0]);
  const m = Number(parts[1]);
  if (!Number.isFinite(h) || !Number.isFinite(m) || h < 0 || h > 23 || m < 0 || m > 59) {
    return fallback;
  }
  return h * 3600 + m * 60;
}

export function getPackageWindowMinutes(pkg: any): number {
  const startSec = parseTimeToSeconds(pkg?.startTime || '06:00', 6 * 3600);
  const endSec = parseTimeToSeconds(pkg?.endTime || '23:59', 23 * 3600 + 59 * 60);
  if (endSec > startSec) return Math.max(1, Math.round((endSec - startSec) / 60));
  if (endSec < startSec) return Math.max(1, Math.round((86400 - startSec + endSec) / 60));
  return Math.max(1, Number(pkg?.duration) || 40);
}

export function computeScheduleRemainingSeconds(pkg: any, extraTimePct = 0): number {
  const d = new Date();
  const nowSec = d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds();
  const startSec = parseTimeToSeconds(pkg?.startTime || '00:00', 0);
  const endSec = parseTimeToSeconds(pkg?.endTime || '23:59', 23 * 3600 + 59 * 60);
  const pct = Math.max(0, Number(extraTimePct) || 0) / 100;

  if (startSec < endSec) {
    if (nowSec < startSec) return 0;
    const windowSec = endSec - startSec;
    const extraSec = Math.round(windowSec * pct);
    return Math.max(0, endSec + extraSec - nowSec);
  }
  if (startSec > endSec) {
    const windowSec = 86400 - startSec + endSec;
    const extraSec = Math.round(windowSec * pct);
    if (nowSec >= startSec) {
      return Math.max(0, (86400 - nowSec) + endSec + extraSec);
    }
    if (nowSec < endSec + extraSec) {
      return Math.max(0, endSec + extraSec - nowSec);
    }
    return 0;
  }
  return 0;
}

export function isScheduleOpen(pkg: any): boolean {
  const d = new Date();
  const nowSec = d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds();
  const startSec = parseTimeToSeconds(pkg?.startTime || '00:00', 0);
  const endSec = parseTimeToSeconds(pkg?.endTime || '23:59', 23 * 3600 + 59 * 60);

  if (pkg?.timerMode === 'schedule') {
    if (startSec < endSec) return nowSec >= startSec && nowSec < endSec;
    if (startSec > endSec) return nowSec >= startSec || nowSec < endSec;
    return false;
  }

  const now = String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  const start = pkg?.startTime || '00:00';
  const end = pkg?.endTime || '23:59';
  if (start <= end) return now >= start && now <= end;
  return now >= start || now <= end;
}

export function isQuestionAnswered(q: any, ans: any): boolean {
  if (ans === undefined || ans === null) return false;
  if (q.type === 'PG_SINGLE' || q.type === 'ANALYTICAL') return typeof ans === 'number';
  if (q.type === 'PG_COMPLEX') return Array.isArray(ans) && ans.length > 0;
  if (q.type === 'TRUE_FALSE') return Array.isArray(ans) && ans.some((v) => v === true || v === false);
  if (q.type === 'MATCHING') {
    return Array.isArray(ans) && ans.some((v) => v !== '' && v !== null && v !== undefined);
  }
  return false;
}

export function gradeQuestion(q: any, ans: any): number {
  if (!isQuestionAnswered(q, ans)) return 0;
  if (q.type === 'PG_SINGLE' || q.type === 'ANALYTICAL') {
    return ans === q.answer ? 1 : 0;
  }
  if (q.type === 'PG_COMPLEX') {
    const correctSet: number[] = Array.isArray(q.answer) ? q.answer : [];
    if (correctSet.length === 0) return 0;
    const selected: number[] = Array.isArray(ans) ? ans : [];
    const correctHits = selected.filter((idx) => correctSet.includes(idx)).length;
    const wrongHits = selected.filter((idx) => !correctSet.includes(idx)).length;
    const raw = (correctHits - 0.5 * wrongHits) / correctSet.length;
    return Math.max(0, Math.min(1, raw));
  }
  if (q.type === 'TRUE_FALSE') {
    const stmts: any[] = q.statements || [];
    if (stmts.length === 0) return 0;
    let hits = 0;
    stmts.forEach((st, idx) => {
      if (ans[idx] === st.answer) hits += 1;
    });
    return hits / stmts.length;
  }
  if (q.type === 'MATCHING') {
    const pairs: any[] = q.pairs || [];
    if (pairs.length === 0) return 0;
    let hits = 0;
    pairs.forEach((p, idx) => {
      if (ans[idx] === p.right) hits += 1;
    });
    return hits / pairs.length;
  }
  return 0;
}

export function computeExamResult(questions: any[], answers: Record<string, any>) {
  let totalPoints = 0;
  const breakdown = questions.map((q) => {
    const pts = gradeQuestion(q, answers[q.id]);
    totalPoints += pts;
    return { questionId: q.id, earned: Number(pts.toFixed(2)) };
  });
  const finalScore =
    questions.length > 0 ? Number(((totalPoints / questions.length) * 100).toFixed(1)) : 0;
  return { score: finalScore, breakdown };
}

export function sanitizeQuestionForExam(q: any) {
  const clone = JSON.parse(JSON.stringify(q));
  delete clone.answer;
  delete clone.explanation;
  if (Array.isArray(clone.statements)) {
    clone.statements = clone.statements.map((st: any) => ({
      text: st.text,
      image: st.image || ''
    }));
  }
  return clone;
}
