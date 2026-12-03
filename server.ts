import 'dotenv/config';
import express, { type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import {
  activateStudentsToNisNisn,
  applySyncSnapshot,
  buildSyncSnapshot,
  computeExamResult,
  computeScheduleRemainingSeconds,
  createAuthSession,
  db,
  ensureSeeded,
  exportPublishedSnapshotToPublic,
  getAllBroadcasts,
  getAllPackages,
  getPackageWindowMinutes,
  getAllQuestions,
  getAllResults,
  getAllSessions,
  getAllUserRows,
  getEnvAdminPasscode,
  getFullAdminState,
  getPublicSyncStatus,
  getSettings,
  getSyncConfig,
  getUserRowById,
  hashPassword,
  isAdminSetupRequired,
  isPackageKeyVisible,
  isQuestionVisibleToStudent,
  isScheduleOpen,
  isStudentTargetedByPackage,
  resetDatabaseToSeedPreservingAdmin,
  resolveUniqueUsername,
  revokeAuthToken,
  rowToApiUser,
  sanitizeQuestionForExam,
  saveSyncConfig,
  syncAdminFullState,
  timingSafeEqualText,
  verifyAuthToken,
  verifyPassword,
  type DbUserRow,
  type SyncImportMode
} from './server/db.ts';

interface AuthedRequest extends Request {
  authUser?: DbUserRow;
  authToken?: string;
}

ensureSeeded();

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.set('trust proxy', true);
app.use(express.json({ limit: '25mb' }));
app.use('/api', (req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
});

function extractBearerToken(req: Request): string {
  const authHeader = String(req.headers.authorization || '');
  if (authHeader.toLowerCase().startsWith('bearer ')) {
    return authHeader.slice(7).trim();
  }
  return '';
}

function requireAuth(req: AuthedRequest, res: Response, next: NextFunction): void {
  const token = extractBearerToken(req);
  const user = verifyAuthToken(token);
  if (!user) {
    res.status(401).json({ error: 'UNAUTHORIZED', message: 'Sesi tidak valid atau telah berakhir. Silakan masuk ulang.' });
    return;
  }
  req.authUser = user;
  req.authToken = token;
  next();
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  requireAuth(req, res, () => {
    if (!req.authUser || req.authUser.role !== 'admin') {
      res.status(403).json({ error: 'FORBIDDEN', message: 'Akses ditolak. Khusus Guru / Admin CBT.' });
      return;
    }
    next();
  });
}

// ============================================================================
// PUBLIC & AUTH ROUTES
// ============================================================================
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, status: 'healthy', timestamp: new Date().toISOString() });
});

app.get('/api/public/bootstrap', (_req, res) => {
  const settings = getSettings();
  const showDemoLogin = Boolean(settings.showDemoLogin);
  const rows = showDemoLogin ? getAllUserRows() : [];
  const demoIds = new Set(['stu_1', 'stu_2', 'stu_3']);
  const demoStudents = showDemoLogin
    ? rows
        .filter((r) => r.role === 'student' && demoIds.has(r.id) && (r.status_siswa || 'Aktif').toLowerCase() === 'aktif')
        .map((r) => ({
          id: r.id,
          name: r.name,
          nis: r.nis,
          className: r.class_name,
          category: r.category,
          extraTimePct: Number(r.extra_time_pct) || 0
        }))
    : [];

  res.json({
    settings: {
      schoolName: settings.schoolName,
      academicYear: settings.academicYear,
      schoolAddress: settings.schoolAddress,
      principalName: settings.principalName,
      principalNip: settings.principalNip,
      coordinatorName: settings.coordinatorName,
      siteTitle: settings.siteTitle,
      siteIcon: settings.siteIcon,
      faviconUrl: settings.faviconUrl,
      showDemoLogin,
      subjects: Array.isArray(settings.subjects) ? settings.subjects : []
    },
    adminSetupRequired: isAdminSetupRequired(),
    demoStudents
  });
});

app.post('/api/auth/claim-admin', (req, res) => {
  if (!isAdminSetupRequired()) {
    res.status(409).json({
      error: 'ALREADY_CLAIMED',
      message: 'Sandi admin sudah dikonfigurasi. Gunakan form login seperti biasa.'
    });
    return;
  }
  const password = String(req.body?.password || '').trim();
  if (password.length < 3) {
    res.status(400).json({ error: 'INVALID_PASSWORD', message: 'Kata sandi admin minimal 3 karakter.' });
    return;
  }

  const adm = getUserRowById('adm_1');
  if (!adm) {
    res.status(404).json({ error: 'ADMIN_NOT_FOUND', message: 'Akun admin utama tidak ditemukan.' });
    return;
  }

  const pwHash = hashPassword(password);
  const result = db
    .prepare("UPDATE users SET password_hash = ? WHERE id = 'adm_1' AND (password_hash = '' OR password_hash IS NULL)")
    .run(pwHash);

  if (result.changes === 0) {
    res.status(409).json({
      error: 'ALREADY_CLAIMED',
      message: 'Sandi admin sudah diklaim sebelumnya.'
    });
    return;
  }

  const freshAdm = getUserRowById('adm_1')!;
  const token = createAuthSession(freshAdm.id, freshAdm.role);
  res.json({ token, user: rowToApiUser(freshAdm) });
});

app.post('/api/auth/login', (req, res) => {
  const identifier = String(req.body?.identifier || '').trim().toLowerCase();
  const password = String(req.body?.password || '');

  if (!identifier || !password) {
    res.status(400).json({
      error: 'MISSING_CREDENTIALS',
      message: 'Masukkan NIS / Username dan kata sandi terlebih dahulu.'
    });
    return;
  }

  const rows = getAllUserRows();
  const candidates = rows.filter((u) => {
    const uname = String(u.username || '').toLowerCase();
    const nis = String(u.nis || '').toLowerCase();
    const nisn = String(u.nisn || '').toLowerCase();
    return (
      uname === identifier ||
      (u.role === 'student' && nis && nis !== '-' && nis === identifier) ||
      (u.role === 'student' && nisn && nisn !== '-' && nisn === identifier)
    );
  });

  if (candidates.length === 0) {
    res.status(401).json({
      error: 'INVALID_CREDENTIALS',
      message: 'Identitas atau kata sandi tidak valid. Periksa NIS/Username dan NISN/Sandi Anda.'
    });
    return;
  }

  const envAdminPasscode = getEnvAdminPasscode();
  let matchedUser: DbUserRow | null = null;
  let setupNeeded = false;
  let inactiveStudent = false;

  for (const u of candidates) {
    if (u.id === 'adm_1') {
      if (envAdminPasscode.length > 0) {
        if (timingSafeEqualText(password, envAdminPasscode)) {
          matchedUser = u;
          break;
        }
      } else if (!u.password_hash) {
        setupNeeded = true;
      } else if (verifyPassword(password, u.password_hash)) {
        matchedUser = u;
        break;
      }
    } else if (u.role === 'admin') {
      if (u.password_hash && verifyPassword(password, u.password_hash)) {
        matchedUser = u;
        break;
      }
    } else {
      const statusLower = String(u.status_siswa || 'Aktif').trim().toLowerCase();
      if (statusLower !== 'aktif') {
        inactiveStudent = true;
        continue;
      }
      const matchesStoredHash = u.password_hash ? verifyPassword(password, u.password_hash) : false;
      const matchesNisnDefault = Boolean(u.password_is_nisn) && Boolean(u.nisn) && timingSafeEqualText(password, u.nisn);
      if (matchesStoredHash || matchesNisnDefault) {
        matchedUser = u;
        break;
      }
    }
  }

  if (setupNeeded && !matchedUser) {
    res.status(403).json({
      error: 'ADMIN_SETUP_REQUIRED',
      message: 'Sandi admin belum diatur. Silakan atur sandi admin pertama kali.'
    });
    return;
  }

  if (inactiveStudent && !matchedUser) {
    res.status(403).json({
      error: 'ACCOUNT_INACTIVE',
      message: 'Akun siswa belum aktif atau berstatus Nonaktif. Hubungi pengawas atau admin.'
    });
    return;
  }

  if (!matchedUser) {
    res.status(401).json({
      error: 'INVALID_CREDENTIALS',
      message: 'Identitas atau kata sandi tidak valid. Untuk siswa gunakan User: NIS dan Sandi: NISN.'
    });
    return;
  }

  const token = createAuthSession(matchedUser.id, matchedUser.role);
  res.json({ token, user: rowToApiUser(matchedUser) });
});

app.post('/api/auth/demo-student', (req, res) => {
  if (!getSettings().showDemoLogin) {
    res.status(403).json({ error: 'DEMO_DISABLED', message: 'Akses Cepat Demo sedang disembunyikan oleh Admin.' });
    return;
  }
  const studentId = String(req.body?.studentId || '').trim();
  if (!['stu_1', 'stu_2', 'stu_3'].includes(studentId)) {
    res.status(403).json({ error: 'FORBIDDEN', message: 'Akun demo siswa tidak valid.' });
    return;
  }
  const stu = getUserRowById(studentId);
  if (!stu || stu.role !== 'student') {
    res.status(404).json({ error: 'NOT_FOUND', message: 'Akun demo siswa tidak ditemukan.' });
    return;
  }
  if ((stu.status_siswa || 'Aktif').toLowerCase() !== 'aktif') {
    res.status(403).json({ error: 'ACCOUNT_INACTIVE', message: 'Akun siswa sedang nonaktif.' });
    return;
  }
  const token = createAuthSession(stu.id, stu.role);
  res.json({ token, user: rowToApiUser(stu) });
});

app.post('/api/auth/logout', (req: AuthedRequest, res) => {
  const token = extractBearerToken(req);
  if (token) revokeAuthToken(token);
  res.json({ ok: true });
});

app.get('/api/auth/me', requireAuth, (req: AuthedRequest, res) => {
  res.json({ user: rowToApiUser(req.authUser!) });
});

// ============================================================================
// STUDENT PORTAL & EXAM ROUTES
// ============================================================================
app.get('/api/student/portal', requireAuth, (req: AuthedRequest, res) => {
  const authRow = req.authUser!;
  if (authRow.role !== 'student') {
    res.status(403).json({ error: 'FORBIDDEN', message: 'Endpoint khusus peserta ujian.' });
    return;
  }
  const me = rowToApiUser(authRow);
  const settings = getSettings();
  const allPackages = getAllPackages();
  const allQuestions = getAllQuestions();
  const mySessions = getAllSessions().filter((s) => s.studentId === me.id);
  const myResults = getAllResults().filter((r) => r.studentId === me.id);
  const broadcasts = getAllBroadcasts().filter(
    (b) => b.targetId === 'ALL' || b.targetId === me.id
  );

  const targetedPackages = allPackages
    .filter((pkg) => pkg.launched !== false && isStudentTargetedByPackage(pkg, me))
    .map((pkg) => {
      const qs = allQuestions.filter(
        (q) => q.packageId === pkg.id && isQuestionVisibleToStudent(q, me)
      );
      return {
        id: pkg.id,
        title: pkg.title,
        subject: pkg.subject || '',
        category: pkg.category,
        duration: pkg.timerMode === 'schedule' ? getPackageWindowMinutes(pkg) : pkg.duration,
        timerMode: pkg.timerMode === 'schedule' ? 'schedule' : 'duration',
        description: pkg.description,
        tokenMode: pkg.tokenMode || 'global',
        startTime: pkg.startTime || '00:00',
        endTime: pkg.endTime || '23:59',
        launched: pkg.launched !== false,
        showKey: pkg.showKey,
        questionCount: qs.length
      };
    });

  // Only include review questions with keys/explanations for already-submitted results where key visibility is enabled
  const reviewQuestionsByPackage: Record<string, any[]> = {};
  myResults.forEach((r) => {
    const pkg = allPackages.find((p) => p.id === r.packageId);
    if (pkg && isPackageKeyVisible(pkg, settings)) {
      reviewQuestionsByPackage[r.packageId] = allQuestions.filter(
        (q) => q.packageId === r.packageId && isQuestionVisibleToStudent(q, me)
      );
    }
  });

  res.json({
    me,
    settings: {
      schoolName: settings.schoolName,
      academicYear: settings.academicYear,
      schoolAddress: settings.schoolAddress,
      principalName: settings.principalName,
      principalNip: settings.principalNip,
      coordinatorName: settings.coordinatorName,
      kkm: settings.kkm,
      maxViolations: settings.maxViolations,
      showScoreToStudent: settings.showScoreToStudent,
      showKeyToStudent: settings.showKeyToStudent,
      siteTitle: settings.siteTitle,
      siteIcon: settings.siteIcon,
      faviconUrl: settings.faviconUrl,
      subjects: Array.isArray(settings.subjects) ? settings.subjects : []
    },
    packages: targetedPackages,
    sessions: mySessions,
    results: myResults,
    broadcasts,
    reviewQuestionsByPackage
  });
});

app.post('/api/student/exam/start', requireAuth, (req: AuthedRequest, res) => {
  const authRow = req.authUser!;
  if (authRow.role !== 'student') {
    res.status(403).json({ error: 'FORBIDDEN', message: 'Hanya siswa yang dapat memulai ujian.' });
    return;
  }
  const me = rowToApiUser(authRow);
  if ((me.statusSiswa || 'Aktif').toLowerCase() !== 'aktif') {
    res.status(403).json({ error: 'ACCOUNT_INACTIVE', message: 'Akun siswa tidak aktif.' });
    return;
  }

  const packageId = String(req.body?.packageId || '').trim();
  const inputToken = String(req.body?.token || '').trim().toUpperCase();
  const pkg = getAllPackages().find((p) => p.id === packageId);
  if (!pkg || pkg.launched === false || !isStudentTargetedByPackage(pkg, me)) {
    res.status(404).json({ error: 'PACKAGE_NOT_FOUND', message: 'Paket ujian tidak tersedia untuk akun Anda.' });
    return;
  }

  const existingSess = getAllSessions().find(
    (s) => s.studentId === me.id && s.packageId === pkg.id
  );
  const isScheduleTimer = pkg.timerMode === 'schedule';
  const scheduleRemaining = isScheduleTimer
    ? computeScheduleRemainingSeconds(pkg, Number(me.extraTimePct) || 0)
    : 0;

  if (isScheduleTimer) {
    const canResumeDuringExtra = Boolean(existingSess) && scheduleRemaining > 0;
    if ((!isScheduleOpen(pkg) && !canResumeDuringExtra) || scheduleRemaining <= 0) {
      res.status(400).json({
        error: 'SCHEDULE_CLOSED',
        message: `Jadwal paket ini aktif pada pukul ${pkg.startTime || '00:00'} – ${pkg.endTime || '23:59'}.`
      });
      return;
    }
  } else if (!isScheduleOpen(pkg)) {
    res.status(400).json({
      error: 'SCHEDULE_CLOSED',
      message: `Jadwal paket ini hanya aktif pada pukul ${pkg.startTime || '00:00'} – ${pkg.endTime || '23:59'}.`
    });
    return;
  }

  const settings = getSettings();
  const expectedToken = String(
    pkg.tokenMode === 'custom' ? pkg.customToken : settings.globalToken
  )
    .trim()
    .toUpperCase();
  if (inputToken !== expectedToken) {
    res.status(400).json({
      error: 'INVALID_TOKEN',
      message: 'Token ujian tidak cocok. Periksa kembali token dari pengawas.'
    });
    return;
  }

  const existingResult = getAllResults().find(
    (r) => r.studentId === me.id && r.packageId === pkg.id
  );
  if (existingResult) {
    res.status(409).json({
      error: 'ALREADY_SUBMITTED',
      message: 'Anda sudah mengumpulkan paket ujian ini.'
    });
    return;
  }

  const rawQuestions = getAllQuestions().filter(
    (q) => q.packageId === pkg.id && isQuestionVisibleToStudent(q, me)
  );
  if (rawQuestions.length === 0) {
    res.status(400).json({
      error: 'EMPTY_PACKAGE',
      message: 'Paket ujian belum memiliki butir soal yang aktif.'
    });
    return;
  }

  const sanitizedQuestions = rawQuestions.map(sanitizeQuestionForExam);
  const baseMinutes = isScheduleTimer ? getPackageWindowMinutes(pkg) : Number(pkg.duration || 40);
  const effectiveMinutes = isScheduleTimer
    ? Math.max(1, Math.ceil(scheduleRemaining / 60))
    : Math.round(baseMinutes * (1 + (Number(me.extraTimePct) || 0) / 100));

  const initialRemainingSeconds = isScheduleTimer
    ? (existingSess && typeof existingSess.remainingSeconds === 'number' && existingSess.remainingSeconds > 0
        ? Math.min(existingSess.remainingSeconds, scheduleRemaining)
        : scheduleRemaining)
    : (existingSess && typeof existingSess.remainingSeconds === 'number' && existingSess.remainingSeconds > 0
        ? existingSess.remainingSeconds
        : effectiveMinutes * 60);

  const sessId = existingSess ? existingSess.id : `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const sessionPayload = {
    id: sessId,
    studentId: me.id,
    packageId: pkg.id,
    status: existingSess && existingSess.status === 'Terkunci' ? 'Terkunci' : 'Sedang Ujian',
    answeredCount: existingSess ? existingSess.answeredCount || 0 : 0,
    totalQuestions: sanitizedQuestions.length,
    remainingSeconds: initialRemainingSeconds,
    violations: existingSess ? Number(existingSess.violations) || 0 : 0,
    violationLogs: existingSess && Array.isArray(existingSess.violationLogs) ? existingSess.violationLogs : [],
    updatedAt: new Date().toISOString()
  };

  db.prepare(
    `INSERT INTO sessions (id, student_id, package_id, data_json, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at`
  ).run(sessId, me.id, pkg.id, JSON.stringify(sessionPayload), sessionPayload.updatedAt);

  res.json({
    session: sessionPayload,
    questions: sanitizedQuestions,
    effectiveMinutes,
    timerMode: isScheduleTimer ? 'schedule' : 'duration'
  });
});

app.post('/api/student/exam/sync', requireAuth, (req: AuthedRequest, res) => {
  const authRow = req.authUser!;
  if (authRow.role !== 'student') {
    res.status(403).json({ error: 'FORBIDDEN', message: 'Akses ditolak.' });
    return;
  }
  const packageId = String(req.body?.packageId || '').trim();
  const existingSess = getAllSessions().find(
    (s) => s.studentId === authRow.id && s.packageId === packageId
  );
  const broadcasts = getAllBroadcasts().filter(
    (b) => b.targetId === 'ALL' || b.targetId === authRow.id
  );

  if (!existingSess) {
    res.json({ resetByAdmin: true, broadcasts });
    return;
  }

  const settings = getSettings();
  const maxV = Number(settings.maxViolations) || 3;
  const incomingViolations = Math.max(Number(existingSess.violations) || 0, Number(req.body?.violations) || 0);
  const shouldLock = existingSess.status === 'Terkunci' || Boolean(req.body?.locked) || incomingViolations >= maxV;

  if (existingSess.status === 'Selesai') {
    res.json({ session: existingSess, broadcasts });
    return;
  }

  const pkg = getAllPackages().find((p) => p.id === packageId);
  let nextRemaining =
    typeof req.body?.remainingSeconds === 'number'
      ? Math.max(0, req.body.remainingSeconds)
      : existingSess.remainingSeconds;
  if (pkg && pkg.timerMode === 'schedule') {
    const capSec = computeScheduleRemainingSeconds(pkg, Number(authRow.extra_time_pct) || 0);
    nextRemaining = Math.min(nextRemaining, capSec);
  }

  const nextStatus = shouldLock ? 'Terkunci' : 'Sedang Ujian';
  const updated = {
    ...existingSess,
    status: nextStatus,
    answeredCount:
      typeof req.body?.answeredCount === 'number'
        ? req.body.answeredCount
        : existingSess.answeredCount,
    totalQuestions:
      typeof req.body?.totalQuestions === 'number'
        ? req.body.totalQuestions
        : existingSess.totalQuestions,
    remainingSeconds: nextRemaining,
    violations: incomingViolations,
    violationLogs: Array.isArray(req.body?.violationLogs)
      ? req.body.violationLogs
      : existingSess.violationLogs || [],
    updatedAt: new Date().toISOString()
  };

  db.prepare('UPDATE sessions SET data_json = ?, updated_at = ? WHERE id = ?').run(
    JSON.stringify(updated),
    updated.updatedAt,
    existingSess.id
  );

  res.json({ session: updated, broadcasts });
});

app.post('/api/student/exam/submit', requireAuth, (req: AuthedRequest, res) => {
  const authRow = req.authUser!;
  if (authRow.role !== 'student') {
    res.status(403).json({ error: 'FORBIDDEN', message: 'Akses ditolak.' });
    return;
  }
  const me = rowToApiUser(authRow);
  const packageId = String(req.body?.packageId || '').trim();
  const answers = req.body?.answers && typeof req.body.answers === 'object' ? req.body.answers : {};
  const pkg = getAllPackages().find((p) => p.id === packageId);
  if (!pkg) {
    res.status(404).json({ error: 'PACKAGE_NOT_FOUND', message: 'Paket ujian tidak ditemukan.' });
    return;
  }

  const settings = getSettings();
  const qs = getAllQuestions().filter(
    (q) => q.packageId === pkg.id && isQuestionVisibleToStudent(q, me)
  );
  const { score, breakdown } = computeExamResult(qs, answers);
  const violations = Number(req.body?.violations) || 0;
  const violationLogs = Array.isArray(req.body?.violationLogs) ? req.body.violationLogs : [];
  const autoSubmitted = Boolean(req.body?.autoSubmitted);
  const autoReason = String(req.body?.autoReason || '');
  const submittedAt = new Date().toISOString();

  const existingResult = getAllResults().find(
    (r) => r.studentId === me.id && r.packageId === pkg.id
  );
  const resId = existingResult
    ? existingResult.id
    : `res_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;

  const resultRecord = {
    id: resId,
    studentId: me.id,
    packageId: pkg.id,
    packageTitle: pkg.title,
    answers,
    score,
    breakdown,
    violations,
    violationLogs,
    autoSubmitted,
    autoReason,
    submittedAt
  };

  db.prepare(
    `INSERT INTO results (id, student_id, package_id, data_json, submitted_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, submitted_at = excluded.submitted_at`
  ).run(resId, me.id, pkg.id, JSON.stringify(resultRecord), submittedAt);

  const existingSess = getAllSessions().find(
    (s) => s.studentId === me.id && s.packageId === pkg.id
  );
  const sessId = existingSess
    ? existingSess.id
    : `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
  const sessPayload = {
    id: sessId,
    studentId: me.id,
    packageId: pkg.id,
    status: 'Selesai',
    answeredCount: breakdown.length,
    totalQuestions: qs.length,
    remainingSeconds: Math.max(0, Number(req.body?.remainingSeconds) || 0),
    violations,
    violationLogs,
    updatedAt: submittedAt
  };

  db.prepare(
    `INSERT INTO sessions (id, student_id, package_id, data_json, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json, updated_at = excluded.updated_at`
  ).run(sessId, me.id, pkg.id, JSON.stringify(sessPayload), submittedAt);

  exportPublishedSnapshotToPublic();

  const showKey = isPackageKeyVisible(pkg, settings);
  res.json({
    result: resultRecord,
    session: sessPayload,
    showKey,
    showScore: Boolean(settings.showScoreToStudent),
    reviewQuestions: showKey ? qs : []
  });
});

// ============================================================================
// ADMIN PROTECTED ROUTES
// ============================================================================
app.get('/api/admin/state', requireAdmin, (_req, res) => {
  res.json(getFullAdminState());
});

app.put('/api/admin/state', requireAdmin, (req: AuthedRequest, res) => {
  try {
    syncAdminFullState(req.body || {}, req.authUser!.id);
    const updatedState = getFullAdminState();
    const syncCfg = getSyncConfig();
    if (syncCfg.autoSync && syncCfg.targetUrl && syncCfg.remoteToken) {
      void performRemotePush(syncCfg.targetUrl, syncCfg.remoteToken, syncCfg.mode).catch(() => {});
    }
    res.json({ ok: true, state: updatedState });
  } catch (err: any) {
    console.error('Admin sync error:', err);
    res.status(500).json({ error: 'SYNC_FAILED', message: err?.message || 'Gagal menyimpan data ke server.' });
  }
});

function validateRemoteSyncUrl(rawUrl: string): string {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) throw new Error('URL server tujuan wajib diisi.');
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Format URL server tujuan tidak valid. Awali dengan https:// atau http://');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('URL server tujuan harus menggunakan protokol https:// atau http://');
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === 'metadata.google.internal' ||
    host === '169.254.169.254' ||
    host.startsWith('169.254.') ||
    host === '0.0.0.0'
  ) {
    throw new Error('Hostname tujuan tidak diizinkan.');
  }
  return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
}

function normalizeSyncMode(raw: unknown): SyncImportMode {
  if (raw === 'full_overwrite' || raw === 'merge_results_only') return raw;
  return 'config_and_data_keep_results';
}

async function remoteJsonFetch(url: string, init: RequestInit = {}): Promise<any> {
  const resp = await fetch(url, {
    ...init,
    signal: AbortSignal.timeout(15000)
  });
  const text = await resp.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = null;
  }
  if (!data) {
    throw new Error(
      `Server tujuan merespons HTTP ${resp.status} (bukan JSON CBT). Pastikan aplikasi di URL tujuan sudah di-deploy aktif dan dapat diakses.`
    );
  }
  if (!resp.ok) {
    const err = new Error(data?.message || `Permintaan ke server tujuan gagal (HTTP ${resp.status}).`) as Error & {
      status?: number;
      code?: string;
    };
    err.status = resp.status;
    err.code = data?.error;
    throw err;
  }
  return data;
}

async function performRemotePush(targetUrl: string, remoteToken: string, mode: SyncImportMode) {
  const now = new Date().toISOString();
  try {
    const snapshot = buildSyncSnapshot();
    const resData = await remoteJsonFetch(`${targetUrl}/api/admin/sync/import`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${remoteToken}`
      },
      body: JSON.stringify({ snapshot, mode })
    });
    const sum = resData?.summary || {};
    const msg = `Terkirim ke server tujuan (${sum.packages ?? snapshot.packages.length} paket, ${sum.questions ?? snapshot.questions.length} soal, ${sum.students ?? 0} siswa).`;
    saveSyncConfig({ lastSyncAt: now, lastSyncStatus: 'success', lastSyncMessage: msg });
    return { ok: true, syncStatus: getPublicSyncStatus(), remoteSummary: sum };
  } catch (err: any) {
    const msg = err?.message || 'Gagal mengirim sinkronisasi ke server tujuan.';
    saveSyncConfig({
      lastSyncAt: now,
      lastSyncStatus: 'error',
      lastSyncMessage: msg,
      ...(err?.status === 401 ? { remoteToken: '' } : {})
    });
    throw err;
  }
}

async function performRemotePull(
  targetUrl: string,
  remoteToken: string,
  mode: SyncImportMode,
  currentAdminId: string
) {
  const now = new Date().toISOString();
  try {
    const snapshot = await remoteJsonFetch(`${targetUrl}/api/admin/sync/snapshot`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${remoteToken}` }
    });
    const applied = applySyncSnapshot(snapshot, mode, currentAdminId);
    const sum = applied.summary;
    const msg = `Berhasil ditarik dari server tujuan (${sum.packages} paket, ${sum.questions} soal, ${sum.results} nilai ujian).`;
    saveSyncConfig({ lastSyncAt: now, lastSyncStatus: 'success', lastSyncMessage: msg });
    return { ok: true, state: getFullAdminState(), syncStatus: getPublicSyncStatus() };
  } catch (err: any) {
    const msg = err?.message || 'Gagal menarik data dari server tujuan.';
    saveSyncConfig({
      lastSyncAt: now,
      lastSyncStatus: 'error',
      lastSyncMessage: msg,
      ...(err?.status === 401 ? { remoteToken: '' } : {})
    });
    throw err;
  }
}

app.get('/api/admin/sync/status', requireAdmin, (_req, res) => {
  res.json(getPublicSyncStatus());
});

app.get('/api/admin/sync/snapshot', requireAdmin, (_req, res) => {
  res.json(buildSyncSnapshot());
});

app.post('/api/admin/sync/publish-repo', requireAdmin, (_req, res) => {
  const out = exportPublishedSnapshotToPublic();
  if (!out.ok) {
    res.status(500).json({ error: 'PUBLISH_EXPORT_FAILED', message: 'Gagal menulis file snapshot publish ke folder public.' });
    return;
  }
  const sum = out.summary;
  saveSyncConfig({
    lastSyncAt: out.exportedAt,
    lastSyncStatus: 'success',
    lastSyncMessage: `Snapshot publish repo diperbarui (${sum?.students ?? 0} siswa, ${sum?.packages ?? 0} paket, ${sum?.questions ?? 0} soal, ${(out.sizeBytes / 1024).toFixed(0)} KB).`
  });
  res.json({ ...out, syncStatus: getPublicSyncStatus() });
});

app.get('/api/admin/sync/export-html', requireAdmin, (_req, res) => {
  const candidates = [
    path.resolve(process.cwd(), 'index.html'),
    path.resolve(process.cwd(), 'dist', 'index.html')
  ];
  const htmlPath = candidates.find((p) => fs.existsSync(p));
  if (!htmlPath) {
    res.status(404).json({ error: 'HTML_NOT_FOUND', message: 'Template index.html tidak ditemukan.' });
    return;
  }
  const rawHtml = fs.readFileSync(htmlPath, 'utf8');
  const cleanedHtml = rawHtml.replace(
    /<script\s+id=["']cbt-embedded-snapshot["'][^>]*>[\s\S]*?<\/script>\s*/gi,
    ''
  );
  const snapshot = buildSyncSnapshot();
  const safeJson = JSON.stringify(snapshot)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  const embeddedTag = `  <script id="cbt-embedded-snapshot" type="application/json">${safeJson}</script>\n`;
  const finalHtml = cleanedHtml.includes('</body>')
    ? cleanedHtml.replace('</body>', `${embeddedTag}</body>`)
    : `${cleanedHtml}\n${embeddedTag}`;

  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="index.html"');
  res.setHeader('Cache-Control', 'no-store');
  res.send(finalHtml);
});

app.post('/api/admin/sync/import', requireAdmin, (req: AuthedRequest, res) => {
  try {
    const snapshot = req.body?.snapshot || req.body;
    const mode = normalizeSyncMode(req.body?.mode);
    const result = applySyncSnapshot(snapshot, mode, req.authUser!.id);
    saveSyncConfig({
      lastSyncAt: new Date().toISOString(),
      lastSyncStatus: 'success',
      lastSyncMessage: `Snapshot diimpor (${result.summary.packages} paket, ${result.summary.questions} soal, ${result.summary.results} nilai).`
    });
    res.json({
      ok: true,
      appliedMode: result.appliedMode,
      summary: result.summary,
      state: getFullAdminState(),
      syncStatus: getPublicSyncStatus()
    });
  } catch (err: any) {
    res.status(400).json({ error: 'IMPORT_FAILED', message: err?.message || 'Gagal mengimpor snapshot.' });
  }
});

app.post('/api/admin/sync/connect', requireAdmin, async (req, res) => {
  try {
    const targetUrl = validateRemoteSyncUrl(req.body?.targetUrl);
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const mode = normalizeSyncMode(req.body?.mode);
    const autoSync = Boolean(req.body?.autoSync);

    if (!username || !password) {
      res.status(400).json({ error: 'MISSING_CREDENTIALS', message: 'Masukkan username & kata sandi admin server tujuan.' });
      return;
    }

    const authResp = await remoteJsonFetch(`${targetUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ identifier: username, password })
    });

    if (!authResp?.token || authResp?.user?.role !== 'admin') {
      res.status(403).json({
        error: 'NOT_ADMIN',
        message: 'Akun pada server tujuan harus memiliki peran Guru / Admin.'
      });
      return;
    }

    saveSyncConfig({
      targetUrl,
      mode,
      autoSync,
      remoteToken: String(authResp.token),
      remoteUsername: String(authResp.user.username || username),
      lastSyncAt: new Date().toISOString(),
      lastSyncStatus: 'connected',
      lastSyncMessage: `Terhubung ke ${targetUrl} sebagai ${authResp.user.name || username}.`
    });

    res.json({ ok: true, syncStatus: getPublicSyncStatus() });
  } catch (err: any) {
    res.status(400).json({ error: 'CONNECT_FAILED', message: err?.message || 'Gagal menghubungkan ke server tujuan.' });
  }
});

app.patch('/api/admin/sync/preferences', requireAdmin, (req, res) => {
  const mode = normalizeSyncMode(req.body?.mode);
  const autoSync = Boolean(req.body?.autoSync);
  const rawUrl = req.body?.targetUrl;
  let targetUrl: string | undefined;
  if (typeof rawUrl === 'string' && rawUrl.trim()) {
    try {
      targetUrl = validateRemoteSyncUrl(rawUrl);
    } catch (err: any) {
      res.status(400).json({ error: 'INVALID_URL', message: err?.message || 'URL tidak valid.' });
      return;
    }
  } else if (rawUrl === '') {
    targetUrl = '';
  }
  saveSyncConfig({ mode, autoSync, ...(targetUrl !== undefined ? { targetUrl } : {}) });
  res.json({ ok: true, syncStatus: getPublicSyncStatus() });
});

app.post('/api/admin/sync/disconnect', requireAdmin, (_req, res) => {
  saveSyncConfig({
    remoteToken: '',
    remoteUsername: '',
    autoSync: false,
    lastSyncStatus: 'disconnected',
    lastSyncMessage: 'Koneksi sinkronisasi jarak jauh diputus.'
  });
  res.json({ ok: true, syncStatus: getPublicSyncStatus() });
});

app.post('/api/admin/sync/push', requireAdmin, async (req, res) => {
  try {
    const cfg = getSyncConfig();
    if (!cfg.targetUrl || !cfg.remoteToken) {
      res.status(400).json({ error: 'NOT_CONNECTED', message: 'Hubungkan server tujuan terlebih dahulu.' });
      return;
    }
    const mode = req.body?.mode ? normalizeSyncMode(req.body.mode) : cfg.mode;
    const out = await performRemotePush(cfg.targetUrl, cfg.remoteToken, mode);
    res.json(out);
  } catch (err: any) {
    res.status(400).json({ error: 'PUSH_FAILED', message: err?.message || 'Gagal mengirim data ke server tujuan.' });
  }
});

app.post('/api/admin/sync/pull', requireAdmin, async (req: AuthedRequest, res) => {
  try {
    const cfg = getSyncConfig();
    if (!cfg.targetUrl || !cfg.remoteToken) {
      res.status(400).json({ error: 'NOT_CONNECTED', message: 'Hubungkan server tujuan terlebih dahulu.' });
      return;
    }
    const mode = req.body?.mode ? normalizeSyncMode(req.body.mode) : cfg.mode;
    const out = await performRemotePull(cfg.targetUrl, cfg.remoteToken, mode, req.authUser!.id);
    res.json(out);
  } catch (err: any) {
    res.status(400).json({ error: 'PULL_FAILED', message: err?.message || 'Gagal menarik data dari server tujuan.' });
  }
});

app.post('/api/admin/users/:id/password', requireAdmin, (req, res) => {
  const userId = String(req.params.id || '').trim();
  const newPw = String(req.body?.password || '').trim();
  if (!newPw) {
    res.status(400).json({ error: 'INVALID_PASSWORD', message: 'Kata sandi baru tidak boleh kosong.' });
    return;
  }
  const user = getUserRowById(userId);
  if (!user) {
    res.status(404).json({ error: 'USER_NOT_FOUND', message: 'Akun tidak ditemukan.' });
    return;
  }
  const pwHash = hashPassword(newPw);
  const isNisn = user.role === 'student' && user.nisn && newPw === user.nisn ? 1 : 0;
  const pinDisp = user.role === 'student' ? newPw : '';
  db.prepare(
    'UPDATE users SET password_hash = ?, password_is_nisn = ?, pin_display = ? WHERE id = ?'
  ).run(pwHash, isNisn, pinDisp, userId);

  exportPublishedSnapshotToPublic();
  const updated = getUserRowById(userId)!;
  res.json({ ok: true, user: rowToApiUser(updated) });
});

app.post('/api/admin/students/activate-nis-nisn', requireAdmin, (req, res) => {
  const studentIds = Array.isArray(req.body?.studentIds)
    ? req.body.studentIds.map((x: unknown) => String(x))
    : undefined;
  const result = activateStudentsToNisNisn(studentIds);
  res.json({ ok: true, ...result });
});

app.post('/api/admin/import-local-backup', requireAdmin, (req, res) => {
  const local = req.body?.localState;
  if (!local || typeof local !== 'object') {
    res.status(400).json({ error: 'INVALID_BACKUP', message: 'Data cadangan lokal tidak valid.' });
    return;
  }

  let mergedStudents = 0;
  let mergedPackages = 0;
  let mergedQuestions = 0;

  db.exec('BEGIN IMMEDIATE;');
  try {
    if (local.settings && typeof local.settings === 'object') {
      const currentSettings = getSettings();
      db.prepare(
        'INSERT INTO settings (key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json'
      ).run('app', JSON.stringify({ ...currentSettings, ...local.settings }));
    }

    if (Array.isArray(local.users)) {
      const existingRows = getAllUserRows();
      const byId = new Map(existingRows.map((r) => [r.id, r]));
      const byNis = new Map(
        existingRows.filter((r) => r.role === 'student' && r.nis).map((r) => [r.nis, r])
      );
      const insUser = db.prepare(`
        INSERT INTO users (
          id, role, username, password_hash, password_is_nisn, pin_display,
          name, nis, nisn, class_name, no_absen, tempat_lahir, tanggal_lahir,
          email, foto, alamat, no_hp, jenis_kelamin, status_siswa, wali_kelas,
          guru_bk, tahun_ajaran, category, extra_time_pct, assigned_packages_json, sort_order
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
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
          assigned_packages_json = excluded.assigned_packages_json
      `);

      local.users.forEach((u: any, idx: number) => {
        if (!u || u.role !== 'student') return;
        const nis = String(u.nis || '').trim();
        const nisn = String(u.nisn || '').trim() || nis;
        if (!nis && !u.name) return;
        const match = byId.get(String(u.id)) || (nis ? byNis.get(nis) : undefined);
        const targetId = match ? match.id : String(u.id || `stu_${Date.now().toString(36)}_${idx}`);
        const username = resolveUniqueUsername(nis || targetId, targetId);
        const pwPlain = nisn || nis || '123456';
        insUser.run(
          targetId,
          'student',
          username,
          hashPassword(pwPlain),
          1,
          pwPlain,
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
          'Aktif',
          String(u.waliKelas || ''),
          String(u.guruBk || ''),
          String(u.tahunAjaran || '2026/2027'),
          String(u.category || 'Saintek'),
          Number(u.extraTimePct) || 0,
          JSON.stringify(Array.isArray(u.assignedPackages) ? u.assignedPackages : ['pkg_akm']),
          100 + idx
        );
        mergedStudents += 1;
      });
    }

    if (Array.isArray(local.packages)) {
      const insPkg = db.prepare(
        'INSERT INTO packages (id, data_json, sort_order) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json'
      );
      local.packages.forEach((p: any, idx: number) => {
        if (!p || !p.id) return;
        insPkg.run(String(p.id), JSON.stringify(p), idx);
        mergedPackages += 1;
      });
    }

    if (Array.isArray(local.questions)) {
      const insQ = db.prepare(
        'INSERT INTO questions (id, package_id, data_json, sort_order) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET package_id = excluded.package_id, data_json = excluded.data_json'
      );
      local.questions.forEach((q: any, idx: number) => {
        if (!q || !q.id) return;
        insQ.run(String(q.id), String(q.packageId || ''), JSON.stringify(q), idx);
        mergedQuestions += 1;
      });
    }

    if (Array.isArray(local.results)) {
      const insR = db.prepare(
        'INSERT INTO results (id, student_id, package_id, data_json, submitted_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json'
      );
      local.results.forEach((r: any) => {
        if (!r || !r.id) return;
        insR.run(
          String(r.id),
          String(r.studentId || ''),
          String(r.packageId || ''),
          JSON.stringify(r),
          String(r.submittedAt || new Date().toISOString())
        );
      });
    }

    if (Array.isArray(local.broadcasts)) {
      const insB = db.prepare(
        'INSERT INTO broadcasts (id, data_json, created_at) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET data_json = excluded.data_json'
      );
      local.broadcasts.forEach((b: any) => {
        if (!b || !b.id) return;
        insB.run(
          String(b.id),
          JSON.stringify(b),
          String(b.createdAt || new Date().toISOString())
        );
      });
    }

    db.exec('COMMIT;');
  } catch (err: any) {
    db.exec('ROLLBACK;');
    console.error('Migration error:', err);
    res.status(500).json({ error: 'MIGRATION_FAILED', message: err?.message || 'Gagal migrasi data lokal ke server.' });
    return;
  }

  exportPublishedSnapshotToPublic();

  res.json({
    ok: true,
    mergedStudents,
    mergedPackages,
    mergedQuestions,
    state: getFullAdminState()
  });
});

app.post('/api/admin/reset-demo', requireAdmin, (_req, res) => {
  resetDatabaseToSeedPreservingAdmin();
  res.json({ ok: true, state: getFullAdminState() });
});

// ============================================================================
// VITE DEV MIDDLEWARE / PRODUCTION STATIC SERVING
// ============================================================================
async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa'
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexHtmlPath = path.resolve(distDir, 'index.html');
      if (fs.existsSync(indexHtmlPath)) {
        res.setHeader('Cache-Control', 'no-cache');
        res.sendFile(indexHtmlPath);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CBT Adaptif Fullstack Server running at http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
