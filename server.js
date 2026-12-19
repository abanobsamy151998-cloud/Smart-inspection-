import express from 'express';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import cookieParser from 'cookie-parser';
import cors from 'cors';
import { GoogleGenAI } from '@google/genai';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

const PORT = process.env.PORT || 4000;
const DATABASE_URL = process.env.DATABASE_URL;
const JWT_SECRET = process.env.JWT_SECRET || 'change-me-please-' + Date.now();
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || '';
const COOKIE_NAME = 'si_session';

if (!DATABASE_URL) {
  console.error('ERROR: DATABASE_URL not set');
  process.exit(1);
}

const pool = new pg.Pool({
  connectionString: DATABASE_URL,
  ssl: /neon\.tech|render\.com|railway|supabase/.test(DATABASE_URL)
    ? { rejectUnauthorized: false } : undefined,
  max: 5
});

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  full_name TEXT NOT NULL,
  role TEXT DEFAULT 'admin',
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS factories (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name_ar TEXT NOT NULL,
  name_en TEXT,
  governorate TEXT,
  address TEXT,
  phone TEXT,
  license_number TEXT,
  license_expiry_date DATE,
  license_status TEXT DEFAULT 'active',
  regulatory_status TEXT DEFAULT 'active',
  activity TEXT,
  notes TEXT,
  is_archived BOOLEAN DEFAULT false,
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS inspections (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  factory_id UUID REFERENCES factories(id) ON DELETE CASCADE,
  visit_date DATE NOT NULL,
  inspection_type TEXT DEFAULT 'routine',
  inspector_name TEXT,
  scope TEXT,
  minutes TEXT,
  status TEXT DEFAULT 'completed',
  notes TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS findings (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  finding_code TEXT UNIQUE NOT NULL,
  factory_id UUID REFERENCES factories(id) ON DELETE CASCADE,
  inspection_id UUID REFERENCES inspections(id) ON DELETE SET NULL,
  finding_date DATE DEFAULT CURRENT_DATE,
  description TEXT NOT NULL,
  category TEXT,
  severity TEXT DEFAULT 'minor',
  regulatory_reference TEXT,
  required_action TEXT,
  capa_status TEXT DEFAULT 'open',
  closure_status TEXT DEFAULT 'open',
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS capa_records (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  finding_id UUID UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
  root_cause TEXT,
  corrective_action TEXT,
  preventive_action TEXT,
  responsible_party TEXT,
  target_completion_date DATE,
  verification_method TEXT,
  verification_result TEXT,
  effectiveness_assessment TEXT,
  current_status TEXT DEFAULT 'open',
  created_at TIMESTAMPTZ DEFAULT now(),
  updated_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS samples (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  factory_id UUID REFERENCES factories(id) ON DELETE CASCADE,
  sample_code TEXT UNIQUE NOT NULL,
  product_name TEXT NOT NULL,
  batch_number TEXT,
  sampling_date DATE DEFAULT CURRENT_DATE,
  status TEXT DEFAULT 'pending',
  notes TEXT,
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS complaints (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  factory_id UUID REFERENCES factories(id) ON DELETE CASCADE,
  complaint_code TEXT UNIQUE NOT NULL,
  received_date DATE DEFAULT CURRENT_DATE,
  product_name TEXT,
  description TEXT NOT NULL,
  severity TEXT,
  status TEXT DEFAULT 'open',
  created_at TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS regulatory_actions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  factory_id UUID REFERENCES factories(id) ON DELETE CASCADE,
  action_code TEXT UNIQUE NOT NULL,
  action_type TEXT NOT NULL,
  action_date DATE DEFAULT CURRENT_DATE,
  reason TEXT,
  description TEXT,
  status TEXT DEFAULT 'effective',
  created_at TIMESTAMPTZ DEFAULT now()
);
`;

async function migrate() {
  await pool.query(SCHEMA);
  const { rows } = await pool.query('SELECT count(*)::int AS n FROM users');
  if (rows[0].n === 0) {
    const hash = await bcrypt.hash('change-me-now', 12);
    await pool.query(
      'INSERT INTO users (email, password_hash, full_name, role) VALUES ($1,$2,$3,$4)',
      ['admin@local', hash, 'Admin', 'admin']
    );
    console.log('✓ Seeded admin: admin@local / change-me-now');
  }
}

const app = express();
app.set('trust proxy', 1);
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '20mb' }));
app.use(cookieParser());

function auth(req, res, next) {
  const token = req.cookies[COOKIE_NAME];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// ─── AUTH ───
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { email, password } = req.body;
    const { rows } = await pool.query('SELECT * FROM users WHERE email=$1', [email]);
    const u = rows[0];
    if (!u || !(await bcrypt.compare(password, u.password_hash))) {
      return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
    }
    const token = jwt.sign({ sub: u.id, email: u.email, role: u.role }, JWT_SECRET, { expiresIn: '30d' });
    res.cookie(COOKIE_NAME, token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      maxAge: 30 * 24 * 60 * 60 * 1000
    });
    res.json({ user: { id: u.id, email: u.email, fullName: u.full_name, role: u.role } });
  } catch (e) { next(e); }
});

app.post('/api/auth/logout', (req, res) => {
  res.clearCookie(COOKIE_NAME);
  res.json({ ok: true });
});

app.get('/api/auth/me', auth, async (req, res) => {
  const { rows } = await pool.query('SELECT id, email, full_name, role FROM users WHERE id=$1', [req.user.sub]);
  if (!rows[0]) return res.status(401).json({ error: 'User not found' });
  res.json({ user: { id: rows[0].id, email: rows[0].email, fullName: rows[0].full_name, role: rows[0].role } });
});

// ─── FACTORIES ───
app.get('/api/factories', auth, async (req, res) => {
  const search = String(req.query.search || '').trim();
  const params = [];
  let where = 'WHERE is_archived = false';
  if (search) {
    where += ' AND (name_ar ILIKE $1 OR name_en ILIKE $1 OR license_number ILIKE $1)';
    params.push(`%${search}%`);
  }
  const { rows } = await pool.query(
    `SELECT * FROM factories ${where} ORDER BY name_ar`, params
  );
  res.json({ factories: rows });
});

app.post('/api/factories', auth, async (req, res) => {
  const d = req.body;
  if (!d.nameAr) return res.status(400).json({ error: 'الاسم العربي مطلوب' });
  const dup = await pool.query(
    'SELECT id FROM factories WHERE lower(trim(name_ar)) = lower(trim($1))',
    [d.nameAr]
  );
  if (dup.rows.length) return res.status(409).json({ error: 'مصنع بهذا الاسم موجود' });
  const { rows } = await pool.query(
    `INSERT INTO factories
     (name_ar, name_en, governorate, address, phone, license_number,
      license_expiry_date, license_status, regulatory_status, activity, notes)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
    [d.nameAr, d.nameEn || null, d.governorate || null, d.address || null,
     d.phone || null, d.licenseNumber || null, d.licenseExpiryDate || null,
     d.licenseStatus || 'active', d.regulatoryStatus || 'active',
     d.activity || null, d.notes || null]
  );
  res.status(201).json({ factory: rows[0] });
});

app.get('/api/factories/:id', auth, async (req, res) => {
  const { rows: f } = await pool.query('SELECT * FROM factories WHERE id=$1', [req.params.id]);
  if (!f[0]) return res.status(404).json({ error: 'Not found' });
  const [ins, fnd, smp, cmp, act] = await Promise.all([
    pool.query('SELECT * FROM inspections WHERE factory_id=$1 ORDER BY visit_date DESC', [req.params.id]),
    pool.query('SELECT * FROM findings WHERE factory_id=$1 ORDER BY finding_date DESC', [req.params.id]),
    pool.query('SELECT * FROM samples WHERE factory_id=$1 ORDER BY sampling_date DESC', [req.params.id]),
    pool.query('SELECT * FROM complaints WHERE factory_id=$1 ORDER BY received_date DESC', [req.params.id]),
    pool.query('SELECT * FROM regulatory_actions WHERE factory_id=$1 ORDER BY action_date DESC', [req.params.id]),
  ]);
  res.json({
    factory: f[0], inspections: ins.rows, findings: fnd.rows,
    samples: smp.rows, complaints: cmp.rows, actions: act.rows
  });
});

app.put('/api/factories/:id', auth, async (req, res) => {
  const d = req.body;
  const { rows } = await pool.query(
    `UPDATE factories SET
       name_ar=$1, name_en=$2, governorate=$3, address=$4, phone=$5,
       license_number=$6, license_expiry_date=$7, license_status=$8,
       regulatory_status=$9, activity=$10, notes=$11, updated_at=now()
     WHERE id=$12 RETURNING *`,
    [d.nameAr, d.nameEn || null, d.governorate || null, d.address || null,
     d.phone || null, d.licenseNumber || null, d.licenseExpiryDate || null,
     d.licenseStatus || 'active', d.regulatoryStatus || 'active',
     d.activity || null, d.notes || null, req.params.id]
  );
  if (!rows[0]) return res.status(404).json({ error: 'Not found' });
  res.json({ factory: rows[0] });
});

// ─── INSPECTIONS ───
app.post('/api/inspections', auth, async (req, res) => {
  const d = req.body;
  if (!d.factoryId || !d.visitDate) return res.status(400).json({ error: 'المصنع والتاريخ مطلوبان' });
  const { rows } = await pool.query(
    `INSERT INTO inspections (factory_id, visit_date, inspection_type, inspector_name, scope, minutes, status, notes)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
    [d.factoryId, d.visitDate, d.inspectionType || 'routine', d.inspectorName || null,
     d.scope || null, d.minutes || null, d.status || 'completed', d.notes || null]
  );
  res.status(201).json({ inspection: rows[0] });
});

// ─── FINDINGS ───
app.get('/api/findings', auth, async (req, res) => {
  const { rows } = await pool.query(
    `SELECT f.*, fa.name_ar AS factory_name
     FROM findings f JOIN factories fa ON fa.id=f.factory_id
     ORDER BY f.finding_date DESC, f.created_at DESC`
  );
  res.json({ findings: rows });
});

app.post('/api/findings', auth, async (req, res) => {
  const d = req.body;
  if (!d.factoryId || !d.description) return res.status(400).json({ error: 'المصنع والوصف مطلوبان' });
  const codeRes = await pool.query(
    `SELECT 'FND-' || to_char(now(),'YYYY') || '-' ||
            lpad((count(*)+1)::text, 4, '0') AS code
     FROM findings WHERE extract(year from created_at) = extract(year from now())`
  );
  const code = codeRes.rows[0].code;
  const { rows } = await pool.query(
    `INSERT INTO findings
     (finding_code, factory_id, inspection_id, finding_date, description,
      category, severity, regulatory_reference, required_action)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
    [code, d.factoryId, d.inspectionId || null, d.findingDate || new Date().toISOString().slice(0,10),
     d.description, d.category || null, d.severity || 'minor',
     d.regulatoryReference || null, d.requiredAction || null]
  );
  await pool.query(
    'INSERT INTO capa_records (finding_id) VALUES ($1) ON CONFLICT DO NOTHING',
    [rows[0].id]
  );
  res.status(201).json({ finding: rows[0] });
});

app.post('/api/findings/:id/close', auth, async (req, res) => {
  const capa = await pool.query('SELECT * FROM capa_records WHERE finding_id=$1', [req.params.id]);
  if (!capa.rows[0]) return res.status(400).json({ error: 'لا يوجد CAPA' });
  const c = capa.rows[0];
  if (!['verified','closed'].includes(c.current_status) || !c.verification_result) {
    return res.status(409).json({
      error: 'يجب التحقق من CAPA أولاً مع نتيجة تحقق موثقة قبل الإغلاق',
      capaStatus: c.current_status
    });
  }
  const { rows } = await pool.query(
    `UPDATE findings SET closure_status='closed', capa_status='closed' WHERE id=$1 RETURNING *`,
    [req.params.id]
  );
  res.json({ finding: rows[0] });
});

// ─── CAPA ───
app.get('/api/capa/:findingId', auth, async (req, res) => {
  const { rows } = await pool.query('SELECT * FROM capa_records WHERE finding_id=$1', [req.params.findingId]);
  res.json({ capa: rows[0] || null });
});

app.put('/api/capa/:findingId', auth, async (req, res) => {
  const d = req.body;
  const { rows } = await pool.query(
    `UPDATE capa_records SET
       root_cause=$1, corrective_action=$2, preventive_action=$3,
       responsible_party=$4, target_completion_date=$5, updated_at=now()
     WHERE finding_id=$6 RETURNING *`,
    [d.rootCause || null, d.correctiveAction || null, d.preventiveAction || null,
     d.responsibleParty || null, d.targetCompletionDate || null, req.params.findingId]
  );
  res.json({ capa: rows[0] });
});

app.post('/api/capa/:findingId/verify', auth, async (req, res) => {
  const d = req.body;
  if (!d.verificationMethod || !d.verificationResult) {
    return res.status(400).json({ error: 'طريقة التحقق والنتيجة مطلوبتان' });
  }
  const { rows } = await pool.query(
    `UPDATE capa_records SET
       verification_method=$1, verification_result=$2,
       effectiveness_assessment=$3, current_status='verified', updated_at=now()
     WHERE finding_id=$4 RETURNING *`,
    [d.verificationMethod, d.verificationResult, d.effectivenessAssessment || null, req.params.findingId]
  );
  await pool.query(
    `UPDATE findings SET capa_status='under_verification', closure_status='open' WHERE id=$1`,
    [req.params.findingId]
  );
  res.json({ capa: rows[0] });
});

// ─── SAMPLES / COMPLAINTS / ACTIONS (simple) ───
app.post('/api/samples', auth, async (req, res) => {
  const d = req.body;
  const code = `SMP-${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO samples (factory_id, sample_code, product_name, batch_number, sampling_date, status, notes)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [d.factoryId, code, d.productName, d.batchNumber || null,
     d.samplingDate || new Date().toISOString().slice(0,10), d.status || 'pending', d.notes || null]
  );
  res.status(201).json({ sample: rows[0] });
});

app.post('/api/complaints', auth, async (req, res) => {
  const d = req.body;
  const code = `CMP-${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO complaints (factory_id, complaint_code, received_date, product_name, description, severity, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [d.factoryId, code, d.receivedDate || new Date().toISOString().slice(0,10),
     d.productName || null, d.description, d.severity || 'minor', d.status || 'open']
  );
  res.status(201).json({ complaint: rows[0] });
});

app.post('/api/actions', auth, async (req, res) => {
  const d = req.body;
  const code = `ACT-${Date.now()}`;
  const { rows } = await pool.query(
    `INSERT INTO regulatory_actions (factory_id, action_code, action_type, action_date, reason, description, status)
     VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING *`,
    [d.factoryId, code, d.actionType, d.actionDate || new Date().toISOString().slice(0,10),
     d.reason || null, d.description || null, d.status || 'effective']
  );
  res.status(201).json({ action: rows[0] });
});

// ─── DASHBOARD ───
app.get('/api/dashboard', auth, async (req, res) => {
  const [totals, findings, capa, timeline] = await Promise.all([
    pool.query(`SELECT
      count(*) FILTER (WHERE is_archived=false)::int AS total,
      count(*) FILTER (WHERE is_archived=false AND regulatory_status='active')::int AS active,
      count(*) FILTER (WHERE is_archived=false AND license_expiry_date BETWEEN CURRENT_DATE AND CURRENT_DATE + INTERVAL '90 days')::int AS expiring
      FROM factories`),
    pool.query(`SELECT
      count(*) FILTER (WHERE closure_status='open')::int AS open_findings,
      count(*) FILTER (WHERE closure_status='open' AND severity='critical')::int AS critical_findings,
      count(*) FILTER (WHERE closure_status='closed')::int AS closed_findings
      FROM findings`),
    pool.query(`SELECT
      count(*) FILTER (WHERE current_status <> 'closed')::int AS pending_capa
      FROM capa_records`),
    pool.query(`SELECT to_char(visit_date,'YYYY-MM') AS month, count(*)::int AS visits
      FROM inspections WHERE visit_date >= CURRENT_DATE - INTERVAL '12 months'
      GROUP BY 1 ORDER BY 1`)
  ]);
  res.json({
    totals: totals.rows[0],
    findings: findings.rows[0],
    capa: capa.rows[0],
    timeline: timeline.rows
  });
});

// ─── AI ASSISTANT ───
let genaiClient = null;
function getGemini() {
  if (!GEMINI_API_KEY) throw new Error('GEMINI_API_KEY غير مفعّل');
  if (!genaiClient) genaiClient = new GoogleGenAI({ apiKey: GEMINI_API_KEY });
  return genaiClient;
}

app.post('/api/assistant/ask', auth, async (req, res, next) => {
  try {
    const { question, factoryId } = req.body;
    if (!question) return res.status(400).json({ error: 'السؤال مطلوب' });

    let context = {};
    if (factoryId) {
      const f = await pool.query('SELECT * FROM factories WHERE id=$1', [factoryId]);
      const i = await pool.query('SELECT * FROM inspections WHERE factory_id=$1 ORDER BY visit_date DESC LIMIT 20', [factoryId]);
      const fn = await pool.query('SELECT * FROM findings WHERE factory_id=$1 ORDER BY finding_date DESC LIMIT 40', [factoryId]);
      const c = await pool.query(`SELECT c.* FROM capa_records c JOIN findings f ON f.id=c.finding_id WHERE f.factory_id=$1 LIMIT 40`, [factoryId]);
      const s = await pool.query('SELECT * FROM samples WHERE factory_id=$1 LIMIT 20', [factoryId]);
      context = { factory: f.rows[0], inspections: i.rows, findings: fn.rows, capa: c.rows, samples: s.rows };
    } else {
      const f = await pool.query('SELECT id, name_ar, governorate, license_status, regulatory_status FROM factories WHERE is_archived=false LIMIT 100');
      const fn = await pool.query('SELECT finding_code, severity, capa_status, description FROM findings WHERE closure_status=\'open\' ORDER BY finding_date DESC LIMIT 40');
      context = { factories: f.rows, open_findings: fn.rows };
    }

    const systemPrompt = `أنت مساعد تنظيمي للتفتيش على مصانع الأجهزة الطبية في مصر.
قواعد صارمة:
1. أجب فقط من CONTEXT JSON المرفق. لا تخترع أي مصنع أو تاريخ أو كود.
2. إذا لم تجد المعلومة، قل بالضبط: "لا توجد بيانات متاحة في السجلات الحالية."
3. ميز بين FACT (قيمة موجودة في الـ context) و [تفسير] (تحليلك).
4. أجب بالعربية باختصار واحترافية.
5. لا تفصح عن أي معلومة ليست في الـ context.`;

    const ai = getGemini();
    const response = await ai.models.generateContent({
      model: 'gemini-2.0-flash',
      contents: [{
        role: 'user',
        parts: [{
          text: `${systemPrompt}\n\nCONTEXT JSON:\n${JSON.stringify(context).slice(0, 50000)}\n\nالسؤال:\n${question}`
        }]
      }]
    });

    res.json({
      answer: response.text || 'لا توجد إجابة',
      model: 'gemini-2.0-flash',
      grounded: true
    });
  } catch (e) { next(e); }
});

// ─── STATIC ───
app.get('/', (req, res) => {
  res.sendFile(join(__dirname, 'index.html'));
});

app.get('/api/health', (req, res) => res.json({ ok: true, ts: new Date().toISOString() }));

app.use((err, req, res, next) => {
  console.error('[ERROR]', err);
  res.status(500).json({ error: err.message || 'خطأ في الخادم' });
});

migrate()
  .then(() => {
    app.listen(PORT, () => console.log(`✓ Smart Inspection AI listening on :${PORT}`));
  })
  .catch(err => {
    console.error('Migration failed:', err);
    process.exit(1);
  });
