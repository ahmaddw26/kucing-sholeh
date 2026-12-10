const crypto = require('crypto');
const path = require('path');
const express = require('express');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT) || 3000;
const FAMILY_PASSCODE = process.env.FAMILY_PASSCODE || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const STATE_ROW_ID = 'family';

if (!DATABASE_URL) {
  console.warn('[warn] DATABASE_URL is not set. Database operations will fail until configured.');
}
if (!FAMILY_PASSCODE) {
  console.warn('[warn] FAMILY_PASSCODE is not set. Auth endpoints will reject all requests.');
}

const isLocalDb = /localhost|127\.0\.0\.1/.test(DATABASE_URL);
const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: isLocalDb ? false : { rejectUnauthorized: false }
});

function passcodeMatches(candidate) {
  if (!FAMILY_PASSCODE || typeof candidate !== 'string') return false;
  const a = Buffer.from(candidate, 'utf8');
  const b = Buffer.from(FAMILY_PASSCODE, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function requirePasscode(req, res, next) {
  const headerCode = req.get('x-family-passcode') || '';
  if (!passcodeMatches(headerCode)) {
    return res.status(401).json({ ok: false, error: 'Invalid family passcode' });
  }
  return next();
}

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS family_state (
      id TEXT PRIMARY KEY,
      state JSONB NOT NULL,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
}

const app = express();
app.use(express.json({ limit: '2mb' }));

// Health check for Render cold-start wake-up
app.get('/api/health', (_req, res) => {
  res.json({ ok: true });
});

// One-time device passcode verification
app.post('/api/auth', (req, res) => {
  const passcode = req.body && typeof req.body.passcode === 'string' ? req.body.passcode : '';
  if (!passcodeMatches(passcode)) {
    return res.status(401).json({ ok: false, error: 'Invalid family passcode' });
  }
  return res.json({ ok: true });
});

// Fetch latest shared family state
app.get('/api/state', requirePasscode, async (_req, res) => {
  try {
    const result = await pool.query(
      'SELECT state, updated_at FROM family_state WHERE id = $1',
      [STATE_ROW_ID]
    );
    if (result.rows.length === 0) {
      return res.json({ state: null, updated_at: null });
    }
    const row = result.rows[0];
    return res.json({
      state: row.state,
      updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : null
    });
  } catch (err) {
    console.error('[GET /api/state]', err.message);
    return res.status(500).json({ ok: false, error: 'Database error' });
  }
});

// Merge and save shared family state
app.post('/api/state', requirePasscode, async (req, res) => {
  const incoming = req.body && typeof req.body.state === 'object' && req.body.state !== null
    ? req.body.state
    : (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : null);

  if (!incoming) {
    return res.status(400).json({ ok: false, error: 'Missing state object' });
  }

  try {
    const result = await pool.query(
      `INSERT INTO family_state (id, state, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (id) DO UPDATE
       SET state = family_state.state || EXCLUDED.state,
           updated_at = NOW()
       RETURNING updated_at`,
      [STATE_ROW_ID, JSON.stringify(incoming)]
    );
    const updatedAt = result.rows[0].updated_at
      ? new Date(result.rows[0].updated_at).toISOString()
      : new Date().toISOString();
    return res.json({ ok: true, updated_at: updatedAt });
  } catch (err) {
    console.error('[POST /api/state]', err.message);
    return res.status(500).json({ ok: false, error: 'Database error' });
  }
});

// Serve static PWA files
const publicDir = path.join(__dirname, 'public');
app.use(express.static(publicDir, {
  setHeaders(res, filePath) {
    if (filePath.endsWith('sw.js') || filePath.endsWith('index.html')) {
      res.setHeader('Cache-Control', 'no-cache');
    }
  }
}));

app.get('*', (_req, res) => {
  res.sendFile(path.join(publicDir, 'index.html'));
});

async function start() {
  try {
    if (DATABASE_URL) {
      await initDb();
      console.log('[db] family_state table ready');
    }
  } catch (err) {
    console.error('[db] failed to initialize table:', err.message);
  }

  app.listen(PORT, () => {
    console.log(`[server] Kucing Sholeh listening on port ${PORT}`);
  });
}

start();
