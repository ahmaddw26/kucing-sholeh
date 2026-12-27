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
      rev BIGINT NOT NULL DEFAULT 1,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);
  await pool.query(`
    ALTER TABLE family_state
    ADD COLUMN IF NOT EXISTS rev BIGINT NOT NULL DEFAULT 1;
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
      'SELECT state, rev, updated_at FROM family_state WHERE id = $1',
      [STATE_ROW_ID]
    );
    if (result.rows.length === 0) {
      return res.json({ state: null, rev: 0, updated_at: null });
    }
    const row = result.rows[0];
    return res.json({
      state: row.state,
      rev: Number(row.rev) || 1,
      updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : null
    });
  } catch (err) {
    console.error('[GET /api/state]', err.message);
    return res.status(500).json({ ok: false, error: 'Database error' });
  }
});

// Merge and save shared family state with optimistic concurrency guard (rev)
app.post('/api/state', requirePasscode, async (req, res) => {
  const incoming = req.body && typeof req.body.state === 'object' && req.body.state !== null
    ? req.body.state
    : (req.body && typeof req.body === 'object' && !Array.isArray(req.body) ? req.body : null);

  if (!incoming) {
    return res.status(400).json({ ok: false, error: 'Missing state object' });
  }

  const rawBaseRev = req.body && req.body.base_rev;
  const baseRev = typeof rawBaseRev === 'number' && Number.isInteger(rawBaseRev) && rawBaseRev >= 0
    ? rawBaseRev
    : null;

  try {
    const existingRes = await pool.query(
      'SELECT state, rev, updated_at FROM family_state WHERE id = $1',
      [STATE_ROW_ID]
    );

    if (existingRes.rows.length === 0) {
      // Fresh DB: only allow seeding if client explicitly knows DB is empty (base_rev === 0)
      if (baseRev !== 0) {
        return res.status(409).json({
          ok: false,
          conflict: true,
          state: null,
          rev: 0,
          updated_at: null
        });
      }
      const ins = await pool.query(
        `INSERT INTO family_state (id, state, rev, updated_at)
         VALUES ($1, $2::jsonb, 1, NOW())
         ON CONFLICT (id) DO NOTHING
         RETURNING rev, updated_at`,
        [STATE_ROW_ID, JSON.stringify(incoming)]
      );
      if (ins.rows.length > 0) {
        const updatedAt = ins.rows[0].updated_at
          ? new Date(ins.rows[0].updated_at).toISOString()
          : new Date().toISOString();
        return res.json({ ok: true, rev: Number(ins.rows[0].rev) || 1, updated_at: updatedAt });
      }
      // Another device seeded at the same instant — fall through to conflict response
    } else {
      const existing = existingRes.rows[0];
      const existingHasCat = Boolean(existing.state && existing.state.cat && existing.state.cat.name);
      const incomingHasCat = Boolean(incoming.cat && incoming.cat.name);

      // Never allow an uninitialized client to wipe an already-created family cat
      if (existingHasCat && !incomingHasCat) {
        return res.status(409).json({
          ok: false,
          conflict: true,
          reason: 'uninitialized_state',
          state: existing.state,
          rev: Number(existing.rev) || 1,
          updated_at: existing.updated_at ? new Date(existing.updated_at).toISOString() : null
        });
      }

      if (baseRev !== null) {
        const upd = await pool.query(
          `UPDATE family_state
           SET state = family_state.state || $2::jsonb,
               rev = family_state.rev + 1,
               updated_at = NOW()
           WHERE id = $1 AND rev = $3
           RETURNING rev, updated_at`,
          [STATE_ROW_ID, JSON.stringify(incoming), baseRev]
        );
        if (upd.rows.length > 0) {
          const updatedAt = upd.rows[0].updated_at
            ? new Date(upd.rows[0].updated_at).toISOString()
            : new Date().toISOString();
          return res.json({ ok: true, rev: Number(upd.rows[0].rev), updated_at: updatedAt });
        }
      }
    }

    // Conflict: client's base_rev is stale or missing — return latest server state without overwriting
    const latestRes = await pool.query(
      'SELECT state, rev, updated_at FROM family_state WHERE id = $1',
      [STATE_ROW_ID]
    );
    const latest = latestRes.rows[0];
    return res.status(409).json({
      ok: false,
      conflict: true,
      state: latest ? latest.state : null,
      rev: latest ? (Number(latest.rev) || 1) : 0,
      updated_at: latest && latest.updated_at ? new Date(latest.updated_at).toISOString() : null
    });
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
