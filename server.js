const crypto = require('crypto');
const path = require('path');
const express = require('express');
const { Pool } = require('pg');

const PORT = Number(process.env.PORT) || 3000;
const FAMILY_PASSCODE = process.env.FAMILY_PASSCODE || '';
const DATABASE_URL = process.env.DATABASE_URL || '';
const ALLOW_MEMORY_STORE = process.env.ALLOW_MEMORY_STORE === '1';
const STATE_ROW_ID = 'family';
const SYNC_VERSION = 3;

if (!DATABASE_URL && !ALLOW_MEMORY_STORE) {
  console.warn('[warn] DATABASE_URL is not set. Database operations will fail until configured.');
}
if (!FAMILY_PASSCODE) {
  console.warn('[warn] FAMILY_PASSCODE is not set. Auth endpoints will reject all requests.');
}

const isLocalDb = /localhost|127\.0\.0\.1/.test(DATABASE_URL);
const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      ssl: isLocalDb ? false : { rejectUnauthorized: false }
    })
  : null;

// Optional in-memory store strictly for local automated testing (ALLOW_MEMORY_STORE=1, no DATABASE_URL)
let memRow = null;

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

function isIsoDay(s) {
  return typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s);
}

function claimRank(c) {
  if (!c || typeof c !== 'object') return 0;
  if (c.status === 'approved') return 3;
  if (c.status === 'waiting') return 2;
  if (c.status === 'rejected') return 1;
  return 0;
}

// Safe additive merge for legacy cached clients that do not send base_rev
function mergeLegacyState(existing, incoming) {
  const out = Object.assign({}, existing, incoming);
  const exDay = isIsoDay(existing.day) ? existing.day : '';
  const inDay = isIsoDay(incoming.day) ? incoming.day : '';

  // Never go backwards in day
  if (exDay && inDay && inDay < exDay) {
    out.day = existing.day;
    out.claims = existing.claims || {};
  } else if (exDay === inDay) {
    const mergedClaims = Object.assign({}, existing.claims || {});
    const inClaims = incoming.claims && typeof incoming.claims === 'object' ? incoming.claims : {};
    for (const k of Object.keys(inClaims)) {
      const exC = mergedClaims[k];
      const inC = inClaims[k];
      if (!exC || claimRank(inC) >= claimRank(exC)) {
        mergedClaims[k] = inC;
      }
    }
    out.claims = mergedClaims;
  }

  // Never let a legacy cached client wipe paws downwards
  const exPaws = Number(existing.paws);
  const inPaws = Number(incoming.paws);
  if (Number.isFinite(exPaws) && Number.isFinite(inPaws)) {
    out.paws = Math.max(exPaws, inPaws);
  } else if (Number.isFinite(exPaws)) {
    out.paws = exPaws;
  }

  // Union owned decor and toys
  if (existing.decor && typeof existing.decor === 'object') {
    const exOwned = Array.isArray(existing.decor.owned) ? existing.decor.owned : [];
    const inOwned = incoming.decor && Array.isArray(incoming.decor.owned) ? incoming.decor.owned : [];
    out.decor = Object.assign({}, existing.decor, incoming.decor || {}, {
      owned: Array.from(new Set([...exOwned, ...inOwned]))
    });
  }
  if (Array.isArray(existing.toysOwned) || Array.isArray(incoming.toysOwned)) {
    const exToys = Array.isArray(existing.toysOwned) ? existing.toysOwned : [];
    const inToys = Array.isArray(incoming.toysOwned) ? incoming.toysOwned : [];
    out.toysOwned = Array.from(new Set([...exToys, ...inToys]));
  }

  // Keep higher garden progress for same week
  if (existing.garden && incoming.garden && existing.garden.week === incoming.garden.week) {
    const plants = {};
    const kids = new Set([
      ...Object.keys(existing.garden.plants || {}),
      ...Object.keys(incoming.garden.plants || {})
    ]);
    for (const kid of kids) {
      const ep = (existing.garden.plants && existing.garden.plants[kid]) || {};
      const ip = (incoming.garden.plants && incoming.garden.plants[kid]) || {};
      plants[kid] = {
        study: Math.max(Number(ep.study) || 0, Number(ip.study) || 0),
        ngaji: Math.max(Number(ep.ngaji) || 0, Number(ip.ngaji) || 0)
      };
    }
    out.garden = {
      week: existing.garden.week,
      bloomedWeeks: Math.max(Number(existing.garden.bloomedWeeks) || 0, Number(incoming.garden.bloomedWeeks) || 0),
      plants
    };
  }

  return out;
}

async function dbGetRow() {
  if (!pool && ALLOW_MEMORY_STORE) {
    return memRow ? Object.assign({}, memRow) : null;
  }
  const result = await pool.query(
    'SELECT state, rev, updated_at FROM family_state WHERE id = $1',
    [STATE_ROW_ID]
  );
  if (result.rows.length === 0) return null;
  const row = result.rows[0];
  return {
    state: row.state,
    rev: Number(row.rev) || 1,
    updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : null
  };
}

async function dbInsertInitial(incoming) {
  if (!pool && ALLOW_MEMORY_STORE) {
    if (memRow) return null;
    memRow = {
      state: JSON.parse(JSON.stringify(incoming)),
      rev: 1,
      updated_at: new Date().toISOString()
    };
    return Object.assign({}, memRow);
  }
  const ins = await pool.query(
    `INSERT INTO family_state (id, state, rev, updated_at)
     VALUES ($1, $2::jsonb, 1, NOW())
     ON CONFLICT (id) DO NOTHING
     RETURNING state, rev, updated_at`,
    [STATE_ROW_ID, JSON.stringify(incoming)]
  );
  if (ins.rows.length === 0) return null;
  const row = ins.rows[0];
  return {
    state: row.state,
    rev: Number(row.rev) || 1,
    updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : new Date().toISOString()
  };
}

async function dbUpdateAtRev(nextState, expectedRev) {
  if (!pool && ALLOW_MEMORY_STORE) {
    if (!memRow || memRow.rev !== expectedRev) return null;
    memRow = {
      state: Object.assign({}, memRow.state, JSON.parse(JSON.stringify(nextState))),
      rev: memRow.rev + 1,
      updated_at: new Date().toISOString()
    };
    return Object.assign({}, memRow);
  }
  const upd = await pool.query(
    `UPDATE family_state
     SET state = family_state.state || $2::jsonb,
         rev = family_state.rev + 1,
         updated_at = NOW()
     WHERE id = $1 AND rev = $3
     RETURNING state, rev, updated_at`,
    [STATE_ROW_ID, JSON.stringify(nextState), expectedRev]
  );
  if (upd.rows.length === 0) return null;
  const row = upd.rows[0];
  return {
    state: row.state,
    rev: Number(row.rev),
    updated_at: row.updated_at ? new Date(row.updated_at).toISOString() : new Date().toISOString()
  };
}

async function initDb() {
  if (!pool) return;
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

// Never cache API responses in browser, proxy, or service worker
app.use('/api', (_req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  next();
});

// Health check for Render cold-start wake-up
app.get('/api/health', (_req, res) => {
  res.json({ ok: true, syncVersion: SYNC_VERSION });
});

// One-time device passcode verification
app.post('/api/auth', (req, res) => {
  const passcode = req.body && typeof req.body.passcode === 'string' ? req.body.passcode : '';
  if (!passcodeMatches(passcode)) {
    return res.status(401).json({ ok: false, error: 'Invalid family passcode' });
  }
  return res.json({ ok: true, syncVersion: SYNC_VERSION });
});

// Fetch latest shared family state
app.get('/api/state', requirePasscode, async (_req, res) => {
  try {
    const row = await dbGetRow();
    if (!row) {
      return res.json({ state: null, rev: 0, updated_at: null, syncVersion: SYNC_VERSION });
    }
    return res.json({
      state: row.state,
      rev: row.rev,
      updated_at: row.updated_at,
      syncVersion: SYNC_VERSION
    });
  } catch (err) {
    console.error('[GET /api/state]', err.message);
    return res.status(500).json({ ok: false, error: 'Database error' });
  }
});

// Save shared family state with optimistic concurrency guard (rev) + safe legacy merge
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
    const existing = await dbGetRow();

    if (!existing) {
      const incomingHasCat = Boolean(incoming.cat && incoming.cat.name);
      // Fresh DB: allow seeding when client knows DB is empty (base_rev === 0) or legacy client with a created cat
      if (baseRev !== 0 && !(baseRev === null && incomingHasCat)) {
        return res.status(409).json({
          ok: false,
          conflict: true,
          state: null,
          rev: 0,
          updated_at: null
        });
      }
      const inserted = await dbInsertInitial(incoming);
      if (inserted) {
        return res.json({ ok: true, rev: inserted.rev, updated_at: inserted.updated_at });
      }
      // Another device seeded at the same instant — fall through to conflict response
    } else {
      const existingHasCat = Boolean(existing.state && existing.state.cat && existing.state.cat.name);
      const incomingHasCat = Boolean(incoming.cat && incoming.cat.name);

      // Never allow an uninitialized client to wipe an already-created family cat
      if (existingHasCat && !incomingHasCat) {
        return res.status(409).json({
          ok: false,
          conflict: true,
          reason: 'uninitialized_state',
          state: existing.state,
          rev: existing.rev,
          updated_at: existing.updated_at
        });
      }

      // Never allow an older calendar day to overwrite a newer calendar day's claims
      const exDay = isIsoDay(existing.state && existing.state.day) ? existing.state.day : '';
      const inDay = isIsoDay(incoming.day) ? incoming.day : '';
      if (exDay && inDay && inDay < exDay) {
        return res.status(409).json({
          ok: false,
          conflict: true,
          reason: 'stale_day',
          state: existing.state,
          rev: existing.rev,
          updated_at: existing.updated_at
        });
      }

      if (baseRev !== null) {
        const updated = await dbUpdateAtRev(incoming, baseRev);
        if (updated) {
          return res.json({ ok: true, rev: updated.rev, updated_at: updated.updated_at });
        }
      } else {
        // Legacy cached client without base_rev: safely merge additive progress instead of blocking forever
        const merged = mergeLegacyState(existing.state || {}, incoming);
        const updated = await dbUpdateAtRev(merged, existing.rev);
        if (updated) {
          return res.json({
            ok: true,
            merged: true,
            state: updated.state,
            rev: updated.rev,
            updated_at: updated.updated_at
          });
        }
      }
    }

    // Conflict: client's base_rev is stale — return latest server state so v3 client can 3-way merge & retry
    const latest = await dbGetRow();
    return res.status(409).json({
      ok: false,
      conflict: true,
      state: latest ? latest.state : null,
      rev: latest ? latest.rev : 0,
      updated_at: latest ? latest.updated_at : null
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
    if (pool) {
      await initDb();
      console.log('[db] family_state table ready');
    } else if (ALLOW_MEMORY_STORE) {
      console.log('[db] running with in-memory test store (ALLOW_MEMORY_STORE=1)');
    }
  } catch (err) {
    console.error('[db] failed to initialize table:', err.message);
  }

  app.listen(PORT, () => {
    console.log(`[server] Kucing Sholeh (sync v${SYNC_VERSION}) listening on port ${PORT}`);
  });
}

start();
