# Kucing Sholeh

Deployable **Render + Neon Postgres + PWA** version of Kucing Sholeh.

## Local Run

1. Set the required environment variables (for example in your shell or a local `.env` file — never commit `.env`):
   - `DATABASE_URL` — your Neon Postgres connection string
   - `FAMILY_PASSCODE` — shared family passcode for one-time device sign-in
   - `PORT` — optional (defaults to `3000`)

2. Install dependencies and start the server:
   ```bash
   npm install
   npm start
   ```

3. Open `http://localhost:3000` in your browser.

## Render Deployment

Create a new **Web Service** on Render pointing to the `kucing-sholeh/` directory:
- **Build Command:** `npm install`
- **Start Command:** `npm start`
- **Environment Variables:**
  - `DATABASE_URL` — Neon Postgres connection string (SSL is enabled automatically)
  - `FAMILY_PASSCODE` — your chosen family passcode

On startup, the server automatically creates the `family_state` table if it does not exist.
