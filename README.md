# Detect2day

Static digital-forensics workspace with Supabase email/password authentication and per-user cloud persistence.

## Deploy to Vercel
1. Ensure the repository root contains `index.html`, `styles.css`, `js/`, `data/`, `package.json`, and `vercel.json` (do not leave them one directory deeper).
2. In Vercel, set **Root Directory** to the folder containing `package.json` and `index.html` (normally `./`).
3. Set **Framework Preset** to **Other**. Build Command: `npm run build`. Output Directory: `dist`.
4. Redeploy.

The build script copies the existing static app into `dist/`; no server entrypoint is required.

## Supabase setup
1. In Supabase, enable Authentication > Providers > Email.
2. Run `supabase-setup.sql` in Dashboard > SQL Editor.
3. `js/supabase-config.js` contains the Supabase project URL and publishable/anon key. Never add a `service_role` key to browser code.
4. Create a test user in Authentication > Users, or use the app's signup form.
5. Add the deployed Vercel URL to Supabase Authentication > URL Configuration > Redirect URLs if email confirmation is enabled.

## Data model
Each user's cases, evidence, timeline, threats, phishing scan history and related workspace state are stored as one JSONB document in `detect2night_user_data`. Supabase Auth identifies the user; RLS enforces ownership. Browser local storage remains as a local cache/demo fallback.
