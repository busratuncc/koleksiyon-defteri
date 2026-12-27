CREATE TABLE IF NOT EXISTS users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text NOT NULL UNIQUE,
  display_name text NOT NULL, two_factor_enabled boolean NOT NULL DEFAULT false,
  totp_secret_enc text, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS credentials (
  id text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key text NOT NULL, counter bigint NOT NULL DEFAULT 0, transports text[] NOT NULL DEFAULT '{}',
  device_type text NOT NULL DEFAULT 'singleDevice', backed_up boolean NOT NULL DEFAULT false,
  name text NOT NULL DEFAULT 'Passkey', created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS auth_challenges (
  token_hash text PRIMARY KEY, user_id uuid REFERENCES users(id) ON DELETE CASCADE,
  challenge text NOT NULL, purpose text NOT NULL CHECK (purpose IN ('register','login','stepup')),
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS pending_totp (
  token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash text PRIMARY KEY, user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL, revoked_at timestamptz, step_up_until timestamptz,
  label text NOT NULL DEFAULT 'Bu cihaz', ip text
);
CREATE TABLE IF NOT EXISTS recovery_codes (
  user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE, code_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(), used_at timestamptz,
  PRIMARY KEY(user_id, code_hash)
);
CREATE TABLE IF NOT EXISTS collections (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  title text NOT NULL, category text NOT NULL, description text NOT NULL DEFAULT '', color text NOT NULL DEFAULT 'sage',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(), collection_id uuid NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
  title text NOT NULL, maker text NOT NULL DEFAULT '', acquired text, condition text NOT NULL DEFAULT '', note text NOT NULL DEFAULT '', favorite boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE items ADD COLUMN IF NOT EXISTS favorite boolean NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS sessions_user_active_idx ON sessions(user_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS collections_user_idx ON collections(user_id);
