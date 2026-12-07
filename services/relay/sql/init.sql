CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL DEFAULT 'active',
  frozen_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  signing_public_key TEXT NOT NULL,
  x25519_public_key TEXT NOT NULL,
  push_platform TEXT,
  push_token TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_challenges (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  nonce TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
  id TEXT PRIMARY KEY,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS conversations (
  id TEXT PRIMARY KEY,
  status TEXT NOT NULL DEFAULT 'pending',
  created_by_device_id TEXT NOT NULL REFERENCES devices(id),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS conversation_members (
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL,
  invited_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  accepted_at TIMESTAMPTZ,
  PRIMARY KEY (conversation_id, user_id)
);

CREATE TABLE IF NOT EXISTS delivery_audit (
  id TEXT PRIMARY KEY,
  conversation_id TEXT NOT NULL REFERENCES conversations(id),
  envelope_id TEXT NOT NULL,
  sender_device_id TEXT NOT NULL REFERENCES devices(id),
  recipient_device_id TEXT NOT NULL REFERENCES devices(id),
  queued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  delivered_at TIMESTAMPTZ,
  acked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS stamp_bundles (
  id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL UNIQUE,
  conversation_id TEXT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  initiator_user_id TEXT NOT NULL REFERENCES users(id),
  recipient_user_id TEXT NOT NULL REFERENCES users(id),
  share_count INTEGER NOT NULL CHECK (share_count BETWEEN 2 AND 10),
  bundle_sequence INTEGER NOT NULL CHECK (bundle_sequence >= 0),
  state TEXT NOT NULL CHECK (
    state IN ('proposed', 'pairing', 'ready', 'consumed', 'expired', 'failed')
  ),
  expires_at TIMESTAMPTZ NOT NULL,
  consumed_message_id TEXT UNIQUE,
  consumed_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (conversation_id, initiator_user_id, recipient_user_id, bundle_sequence)
);

-- Bundles made before protocol v3 keep version 2 and are never offered again.
-- New bundles always set the version they were made with.
ALTER TABLE stamp_bundles
  ADD COLUMN IF NOT EXISTS protocol_version SMALLINT NOT NULL DEFAULT 2,
  ADD COLUMN IF NOT EXISTS failed_reason TEXT;

-- When the bundle became consumed, failed or expired. Finished bundles are
-- deleted 30 days after this.
ALTER TABLE stamp_bundles
  ADD COLUMN IF NOT EXISTS finished_at TIMESTAMPTZ;

-- Stamp books: one setup makes stamp_count stamps, one message each. Bundles
-- made before stamp books made one stamp. expires_at stays the end of the
-- setup window; a ready book lasts until every stamp in it is used, and
-- consumed_message_id is no longer written (stamp_book_stamps names the
-- message of each stamp).
ALTER TABLE stamp_bundles
  ADD COLUMN IF NOT EXISTS stamp_count SMALLINT NOT NULL DEFAULT 1;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'stamp_bundles'::regclass
      AND conname = 'stamp_bundles_stamp_count_check'
  ) THEN
    ALTER TABLE stamp_bundles
      ADD CONSTRAINT stamp_bundles_stamp_count_check
      CHECK (stamp_count BETWEEN 1 AND 10);
  END IF;
END
$$;

-- One row per stamp of a book, made in the transaction that makes the book
-- ready (or, for a book made before this table, when it is first sent on).
-- Sender and recipient follow the protocol's direction rule
-- (stampSenderRole) and never change. Sending sets consumed_at and
-- message_id, once, in the transaction that stores the message.
CREATE TABLE IF NOT EXISTS stamp_book_stamps (
  bundle_id TEXT NOT NULL REFERENCES stamp_bundles(id) ON DELETE CASCADE,
  stamp_index SMALLINT NOT NULL CHECK (stamp_index BETWEEN 0 AND 9),
  sender_user_id TEXT NOT NULL REFERENCES users(id),
  recipient_user_id TEXT NOT NULL REFERENCES users(id),
  consumed_at TIMESTAMPTZ,
  message_id TEXT UNIQUE,
  PRIMARY KEY (bundle_id, stamp_index),
  CHECK (sender_user_id <> recipient_user_id),
  CHECK ((consumed_at IS NULL) = (message_id IS NULL))
);

CREATE TABLE IF NOT EXISTS stamp_helper_pairs (
  id TEXT PRIMARY KEY,
  bundle_id TEXT NOT NULL REFERENCES stamp_bundles(id) ON DELETE CASCADE,
  share_index INTEGER NOT NULL CHECK (share_index BETWEEN 0 AND 9),
  hpke_encapsulation TEXT,
  state TEXT NOT NULL DEFAULT 'waiting' CHECK (
    state IN ('waiting', 'paired', 'confirmed')
  ),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (bundle_id, share_index)
);

CREATE TABLE IF NOT EXISTS stamp_helper_registrations (
  id TEXT PRIMARY KEY,
  access_token_hash TEXT NOT NULL UNIQUE,
  hpke_public_key TEXT,
  expires_at TIMESTAMPTZ NOT NULL,
  attached_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Protocol v3 check code: each helper commits to a secret nonce when it
-- registers and reveals it once its pair's key exchange is fixed.
ALTER TABLE stamp_helper_registrations
  ADD COLUMN IF NOT EXISTS check_commitment TEXT,
  ADD COLUMN IF NOT EXISTS check_nonce TEXT,
  ADD COLUMN IF NOT EXISTS check_revealed_at TIMESTAMPTZ;

-- The relay deletes a helper's public key once its pair is confirmed or its
-- stamp is stopped. Databases made before that have the key as NOT NULL; only
-- touch the column (which locks the table) while that is still so.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_attribute
    WHERE attrelid = 'stamp_helper_registrations'::regclass
      AND attname = 'hpke_public_key'
      AND attnotnull
  ) THEN
    ALTER TABLE stamp_helper_registrations
      ALTER COLUMN hpke_public_key DROP NOT NULL;
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS stamp_helper_registrations_expires_idx
  ON stamp_helper_registrations (expires_at);

CREATE TABLE IF NOT EXISTS stamp_helper_sides (
  pair_id TEXT NOT NULL REFERENCES stamp_helper_pairs(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('initiator', 'recipient')),
  invite_token_hash TEXT UNIQUE,
  helper_registration_id TEXT UNIQUE REFERENCES stamp_helper_registrations(id),
  hpke_public_key TEXT,
  joined_at TIMESTAMPTZ,
  confirmed_at TIMESTAMPTZ,
  PRIMARY KEY (pair_id, role)
);

ALTER TABLE stamp_helper_sides
  ALTER COLUMN invite_token_hash DROP NOT NULL;

ALTER TABLE stamp_helper_sides
  ADD COLUMN IF NOT EXISTS helper_registration_id TEXT UNIQUE
  REFERENCES stamp_helper_registrations(id);

CREATE TABLE IF NOT EXISTS stamp_helper_attachment_claims (
  id TEXT PRIMARY KEY,
  registration_id TEXT NOT NULL REFERENCES stamp_helper_registrations(id) ON DELETE CASCADE,
  pair_id TEXT NOT NULL,
  role TEXT NOT NULL,
  claimant_user_id TEXT NOT NULL REFERENCES users(id),
  link_code_hash TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  approved_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  FOREIGN KEY (pair_id, role) REFERENCES stamp_helper_sides(pair_id, role) ON DELETE CASCADE,
  UNIQUE (registration_id, link_code_hash)
);

CREATE INDEX IF NOT EXISTS stamp_helper_claims_pending_idx
  ON stamp_helper_attachment_claims (registration_id, expires_at)
  WHERE approved_at IS NULL;

CREATE TABLE IF NOT EXISTS stamp_messages (
  id TEXT PRIMARY KEY,
  version INTEGER NOT NULL CHECK (version IN (2, 3)),
  conversation_id TEXT NOT NULL REFERENCES conversations(id),
  bundle_id TEXT NOT NULL REFERENCES stamp_bundles(id),
  sender_user_id TEXT NOT NULL REFERENCES users(id),
  recipient_user_id TEXT NOT NULL REFERENCES users(id),
  ciphertext TEXT NOT NULL CHECK (ciphertext ~ '^[A-Z]{1,26}$'),
  sender_signing_key_id TEXT NOT NULL REFERENCES devices(id),
  signature TEXT NOT NULL,
  client_created_at TIMESTAMPTZ NOT NULL,
  accepted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  -- No longer written: an acknowledged message is deleted. The sweep removes
  -- rows acknowledged before that.
  acknowledged_at TIMESTAMPTZ
);

-- Databases made before protocol v3 only allow version 2 messages. This file
-- runs again whenever it changes, so it only touches the constraint (which
-- locks the table) when the stored definition is not already the current one.
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'stamp_messages'::regclass
      AND conname = 'stamp_messages_version_check'
      AND pg_get_constraintdef(oid) = 'CHECK ((version = ANY (ARRAY[2, 3])))'
  ) THEN
    ALTER TABLE stamp_messages
      DROP CONSTRAINT IF EXISTS stamp_messages_version_check;
    ALTER TABLE stamp_messages
      ADD CONSTRAINT stamp_messages_version_check CHECK (version IN (2, 3));
  END IF;
END
$$;

CREATE INDEX IF NOT EXISTS stamp_messages_recipient_pending_idx
  ON stamp_messages (recipient_user_id, accepted_at)
  WHERE acknowledged_at IS NULL;

-- Stamp books: a bundle carries one message per stamp, so each message names
-- its stamp. Messages from before stamp books used the only stamp, 0.
ALTER TABLE stamp_messages
  ADD COLUMN IF NOT EXISTS stamp_index SMALLINT NOT NULL DEFAULT 0;

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'stamp_messages'::regclass
      AND conname = 'stamp_messages_stamp_index_check'
  ) THEN
    ALTER TABLE stamp_messages
      ADD CONSTRAINT stamp_messages_stamp_index_check
      CHECK (stamp_index BETWEEN 0 AND 9);
  END IF;
END
$$;

-- Databases made before stamp books allow one message per bundle. Only
-- touch the table (which locks it) while that old constraint is still there.
DO $$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_constraint
    WHERE conrelid = 'stamp_messages'::regclass
      AND conname = 'stamp_messages_bundle_id_key'
  ) THEN
    ALTER TABLE stamp_messages
      DROP CONSTRAINT stamp_messages_bundle_id_key;
  END IF;
END
$$;

-- One message per stamp. stamp_book_stamps already allows only one; this
-- index backs it up and serves lookups by bundle (the sweep).
CREATE UNIQUE INDEX IF NOT EXISTS stamp_messages_bundle_stamp_idx
  ON stamp_messages (bundle_id, stamp_index);

-- One row. A sweep runs only for the request whose UPDATE moves last_run_at
-- forward, so many relay instances never sweep at the same time.
CREATE TABLE IF NOT EXISTS relay_maintenance (
  id SMALLINT PRIMARY KEY CHECK (id = 1),
  last_run_at TIMESTAMPTZ NOT NULL
);

INSERT INTO relay_maintenance (id, last_run_at)
VALUES (1, 'epoch')
ON CONFLICT (id) DO NOTHING;

-- Fixed-window request counters. subject is an HMAC of the client address,
-- token or user id, never the raw value. Old windows are swept.
CREATE TABLE IF NOT EXISTS rate_limit_windows (
  bucket TEXT NOT NULL,
  subject BYTEA NOT NULL,
  window_start TIMESTAMPTZ NOT NULL,
  hits INTEGER NOT NULL,
  PRIMARY KEY (bucket, subject, window_start)
);

CREATE INDEX IF NOT EXISTS rate_limit_windows_start_idx
  ON rate_limit_windows (window_start);

-- The SHA-256 of this file from its last run. A cold start skips the file
-- while it matches.
CREATE TABLE IF NOT EXISTS schema_meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
