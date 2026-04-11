-- gen_random_uuid() lives in pgcrypto on PostgreSQL 12 and is built in from 13
-- onwards. Requesting the extension keeps the migration working on both.
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    -- 254 is the practical address limit from RFC 5321, not 255.
    email         VARCHAR(254) NOT NULL,

    -- TEXT rather than a sized column. A bcrypt digest is 60 characters today,
    -- but pinning the width means the day this service moves to argon2id the
    -- migration is a schema change under load rather than a code change.
    password_hash TEXT NOT NULL,

    first_name    VARCHAR(100) NOT NULL,
    last_name     VARCHAR(100) NOT NULL,
    phone         VARCHAR(30),

    -- Deactivation and deletion are different states. is_active is an
    -- administrative suspension the user can be brought back from; deleted_at
    -- is the user leaving.
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,

    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at    TIMESTAMPTZ
);

-- Uniqueness is enforced on LOWER(email) rather than on email directly.
--
-- The domain already lowercases every address before it is stored, so this is
-- belt and braces — but it is the belt that survives a future code path that
-- forgets to normalise, and the cost is one index either way.
--
-- It is also partial. Only live accounts occupy an address, so somebody who
-- deletes their account can register again with the same email later. A plain
-- unique index would lock that address away forever, which is a strange thing
-- to tell a returning customer. The old row keeps its own id, so historical
-- orders still point at the account that actually placed them.
CREATE UNIQUE INDEX idx_users_email_live ON users (LOWER(email)) WHERE deleted_at IS NULL;

-- Keeping updated_at correct in a trigger rather than in application code
-- means it stays correct for migrations, backfills and manual fixes too.
CREATE OR REPLACE FUNCTION set_updated_at() RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_users_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
