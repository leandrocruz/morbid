-- Sessions for v2 tokens (morbid v4.0.0).
--
-- A v2 JWT carries identity claims plus `jti` = sessions.sid. Every token resolution checks that the row
-- exists, is not revoked and has not expired, so revoking the row revokes the token (logoff, password change,
-- API key removal, manager endpoints). Expired rows are deleted by the daily cleanup after sessions.retentionDays.
--
-- Idempotent: each statement guards on existence so re-runs are safe.

BEGIN;

CREATE TABLE IF NOT EXISTS sessions (
    sid          VARCHAR(64) NOT NULL                          ,
    created      TIMESTAMP   NOT NULL                          ,
    expires      TIMESTAMP   NOT NULL                          ,
    revoked      TIMESTAMP                                     ,
    revoked_by   BIGINT               REFERENCES users    (id) ,
    usr          BIGINT      NOT NULL REFERENCES users    (id) ,
    acc          BIGINT      NOT NULL REFERENCES accounts (id) ,
    kind         VARCHAR(32) NOT NULL                          ,
    impersonator BIGINT               REFERENCES users    (id) ,
    PRIMARY KEY (sid)
);

CREATE INDEX IF NOT EXISTS sessions_usr_live_idx ON sessions (usr) WHERE revoked IS NULL;
CREATE INDEX IF NOT EXISTS sessions_expires_idx  ON sessions (expires);

COMMIT;
