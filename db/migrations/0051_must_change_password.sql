-- Default admin is admin/admin and must change the password at first login.
ALTER TABLE users ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE users SET username = 'admin', display_name = 'admin'
WHERE is_break_glass = TRUE AND lower(username) = 'artex'
  AND NOT EXISTS (SELECT 1 FROM users u2 WHERE lower(u2.username) = 'admin');

UPDATE users SET must_change_password = TRUE
WHERE is_break_glass = TRUE AND lower(username) = 'admin';
