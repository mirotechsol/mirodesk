-- MiroDesk v1.2: service calls from the tray (like OmniPrint), web push to the console / phone
ALTER TABLE customers ADD COLUMN report_token TEXT;
CREATE TABLE IF NOT EXISTS service_calls (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_id INTEGER NOT NULL,
  device_id INTEGER,
  title TEXT NOT NULL,
  description TEXT,
  priority TEXT NOT NULL DEFAULT 'normal',
  status TEXT NOT NULL DEFAULT 'open',        -- open | accepted | done | cancelled
  assigned_to INTEGER,
  created_by INTEGER,
  created_at INTEGER NOT NULL,
  accepted_at INTEGER,
  closed_at INTEGER,
  closed_by INTEGER,
  actions TEXT,
  source TEXT,                                -- tray | web | console
  reporter TEXT,
  reporter_phone TEXT,
  cancel_token TEXT
);
CREATE INDEX IF NOT EXISTS ix_calls_status ON service_calls(status, created_at);
CREATE INDEX IF NOT EXISTS ix_calls_customer ON service_calls(customer_id, created_at);
CREATE TABLE IF NOT EXISTS call_photos (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  call_id INTEGER NOT NULL,
  mime TEXT NOT NULL,
  size INTEGER NOT NULL,
  data BLOB NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_photos_call ON call_photos(call_id);
CREATE TABLE IF NOT EXISTS notifications (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  title TEXT,
  body TEXT,
  url TEXT,
  created_at INTEGER NOT NULL,
  seen INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ix_notifications_user ON notifications(user_id, id);
CREATE TABLE IF NOT EXISTS push_subs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  endpoint TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
