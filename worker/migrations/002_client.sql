-- MiroDesk 1.1: content filter, internet lock, uninstall protection, Hebrew names, auto-update.
-- Run once on an existing mirodesk-db (D1 → Console). New databases get it from schema.sql.
ALTER TABLE customers ADD COLUMN pol_filter TEXT NOT NULL DEFAULT 'off';
ALTER TABLE customers ADD COLUMN pol_safesearch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE customers ADD COLUMN pol_cats TEXT;
ALTER TABLE customers ADD COLUMN pol_block TEXT;
ALTER TABLE customers ADD COLUMN pol_allow TEXT;
ALTER TABLE customers ADD COLUMN pol_lock TEXT NOT NULL DEFAULT 'off';
ALTER TABLE customers ADD COLUMN pol_protect INTEGER NOT NULL DEFAULT 1;
ALTER TABLE devices ADD COLUMN policy TEXT;
ALTER TABLE devices ADD COLUMN uninst_secret TEXT;
ALTER TABLE devices ADD COLUMN unlock_until INTEGER;
ALTER TABLE devices ADD COLUMN pol_status TEXT;
ALTER TABLE devices ADD COLUMN label_from_install INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN uninstalled_at INTEGER;
CREATE TABLE IF NOT EXISTS web_blocks (device_id INTEGER NOT NULL, day INTEGER NOT NULL, domain TEXT NOT NULL, count INTEGER NOT NULL, PRIMARY KEY (device_id, day, domain));
