-- MiroDesk v1.2.8: YouTube restriction per customer
ALTER TABLE customers ADD COLUMN pol_youtube TEXT NOT NULL DEFAULT 'off';
ALTER TABLE customers ADD COLUMN pol_yt_allow TEXT;
