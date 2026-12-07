-- MiroDesk v1.2.2: anti-ransomware on/off per customer (default on)
ALTER TABLE customers ADD COLUMN pol_ransom INTEGER NOT NULL DEFAULT 1;
