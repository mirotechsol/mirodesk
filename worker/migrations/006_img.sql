-- MiroDesk v1.2.6: browser image/video blurring (SafeView extension) per customer
ALTER TABLE customers ADD COLUMN pol_img TEXT NOT NULL DEFAULT 'off';
