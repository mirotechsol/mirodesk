-- MiroDesk v1.2.1: instant internet lock / policy changes (agent long-poll /api/agent/wait)
ALTER TABLE devices ADD COLUMN wake_at INTEGER;
