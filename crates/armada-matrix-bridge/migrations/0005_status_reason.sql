-- Why a community was revoked, so `list` and `status` can still say it after
-- a restart, when its actor no longer runs.
ALTER TABLE communities ADD COLUMN status_reason TEXT;
