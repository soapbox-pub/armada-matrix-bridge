-- The Role every Matrix user is given on Armada (`/bridge role`): NULL takes a
-- Role named "Matrix" or "Bridged" if there is one, '' gives none, otherwise
-- a role id.
ALTER TABLE communities ADD COLUMN bridged_role TEXT;
