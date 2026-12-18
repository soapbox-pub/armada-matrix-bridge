-- A Direct Invite whose channel keys are held for the Grant behind them, until
-- then. Its row is kept either way: a re-delivery of a held wrap goes back to
-- its community, and no wrap seen before reads as an invitation back.
ALTER TABLE direct_invites ADD COLUMN held_until TIMESTAMPTZ;
