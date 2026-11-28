-- A scope stores the rows that look like Warden's own notifications instead of dropping them (S3 review:
-- both tests read sender-controlled fields, so a lure dressed as a Warden notice vanished from the
-- sweep's mailbox list and from the pick list). Additive; existing findings are ordinary rows.
ALTER TABLE "WardenFinding" ADD COLUMN "ownTraffic" BOOLEAN NOT NULL DEFAULT false;
