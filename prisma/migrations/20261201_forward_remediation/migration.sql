-- Remove a forward, forwarding address or delegate from the Forwarding page, with read-back (roadmap R5).
-- An item an operator removed with the page's Remove button, and that a live read-back then showed
-- gone, is marked inactive with who removed it and when. The columns stay set if the item comes back,
-- so the forwarding watch can tell "came back after Warden removed it" (lastSeen later than
-- remediatedAt) from a forward the user took down and re-added on their own.
-- Additive only: two nullable columns on WardenForwardItem. Existing rows start with both NULL.
ALTER TABLE "WardenForwardItem" ADD COLUMN "remediatedAt" TIMESTAMP(3);
ALTER TABLE "WardenForwardItem" ADD COLUMN "remediatedBy" TEXT;
