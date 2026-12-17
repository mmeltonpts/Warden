-- Forward destination classes and the exposure measurement (roadmap R9, 0.1.31).
--
-- Every external forward used to get the same "critical" line. The forwarding watch now sorts each
-- destination (src/lib/forwarding-watch.ts classifyDestination): internal, partner (Settings →
-- Forwarding watch → partner domains), personal (a personal-mail provider) or other (anything else
-- outside the district, including an address Warden cannot read). And Measure exposure on
-- /forwarding queues a read-only job of the new kind FORWARD_EXPOSURE that counts how much mail
-- could have been forwarded (src/lib/forward-exposure.ts).
--
-- Additive only: one nullable column, one enum value.
--
--   WardenForwardItem.destClass   NULL until the forwarding watch's next pass classifies the row. The
--                                 lists are settings, so the scan writes it on every pass. Not
--                                 backfilled here: the class depends on settings this SQL cannot read.
--                                 Until then the page shows "not classified yet" and the row is raised
--                                 from `external`, exactly as before.
--
-- Postgres 12+ permits ALTER TYPE ... ADD VALUE inside a transaction provided the new value is not
-- USED in that same transaction. Nothing here writes a FORWARD_EXPOSURE row.

-- AlterEnum
ALTER TYPE "WardenJobKind" ADD VALUE IF NOT EXISTS 'FORWARD_EXPOSURE';

-- AlterTable
ALTER TABLE "WardenForwardItem" ADD COLUMN "destClass" TEXT;
