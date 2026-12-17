-- Keep watching allow-listed public OAuth clients (0.1.34, panel rule C1).
--
-- Until 0.1.34 the grant monitor dropped every authorization by a client ID on the allow-list, so once an
-- admin allow-listed iOS Mail an intruder who added a stolen account to iPhone Mail left no grant row: the
-- bulk close's "an app was granted access since the sign-in" gate could not see it, and nothing reopened a
-- bulk-closed flag on that mailbox.
--
-- WardenGrantFlag gains:
--   listed   true when the client ID was on oauthWatch.allowClientIds and is not classed service
--            (oauthWatch.serviceClientIds). Such a row is also recordOnly: never on the needs-a-human queue,
--            never emailed, never an "open grant flag" to the mass-mail or data-export watch, shown only on
--            the OAuth grants page's Listed apps tab. It counts for the bulk close's "grant since the
--            sign-in" gate and reopens the mailbox's bulk-closed flags.
--
-- Additive only: one column with a default and one index. No data is changed — every existing row was
-- recorded for a client that was NOT allow-listed at the time, so false is right for all of them, and
-- nothing is backfilled from note text.

-- AlterTable
ALTER TABLE "WardenGrantFlag" ADD COLUMN "listed" BOOLEAN NOT NULL DEFAULT false;

-- CreateIndex
CREATE INDEX "WardenGrantFlag_listed_ts_idx" ON "WardenGrantFlag"("listed", "ts");
