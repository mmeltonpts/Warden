-- OAuth grant scope classes (roadmap R7, review G5 / G3, 0.1.31).
--
-- Before 0.1.31 a grant was "mail-capable" or nothing: one regex that knew only the scopes that send or
-- change mail, so an app that could read every email (gmail.readonly) or every Drive file (drive) was
-- described as "sign-in only". src/lib/scope-classes.ts now gives each scope a class: mailRead,
-- mailWrite, driveFull, contacts, admin, identity or other.
--
-- WardenGrantFlag gains:
--   classes     JSON ScopeClass[] — what the grant can do. NULL = recorded before 0.1.31 and its stored
--               scopes could not be classified; the page shows "not classified (before 0.1.31)".
--   recordOnly  true when no class of the grant is in Settings → OAuth grants → Flag these classes (by
--               default a Drive- or contacts-only grant). Such a row is kept for measurement and shown
--               apart on /grants; it is never on the needs-a-human queue, never emailed, and never an
--               "open grant flag" to the mass-mail or data-export watch.
--   nameMatch   the allow-list NAME pattern the app's name matched while its client ID is not
--               allow-listed (review G3). Such a grant used to be dropped; it is now flagged and kept
--               on the queue, but not emailed on its own.
--
-- Additive only. Every existing row was flagged under the old rule, so recordOnly stays false and
-- nameMatch NULL. The backfill classifies each existing row from its stored scopes (a JSON string
-- array; before 0.1.31 it held only the mail-capable scopes), with the same table as
-- src/lib/scope-classes.ts — src/lib/grant-scope-migration.test.ts checks the two agree. The scopes
-- are read as text, never cast, so a malformed row is left NULL rather than failing the upgrade.

-- AlterTable
ALTER TABLE "WardenGrantFlag" ADD COLUMN "classes" TEXT;
ALTER TABLE "WardenGrantFlag" ADD COLUMN "recordOnly" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "WardenGrantFlag" ADD COLUMN "nameMatch" TEXT;

-- CreateIndex
CREATE INDEX "WardenGrantFlag_recordOnly_state_idx" ON "WardenGrantFlag"("recordOnly", "state");

-- Backfill: classes from the stored scopes.
WITH
scope_class (scope, cls) AS (VALUES
  ('https://mail.google.com/', 'mailRead'),
  ('https://mail.google.com/', 'mailWrite'),
  ('https://mail.google.com', 'mailRead'),
  ('https://mail.google.com', 'mailWrite'),
  ('mail.google.com', 'mailRead'),
  ('mail.google.com', 'mailWrite'),
  ('mail.google.com/', 'mailRead'),
  ('mail.google.com/', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.modify', 'mailRead'),
  ('https://www.googleapis.com/auth/gmail.modify', 'mailWrite'),
  ('gmail.modify', 'mailRead'),
  ('gmail.modify', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.settings.basic', 'mailWrite'),
  ('gmail.settings.basic', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.settings.sharing', 'mailWrite'),
  ('gmail.settings.sharing', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.compose', 'mailWrite'),
  ('gmail.compose', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.send', 'mailWrite'),
  ('gmail.send', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.insert', 'mailWrite'),
  ('gmail.insert', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.labels', 'mailWrite'),
  ('gmail.labels', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.readonly', 'mailRead'),
  ('gmail.readonly', 'mailRead'),
  ('https://www.googleapis.com/auth/gmail.metadata', 'mailRead'),
  ('gmail.metadata', 'mailRead'),
  ('https://www.googleapis.com/auth/script.send_mail', 'mailWrite'),
  ('script.send_mail', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.addons.current.action.compose', 'mailWrite'),
  ('gmail.addons.current.action.compose', 'mailWrite'),
  ('https://www.googleapis.com/auth/gmail.addons.current.message.action', 'mailRead'),
  ('gmail.addons.current.message.action', 'mailRead'),
  ('https://www.googleapis.com/auth/gmail.addons.current.message.metadata', 'mailRead'),
  ('gmail.addons.current.message.metadata', 'mailRead'),
  ('https://www.googleapis.com/auth/gmail.addons.current.message.readonly', 'mailRead'),
  ('gmail.addons.current.message.readonly', 'mailRead'),
  ('https://www.googleapis.com/auth/drive', 'driveFull'),
  ('drive', 'driveFull'),
  ('https://www.googleapis.com/auth/drive.readonly', 'driveFull'),
  ('drive.readonly', 'driveFull'),
  ('https://www.googleapis.com/auth/contacts', 'contacts'),
  ('contacts', 'contacts'),
  ('https://www.googleapis.com/auth/contacts.readonly', 'contacts'),
  ('contacts.readonly', 'contacts'),
  ('https://www.googleapis.com/auth/contacts.other.readonly', 'contacts'),
  ('contacts.other.readonly', 'contacts'),
  ('https://www.googleapis.com/auth/directory.readonly', 'contacts'),
  ('directory.readonly', 'contacts'),
  ('https://www.googleapis.com/auth/cloud-platform', 'admin'),
  ('cloud-platform', 'admin'),
  ('https://www.googleapis.com/auth/cloud-platform.read-only', 'admin'),
  ('cloud-platform.read-only', 'admin'),
  ('https://www.googleapis.com/auth/ediscovery', 'admin'),
  ('ediscovery', 'admin'),
  ('https://www.googleapis.com/auth/ediscovery.readonly', 'admin'),
  ('ediscovery.readonly', 'admin'),
  ('https://www.googleapis.com/auth/userinfo.email', 'identity'),
  ('userinfo.email', 'identity'),
  ('https://www.googleapis.com/auth/userinfo.profile', 'identity'),
  ('userinfo.profile', 'identity'),
  ('openid', 'identity'),
  ('email', 'identity'),
  ('profile', 'identity')
),
class_order (cls, ord) AS (VALUES
  ('mailRead', 0), ('mailWrite', 1), ('driveFull', 2), ('contacts', 3), ('admin', 4), ('identity', 5), ('other', 6)
),
scopes AS (
  SELECT g."id", lower(btrim(m[1])) AS scope
  FROM "WardenGrantFlag" g
  CROSS JOIN LATERAL regexp_matches(g."scopes", '"([^"]*)"', 'g') AS m
  WHERE g."classes" IS NULL AND btrim(m[1]) <> ''
),
classed AS (
  SELECT s."id",
         COALESCE(sc.cls,
           CASE WHEN s.scope ~ '^(https://www\.googleapis\.com/auth/)?(admin|apps)\.[a-z0-9._-]*$' THEN 'admin' ELSE 'other' END
         ) AS cls
  FROM scopes s
  LEFT JOIN scope_class sc ON sc.scope = s.scope
),
agg AS (
  SELECT x."id", '[' || string_agg('"' || x.cls || '"', ',' ORDER BY x.ord) || ']' AS classes
  FROM (SELECT DISTINCT c."id", c.cls, o.ord FROM classed c JOIN class_order o ON o.cls = c.cls) x
  GROUP BY x."id"
)
UPDATE "WardenGrantFlag" g
SET "classes" = agg.classes
FROM agg
WHERE g."id" = agg."id" AND g."classes" IS NULL;
