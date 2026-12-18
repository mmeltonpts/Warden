-- Moved here from 20260928_job_cancel in 0.1.48, unchanged. That name sorted before
-- 20260928_job_completion, so a fresh install listed CANCELLED before INCOMPLETE in
-- "WardenJobStatus" while every upgraded install has them the other way round. Nothing sorts
-- on the order, but a fresh install and an upgraded one should be the same database. See
-- 20260923_0_reports. An install that applied 20260928_job_cancel already has the value, and
-- IF NOT EXISTS makes this run a no-op.
--
-- Let an operator withdraw a queued job.
--
-- The worker runs one job at a time, so a sweep queued by mistake sat behind whatever was
-- running with no way to stop it from the console — `grep -rn "cancel|abort|stop|undo"`
-- across src/app returned nothing.
--
-- QUEUED only, deliberately. Killing GAM partway through a SWEEP would leave an unknown
-- number of messages trashed and no way to establish which, which is worse than either
-- outcome it sits between.

ALTER TYPE "WardenJobStatus" ADD VALUE IF NOT EXISTS 'CANCELLED';
