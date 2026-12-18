-- Moved to 20260928_job_withdraw in 0.1.48, unchanged, so a fresh install adds CANCELLED to
-- "WardenJobStatus" after INCOMPLETE, as every upgraded install did. An install that applied
-- it here keeps its row and already has the value.
--
-- Left in place, doing nothing, so the history still matches the directory and a release copied
-- over an older tree (copies never delete) cannot run the old statement a second time.
SELECT 1;
