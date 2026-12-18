-- Moved to 20260923_0_reports in 0.1.48, unchanged, so a fresh install creates "WardenReport"
-- before the migrations that use it (this name sorted after them). An install that applied it
-- here keeps its row; the new migration finds the table and creates nothing.
--
-- Left in place, doing nothing, so the history still matches the directory and a release copied
-- over an older tree (copies never delete) cannot run the old statements a second time.
SELECT 1;
