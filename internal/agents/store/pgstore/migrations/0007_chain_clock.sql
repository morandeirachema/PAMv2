-- Gap G25: chain rows were stamped with now(), the transaction start, which is
-- taken BEFORE the advisory lock is acquired — so under contention two rows
-- could carry timestamps out of order with their ids. clock_timestamp() is the
-- wall clock at the INSERT, after the lock, so ts and id agree.
ALTER TABLE chain_events ALTER COLUMN ts SET DEFAULT clock_timestamp();
