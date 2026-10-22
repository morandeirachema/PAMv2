package pgstore

import "time"

// SetAuditSettle shortens the forward reader's gap wait for a test and returns
// the function that puts it back.
func SetAuditSettle(d time.Duration) func() {
	old := auditSettle
	auditSettle = d
	return func() { auditSettle = old }
}
