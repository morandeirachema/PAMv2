// Package auditfwd streams an audit trail to an external SIEM as it grows.
// Where internal/alert fires a message on a specific event (break-glass, a
// risk spike) and the OCSF endpoint is pull-based, this is a continuous push:
// every row is forwarded, in order, after a durable cursor.
//
// Since PAMv2's Phase 6 it is both programs' stream. The engine is the agent
// broker's (PAMvMCP Phase 39; exporter.go): batches delivered at least once,
// the row id to de-duplicate on, a lease and a compare-and-swap cursor in the
// settings so that one replica exports, backoff, a lag alert, its status and
// its own trail rows. Its sinks are an HTTPS collector taking OCSF (https.go)
// and syslog (syslog.go): over TLS (RFC 5425, verifying the receiver), TCP or
// UDP, as the agent broker's OCSF in an RFC 5424 message
// (https://datatracker.ietf.org/doc/html/rfc5424), or as the server's RFC
// 5424, ArcSight CEF
// (https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-8.4/cef-implementation-standard/)
// or IBM QRadar LEEF 2.0 (https://www.ibm.com/docs/en/dsm?topic=leef-overview)
// records, which the server's forwarder wrote before (PAMv1 Phases 59 and
// 136).
package auditfwd
