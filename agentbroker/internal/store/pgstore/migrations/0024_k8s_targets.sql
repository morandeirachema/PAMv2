-- Phase 40: a k8s target carries the PEM bundle its API server's certificate
-- must chain to (empty = the system roots), and a grant on it names the only
-- namespaces the k8s_* tools may reach. Other kinds leave both empty; the API
-- refuses a k8s grant without a namespace and any other grant with one.
ALTER TABLE targets ADD COLUMN ca TEXT NOT NULL DEFAULT '';
ALTER TABLE target_grants ADD COLUMN namespaces TEXT[] NOT NULL DEFAULT '{}';
