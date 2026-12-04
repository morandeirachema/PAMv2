-- Phase 58: approve the plan, not each call. An agent states a plan of
-- exact calls (request_plan); the steps that need a human are approved once,
-- together; then a call equal to a step (its tool, the digest of its
-- canonical arguments, and the rule that asked for a human) runs without
-- parking again, in the plan's run, inside its window, once per step.
-- token_hash is the digest of the resume token the request_plan call was
-- parked with: the agent ends its approved plan early with it (withdraw_call),
-- after collect_result has spent the token too.
CREATE TABLE plans (
    call_id     TEXT        PRIMARY KEY,
    agent       TEXT        NOT NULL,
    subject     TEXT        NOT NULL,
    run_id      TEXT        NOT NULL DEFAULT '',
    purpose     TEXT        NOT NULL,
    minutes     INTEGER     NOT NULL,
    approved_by TEXT        NOT NULL DEFAULT '',
    approved_at TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ,
    token_hash  TEXT        NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX plans_token ON plans (token_hash) WHERE token_hash <> '';
CREATE TABLE plan_steps (
    call_id        TEXT        NOT NULL REFERENCES plans (call_id) ON DELETE CASCADE,
    idx            INTEGER     NOT NULL,
    tool           TEXT        NOT NULL,
    args_sha256    TEXT        NOT NULL,
    args           JSONB       NOT NULL,
    rule_id        TEXT        NOT NULL DEFAULT '',
    approvers      TEXT[]      NOT NULL DEFAULT '{}',
    needs_approval BOOLEAN     NOT NULL,
    used_at        TIMESTAMPTZ,
    used_by        TEXT        NOT NULL DEFAULT '',
    PRIMARY KEY (call_id, idx)
);
CREATE INDEX plan_steps_open ON plan_steps (tool, args_sha256) WHERE used_at IS NULL AND needs_approval;
