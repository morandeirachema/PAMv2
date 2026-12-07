-- Phase 61, gap G71: a call is held to the tool it was asked against. A
-- parked call and a plan's step keep the version of their tool (an upstream
-- tool's pin hash; '' for a native tool, and for rows from before), and a
-- tool re-pinned since refuses the decision and does not spend the step.
ALTER TABLE parked_calls ADD COLUMN tool_version TEXT NOT NULL DEFAULT '';
ALTER TABLE plan_steps ADD COLUMN tool_version TEXT NOT NULL DEFAULT '';
