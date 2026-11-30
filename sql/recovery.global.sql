ALTER TABLE immutability_extension.recovery_state
    ADD COLUMN report jsonb NOT NULL DEFAULT '{}'::jsonb;
