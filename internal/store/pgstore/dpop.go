package pgstore

import (
	"context"
	"time"
)

// --- proofs of possession (Phase 65) ---

func (s *Store) SetAgentKeyDPoP(ctx context.Context, id int64, required bool, jkt string) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET dpop_required = $2, dpop_jkt = $3 WHERE id = $1`, id, required, jkt))
}

// SpendDPoPProof is one insert: the primary key decides between replicas.
func (s *Store) SpendDPoPProof(ctx context.Context, jkt, jti string, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO dpop_proofs (jkt, jti, expires_at) VALUES ($1,$2,$3)`, jkt, jti, expiresAt.UTC())
	return mapErr(err)
}

func (s *Store) SweepDPoPProofs(ctx context.Context, before time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM dpop_proofs WHERE expires_at < $1`, before.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}
