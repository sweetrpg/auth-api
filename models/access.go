package models

import "context"

// AccessFor returns the principal's role rows and whether a deny entry applies to it for any
// service. Rows match by canonical user or subject, so every linked login of a person sees the
// same answer.
func AccessFor(ctx context.Context, p Principal) ([]*UserRole, bool, error) {
	rows, err := ListRolesFor(ctx, p)
	if err != nil {
		return nil, false, err
	}
	entries, err := ListDenyEntriesFor(ctx, p)
	if err != nil {
		return nil, false, err
	}
	return rows, len(entries) > 0, nil
}
