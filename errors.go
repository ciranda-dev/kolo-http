package kolohttp

import "errors"

var (
	// ErrInvalidConfig means a Gateway domain or limit that cannot be used.
	ErrInvalidConfig = errors.New("kolohttp: invalid config")
	// ErrInvalidLabel means a string that is not a label made by Label.
	ErrInvalidLabel = errors.New("kolohttp: invalid label")
)
