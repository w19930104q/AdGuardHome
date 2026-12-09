package filtering

import "context"

// FilterUpdateError describes one failed filter-list update.
type FilterUpdateError struct {
	ID    int64
	Name  string
	URL   string
	Error string
}

// FilterUpdateReport summarizes one filter-update pass.
type FilterUpdateReport struct {
	// Attempted is the number of enabled lists considered for update.
	Attempted int

	// Updated is the number of lists whose contents changed.
	Updated int

	// Failures contains errors for lists that could not be updated.
	Failures []FilterUpdateError
}

// FilterUpdateReporter receives filter-update results without coupling the
// filtering package to a concrete notification implementation.
type FilterUpdateReporter interface {
	ReportFilterUpdate(ctx context.Context, report FilterUpdateReport)
}
