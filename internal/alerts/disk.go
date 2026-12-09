package alerts

import (
	"context"
	"time"

	"github.com/c2h5oh/datasize"
)

// DiskUsage describes filesystem capacity.
type DiskUsage struct {
	Free  uint64
	Total uint64
}

// DiskUsageFunc returns free and total bytes for path.
type DiskUsageFunc func(path string) (DiskUsage, error)

// DiskMonitor periodically checks free disk space and raises/recovers
// EventDiskSpaceLow.
type DiskMonitor struct {
	mgr   *Manager
	usage DiskUsageFunc
	now   func() time.Time
}

// NewDiskMonitor creates a disk monitor using the platform stat implementation.
func NewDiskMonitor(mgr *Manager) *DiskMonitor {
	return &DiskMonitor{
		mgr:   mgr,
		usage: statDiskUsage,
		now:   time.Now,
	}
}

// Run checks immediately and then at the configured interval until ctx ends.
func (m *DiskMonitor) Run(ctx context.Context) {
	m.Check(ctx)
	for {
		timer := time.NewTimer(m.interval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			m.Check(ctx)
		}
	}
}

// Check performs one disk-space evaluation.
func (m *DiskMonitor) Check(ctx context.Context) {
	cfg := m.mgr.Config()
	diskCfg := cfg.Disk
	if !cfg.DiskEnabled() {
		return
	}

	path := diskCfg.Path
	if path == "" {
		path = m.mgr.workDirectory()
	}

	usage, err := m.usage(path)
	if err != nil {
		m.mgr.logger.WarnContext(ctx, "disk space check failed", "path", path, "error", err)

		return
	}

	threshold := uint64(diskCfg.MinFreeSpace)
	usedPercent := 0.0
	if usage.Total > 0 {
		usedPercent = float64(usage.Total-usage.Free) / float64(usage.Total) * 100
	}

	details := map[string]any{
		"path":            path,
		"free_bytes":      usage.Free,
		"total_bytes":     usage.Total,
		"free_human":      datasize.ByteSize(usage.Free).HumanReadable(),
		"threshold_bytes": threshold,
		"threshold_human": diskCfg.MinFreeSpace.HumanReadable(),
		"used_percent":    usedPercent,
		"checked_at":      m.now().Format(time.RFC3339),
	}

	if usage.Free < threshold {
		m.mgr.Raise(ctx, EventInput{
			Type:    EventDiskSpaceLow,
			Context: details,
		})

		return
	}

	m.mgr.Recover(ctx, EventDiskSpaceLow, details)
}

func (m *DiskMonitor) interval() time.Duration {
	cfg := m.mgr.Config()
	if cfg.Disk != nil && cfg.Disk.CheckInterval > 0 {
		return time.Duration(cfg.Disk.CheckInterval)
	}

	return time.Minute
}
