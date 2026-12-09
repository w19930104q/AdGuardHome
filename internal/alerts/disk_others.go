//go:build !(linux || darwin || freebsd || openbsd || netbsd || windows)

package alerts

import "fmt"

func statDiskUsage(_ string) (DiskUsage, error) {
	return DiskUsage{}, fmt.Errorf("disk space monitoring is not supported on this platform")
}
