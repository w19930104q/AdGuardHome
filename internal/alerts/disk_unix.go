//go:build linux || darwin || freebsd || openbsd || netbsd

package alerts

import "golang.org/x/sys/unix"

func statDiskUsage(path string) (usage DiskUsage, err error) {
	var stat unix.Statfs_t
	if err = unix.Statfs(path, &stat); err != nil {
		return DiskUsage{}, err
	}

	usage.Total = uint64(stat.Blocks) * uint64(stat.Bsize)
	usage.Free = uint64(stat.Bavail) * uint64(stat.Bsize)

	return usage, nil
}
