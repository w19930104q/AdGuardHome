//go:build windows

package alerts

import "golang.org/x/sys/windows"

func statDiskUsage(path string) (usage DiskUsage, err error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return DiskUsage{}, err
	}

	var freeAvailable, totalBytes, totalFree uint64
	if err = windows.GetDiskFreeSpaceEx(
		pathPtr,
		&freeAvailable,
		&totalBytes,
		&totalFree,
	); err != nil {
		return DiskUsage{}, err
	}

	usage.Free = freeAvailable
	usage.Total = totalBytes

	return usage, nil
}
