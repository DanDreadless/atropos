package ingest

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// limitMemory puts this process in a job object of its own that refuses it
// more than limit bytes of committed memory, so a parser that balloons on
// hostile input fails its one file instead of exhausting the machine. A
// process may join a job though it is already in one (Windows 8 and later).
// The job's handle is left open for the life of the process.
func limitMemory(limit int64) error {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return err
	}
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	info.ProcessMemoryLimit = uintptr(limit)
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		windows.CloseHandle(job)
		return err
	}
	if err := windows.AssignProcessToJobObject(job, windows.CurrentProcess()); err != nil {
		windows.CloseHandle(job)
		return err
	}
	return nil
}
