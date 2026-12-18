//go:build linux

package watch

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// The parent directory of each decoy file is watched rather than the file itself: a directory watch
// follows the name, so it keeps working when the file is replaced (editor saves, re-planting), and
// it sees the file again if it is deleted and recreated. Opens of other files in the directory are
// filtered out by name.
const dirMask = unix.IN_OPEN | unix.IN_ONLYDIR | unix.IN_EXCL_UNLINK | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF

type inotify struct {
	fd      int
	wds     map[int]string // watch descriptor -> directory
	dirs    map[string]int // directory -> watch descriptor
	targets map[string][]string
	failed  map[string]bool // directories we could not watch (logged once)
}

func (in *inotify) apply(w *Watcher, targets map[string][]string) int {
	need := map[string]bool{}
	for p := range targets {
		need[filepath.Dir(p)] = true
	}
	for dir, wd := range in.dirs {
		if !need[dir] {
			_, _ = unix.InotifyRmWatch(in.fd, uint32(wd))
			delete(in.dirs, dir)
			delete(in.wds, wd)
		}
	}
	for dir := range need {
		if _, ok := in.dirs[dir]; ok {
			continue
		}
		wd, err := unix.InotifyAddWatch(in.fd, dir, dirMask)
		if err != nil {
			if !in.failed[dir] {
				w.logf("watch: can't watch %s: %v", dir, err)
				in.failed[dir] = true
			}
			continue
		}
		delete(in.failed, dir)
		in.dirs[dir], in.wds[wd] = wd, dir
	}
	in.targets = targets
	n := 0
	for p := range targets {
		if _, ok := in.dirs[filepath.Dir(p)]; ok {
			n++
		}
	}
	return n
}

// handle parses a buffer of inotify events. It returns true when the watch set should be refreshed
// soon (a watched directory went away).
func (in *inotify) handle(w *Watcher, b []byte, now time.Time) (refresh bool) {
	const hdr = unix.SizeofInotifyEvent
	for off := 0; off+hdr <= len(b); {
		wd := int(int32(binary.NativeEndian.Uint32(b[off:])))
		mask := binary.NativeEndian.Uint32(b[off+4:])
		n := int(binary.NativeEndian.Uint32(b[off+12:]))
		name := ""
		if n > 0 && off+hdr+n <= len(b) {
			name = strings.TrimRight(string(b[off+hdr:off+hdr+n]), "\x00")
		}
		off += hdr + n
		switch {
		case mask&unix.IN_Q_OVERFLOW != 0:
			w.logf("watch: event queue overflowed; some opens were missed")
		case mask&unix.IN_IGNORED != 0:
			if dir, ok := in.wds[wd]; ok {
				delete(in.dirs, dir)
				delete(in.wds, wd)
			}
			refresh = true
		case mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0:
			if dir, ok := in.wds[wd]; ok {
				_, _ = unix.InotifyRmWatch(in.fd, uint32(wd))
				delete(in.dirs, dir)
				delete(in.wds, wd)
			}
			refresh = true
		case mask&unix.IN_OPEN != 0 && mask&unix.IN_ISDIR == 0 && name != "":
			dir, ok := in.wds[wd]
			if !ok {
				continue
			}
			p := filepath.Join(dir, name)
			if ids, ok := in.targets[p]; ok {
				w.opened(p, ids, now)
			}
		}
	}
	return refresh
}

func (w *Watcher) run(ctx context.Context) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("inotify: %w", err)
	}
	// A non-blocking descriptor wrapped in an os.File goes through the runtime poller, so reads
	// can time out and the loop stays responsive to ctx without a second goroutine.
	f := os.NewFile(uintptr(fd), "inotify")
	defer f.Close()
	in := &inotify{fd: fd, wds: map[int]string{}, dirs: map[string]int{}, failed: map[string]bool{}}
	targets, err := w.targets()
	if err != nil {
		return err
	}
	n := in.apply(w, targets)
	out := w.Out
	if out == nil {
		out = io.Discard
	}
	fmt.Fprintf(out, "watching %d decoy files\n", n)
	if w.Ready != nil {
		close(w.Ready)
	}
	refresh := w.Refresh
	if refresh <= 0 {
		refresh = DefaultRefresh
	}
	next := time.Now().Add(refresh)
	buf := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return nil
		}
		if time.Now().After(next) {
			if t, err := w.targets(); err != nil {
				w.logf("watch: refresh decoy list: %v", err)
			} else if m := in.apply(w, t); m != n {
				n = m
				w.logf("watch: now watching %d decoy files", n)
			}
			next = time.Now().Add(refresh)
		}
		_ = f.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		k, err := f.Read(buf)
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				continue
			}
			return fmt.Errorf("inotify read: %w", err)
		}
		if in.handle(w, buf[:k], time.Now()) {
			next = time.Now().Add(time.Second)
		}
	}
}
