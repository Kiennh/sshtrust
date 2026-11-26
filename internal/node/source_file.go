package node

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"time"
)

// FileSource tails an sshd auth log (for example /var/log/auth.log) in
// syslog format. It copes with rotation (a new inode: the old file is read to
// its end first) and truncation, and only ever consumes complete lines.
//
// A local user can write lines that look like sshd's into a syslog file
// (logger -t sshd), so prefer the journal (JournalSource) where possible; in
// either case the CA treats events as unverified unless the serial matches a
// certificate it issued.
type FileSource struct {
	Path string
	Log  *slog.Logger
	Poll time.Duration // default 1s
	Now  func() time.Time
	Loc  *time.Location
}

func (f *FileSource) poll() time.Duration {
	if f.Poll > 0 {
		return f.Poll
	}
	return time.Second
}

func (f *FileSource) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

func (f *FileSource) loc() *time.Location {
	if f.Loc != nil {
		return f.Loc
	}
	return time.Local
}

func (f *FileSource) Initial(context.Context) (Pos, error) {
	fi, err := os.Stat(f.Path)
	if errors.Is(err, os.ErrNotExist) {
		return Pos{Kind: "file"}, nil // whatever appears is read from its start
	}
	if err != nil {
		return Pos{}, err
	}
	return Pos{Kind: "file", Inode: fileID(fi), Offset: fi.Size()}, nil
}

func (f *FileSource) Run(ctx context.Context, from Pos, out chan<- Item) error {
	resume := &from
	if from.Kind != "file" {
		resume = nil
	}
	for ctx.Err() == nil {
		file, err := os.Open(f.Path)
		if err != nil {
			f.logWarn("cannot open auth log, retrying", err)
			if !sleepCtx(ctx, f.poll()) {
				return ctx.Err()
			}
			continue
		}
		err = f.tail(ctx, file, resume, out)
		file.Close()
		resume = nil // after rotation the next file is read from its start
		if err != nil && ctx.Err() == nil {
			f.logWarn("reading auth log failed, retrying", err)
			if !sleepCtx(ctx, f.poll()) {
				return ctx.Err()
			}
		}
	}
	return ctx.Err()
}

func (f *FileSource) logWarn(msg string, err error) {
	if f.Log != nil {
		f.Log.Warn(msg, "path", f.Path, "err", err)
	}
}

// tail reads file until it was rotated away (returns nil) or an error occurs.
func (f *FileSource) tail(ctx context.Context, file *os.File, resume *Pos, out chan<- Item) error {
	fi, err := file.Stat()
	if err != nil {
		return err
	}
	ino := fileID(fi)
	var off int64
	if resume != nil {
		switch {
		case resume.Inode == 0 || resume.Inode == ino:
			off = resume.Offset
			if off > fi.Size() {
				off = 0 // truncated while we were down
			}
		default:
			if f.Log != nil {
				f.Log.Warn("auth log was rotated while the node was stopped; events in the old file are not shipped", "path", f.Path)
			}
		}
	}
	if _, err := file.Seek(off, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(file, 64<<10)
	for {
		line, n, err := readLine(r)
		switch {
		case err == nil:
			off += int64(n)
			if line == nil {
				continue // overlong line skipped
			}
			ev, ok := ParseSyslogLine(string(line), f.now(), f.loc())
			if !ok {
				continue
			}
			select {
			case out <- Item{Ev: ev, Pos: Pos{Kind: "file", Inode: ino, Offset: off}}:
			case <-ctx.Done():
				return nil
			}
		case errors.Is(err, io.EOF):
			// Idle (or a partial last line): wait, then check for truncation / rotation.
			if !sleepCtx(ctx, f.poll()) {
				return nil
			}
			if cur, err := file.Stat(); err == nil && cur.Size() < off {
				off = 0 // truncated in place (copytruncate)
			}
			if _, err := file.Seek(off, io.SeekStart); err != nil {
				return err
			}
			r.Reset(file)
			if ni, err := os.Stat(f.Path); err == nil && fileID(ni) != ino && fileID(ni) != 0 {
				// Rotated: drain what was appended to the old file meanwhile.
				if cur, err := file.Stat(); err == nil && cur.Size() > off {
					continue
				}
				return nil
			}
		default:
			return err
		}
	}
}
