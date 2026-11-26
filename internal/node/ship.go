package node

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"time"
)

// Defaults of the login shipper.
const (
	MaxBatch         = 200 // API limit per POST /v1/node/events
	DefaultQueueSize = 10000
	maxEventsResp    = 1 << 20
)

// Pos is where the shipper has read up to in a log source. It is persisted
// after a batch was accepted by the CA, so a restart neither loses nor (apart
// from the window between a POST and its persisted ack, which the CA absorbs
// with its idempotency key) repeats events.
type Pos struct {
	Kind      string `json:"kind"` // "file" | "journal"
	Inode     uint64 `json:"inode,omitempty"`
	Offset    int64  `json:"offset,omitempty"`
	Cursor    string `json:"cursor,omitempty"`     // journal cursor (preferred)
	SinceUnix int64  `json:"since_unix,omitempty"` // journal start when there is no cursor yet
}

// Item is one event with the log position right after it.
type Item struct {
	Ev  Event
	Pos Pos
}

// Source produces events from a log. Run sends items to out (blocking when the
// queue is full: backpressure instead of loss, the log itself is the buffer),
// retries internally on source errors and returns only when ctx is done.
type Source interface {
	// Initial is the position "now", used on the very first run so the node
	// does not replay the whole history of the log.
	Initial(ctx context.Context) (Pos, error)
	Run(ctx context.Context, from Pos, out chan<- Item) error
}

// Poster delivers a batch to the CA.
type Poster interface {
	Post(ctx context.Context, events []Event) error
}

// EventPoster implements Poster with POST /v1/node/events.
type EventPoster struct {
	CA  *CAClient
	URL string
	Log *slog.Logger
}

func (p *EventPoster) Post(ctx context.Context, events []Event) error {
	body, err := json.Marshal(struct {
		Events []Event `json:"events"`
	}{events})
	if err != nil {
		return err
	}
	resp, err := p.CA.do(ctx, http.MethodPost, p.URL, body, maxEventsResp)
	if err != nil {
		return err
	}
	var r struct {
		Accepted   int `json:"accepted"`
		Duplicates int `json:"duplicates"`
		Dropped    int `json:"dropped"`
		Rejected   []struct {
			Index int    `json:"index"`
			Error string `json:"error"`
		} `json:"rejected"`
	}
	if json.Unmarshal(resp, &r) == nil && p.Log != nil {
		p.Log.Info("login events sent", "sent", len(events), "accepted", r.Accepted, "duplicates", r.Duplicates, "dropped", r.Dropped, "rejected", len(r.Rejected))
		for _, rj := range r.Rejected {
			p.Log.Warn("CA rejected a login event (not retried)", "index", rj.Index, "err", trunc(rj.Error, 200))
		}
	}
	return nil
}

// Shipper reads events from Src and delivers them in batches. It runs on its
// own and never touches sshd or the KRL/principals sync: a CA outage only
// makes it retry with backoff while the (bounded) queue applies backpressure
// to the log reader.
type Shipper struct {
	Src       Source
	Poster    Poster
	StatePath string
	Server    string // set on every event (-server); empty = omit
	Log       *slog.Logger

	QueueSize int           // default DefaultQueueSize
	BatchWait time.Duration // how long to wait for more events to fill a batch; default 500ms
	// FailedPerMinute caps login_failed events without certificate (identical
	// (account, address) repeats are also coalesced); default DefaultFailedPerWindow,
	// <0 = unlimited. See FailedLimiter.
	FailedPerMinute int
	MinBack         time.Duration // retry backoff, default 2s doubling up to MaxBack (default 5m)
	MaxBack         time.Duration

	// TrustedCAs reports whether a CA fingerprint is a trusted user CA (see
	// CAKeyring); failures with a cert of any other CA are rate limited.
	TrustedCAs func(fp string) bool

	limiter *FailedLimiter
}

func (s *Shipper) defaults() {
	if s.QueueSize <= 0 {
		s.QueueSize = DefaultQueueSize
	}
	if s.BatchWait <= 0 {
		s.BatchWait = 500 * time.Millisecond
	}
	if s.MinBack <= 0 {
		s.MinBack = 2 * time.Second
	}
	if s.MaxBack <= 0 {
		s.MaxBack = 5 * time.Minute
	}
}

// Run blocks until ctx is done.
func (s *Shipper) Run(ctx context.Context) error {
	s.defaults()
	pos, have, err := loadPos(s.StatePath)
	if err != nil {
		// A corrupt state file must not wedge shipping nor replay history
		// silently: start from "now" and say so.
		s.Log.Error("login shipper: unreadable state, starting from the end of the log", "path", s.StatePath, "err", err)
		have = false
	}
	if !have {
		pos, err = s.Src.Initial(ctx)
		if err != nil {
			return fmt.Errorf("initial log position: %w", err)
		}
		if err := savePos(s.StatePath, pos); err != nil {
			return fmt.Errorf("saving state: %w", err)
		}
		s.Log.Info("login shipper: first run, shipping events from now on")
	}

	s.limiter = &FailedLimiter{PerWindow: s.FailedPerMinute, Log: s.Log, Trusted: s.TrustedCAs}
	out := make(chan Item, s.QueueSize)
	srcErr := make(chan error, 1)
	go func() { srcErr <- s.Src.Run(ctx, pos, out) }()

	back := s.MinBack
	for {
		batch, err := s.collect(ctx, out, srcErr)
		if errors.Is(err, errSkipped) {
			continue // a suppressed failure; wait for the next item
		}
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return ctx.Err()
		}
		s.deliver(ctx, batch, &back)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		last := batch[len(batch)-1].Pos
		if err := savePos(s.StatePath, last); err != nil {
			// Not fatal: worst case after a restart the batch is sent again.
			s.Log.Error("login shipper: cannot save position", "path", s.StatePath, "err", err)
		}
	}
}

var errSkipped = errors.New("event suppressed")

// collect waits for the first item, then gathers more for up to BatchWait.
func (s *Shipper) collect(ctx context.Context, out <-chan Item, srcErr <-chan error) ([]Item, error) {
	var batch []Item
	select {
	case <-ctx.Done():
		return nil, nil
	case err := <-srcErr:
		if ctx.Err() != nil {
			return nil, nil
		}
		return nil, fmt.Errorf("log source stopped: %w", err)
	case it := <-out:
		if s.limiter.Admit(&it.Ev) {
			batch = append(batch, it)
		} else {
			return nil, errSkipped
		}
	}
	timer := time.NewTimer(s.BatchWait)
	defer timer.Stop()
	for len(batch) < MaxBatch {
		select {
		case it := <-out:
			if s.limiter.Admit(&it.Ev) {
				batch = append(batch, it)
			}
		case <-timer.C:
			return batch, nil
		case <-ctx.Done():
			return batch, nil
		}
	}
	return batch, nil
}

// deliver retries until the batch is accepted (or ctx is done). A 400 means
// the CA refuses something in the batch; then the events are sent one by one
// and a single event the CA still refuses is dropped, so one bad event can
// never block the rest.
func (s *Shipper) deliver(ctx context.Context, batch []Item, back *time.Duration) {
	evs := make([]Event, len(batch))
	for i, it := range batch {
		evs[i] = it.Ev
		if s.Server != "" {
			evs[i].Server = s.Server
		}
	}
	for ctx.Err() == nil {
		err := s.Poster.Post(ctx, evs)
		if err == nil {
			*back = s.MinBack
			return
		}
		var he *HTTPError
		if errors.As(err, &he) && he.Status == http.StatusBadRequest {
			if len(evs) == 1 {
				s.Log.Error("CA refused a login event (400), dropped", "account", evs[0].Account, "kind", evs[0].Kind)
				return
			}
			s.Log.Warn("CA refused a batch (400), sending the events one by one", "events", len(evs))
			for i := range evs {
				s.deliver(ctx, []Item{{Ev: evs[i]}}, back)
			}
			return
		}
		s.Log.Warn("sending login events failed, will retry", "events", len(evs), "retry_in", back.String(), "err", err)
		if !sleepCtx(ctx, jitter(*back)) {
			return
		}
		if *back *= 2; *back > s.MaxBack {
			*back = s.MaxBack
		}
	}
}

func jitter(d time.Duration) time.Duration {
	return d - d/5 + time.Duration(rand.Int64N(int64(d)/5+1))*2
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func loadPos(path string) (p Pos, have bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return p, false, nil
	}
	if err != nil {
		return p, false, err
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return Pos{}, false, err
	}
	if p.Kind != "file" && p.Kind != "journal" {
		return Pos{}, false, errors.New("unknown state kind")
	}
	return p, true, nil
}

func savePos(path string, p Pos) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	_, err = WriteFileAtomic(path, append(b, '\n'), 0o600)
	return err
}

// readLine returns the next complete line without its newline and the number
// of bytes consumed. Lines longer than the reader's buffer are skipped (nil
// line, n > 0). On a read error, including EOF in the middle of a line, line
// is nil and the caller decides what to do (file tailing re-reads the partial
// line later).
func readLine(r *bufio.Reader) (line []byte, n int, err error) {
	skipping := false
	for {
		b, err := r.ReadSlice('\n')
		n += len(b)
		if errors.Is(err, bufio.ErrBufferFull) {
			skipping = true
			continue
		}
		if err != nil {
			return nil, n, err
		}
		if skipping {
			return nil, n, nil
		}
		return b[:len(b)-1], n, nil
	}
}
