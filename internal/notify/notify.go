// Package notify tells the administrator about bans and problems through a
// webhook without flooding it. A Notifier fills a body template for each event
// and sends at most one body a minute, grouping the events that arrive in
// between. Problems tracks conditions that are reported once when they start and
// once when they clear, however often they recur in between.
package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	groupInterval = time.Minute
	maxListed     = 10
)

var zeroPlaceholders = strings.NewReplacer("{message}", "0", "{ip}", "0", "{country}", "0", "{rule}", "0", "{duration}", "0", "{step}", "0")

// Event is one thing to tell the user. Text fills {message} in the template;
// IP, Country, Rule, Duration and Step fill the placeholders of the same name.
type Event struct {
	Text, IP, Country, Rule, Duration string
	Step                              int
}

// Notifier renders events into message bodies and spaces them out: at most one
// body per minute, with events that arrive in between grouped into the next one.
// It is safe for concurrent use.
type Notifier struct {
	mu       sync.Mutex
	template string
	jsonBody bool
	queue    []Event
	lastSent time.Time
}

// New returns a Notifier that fills body in with {message}, {ip}, {country},
// {rule}, {duration} and {step}. When body is a JSON object or array once
// every placeholder is replaced by 0, every value is JSON-string-escaped first.
// A body such as "{message}" or "[denyd] {message}" is plain text.
func New(body string) *Notifier {
	zeroed := strings.TrimSpace(zeroPlaceholders.Replace(body))
	return &Notifier{
		template: body,
		jsonBody: (strings.HasPrefix(zeroed, "{") || strings.HasPrefix(zeroed, "[")) && json.Valid([]byte(zeroed)),
	}
}

// Add returns the body to send for e right away, or queues e for Flush and
// returns false. It queues while a minute hasn't passed since the last body
// went out, and whenever other events are already queued.
func (n *Notifier) Add(e Event, now time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) > 0 || now.Sub(n.lastSent) < groupInterval {
		n.queue = append(n.queue, e)
		return "", false
	}
	n.lastSent = now
	return n.fillEvent(e), true
}

// Flush returns the body for the queued events once a minute has passed since
// the last body went out. A single event is filled in as Add would. Several
// share one body that lists the first ten and counts the rest; in it {message}
// is the list and every other placeholder is empty.
func (n *Notifier) Flush(now time.Time) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if len(n.queue) == 0 || now.Sub(n.lastSent) < groupInterval {
		return "", false
	}
	queue := n.queue
	n.queue = nil
	n.lastSent = now
	if len(queue) == 1 {
		return n.fillEvent(queue[0]), true
	}
	lines := []string{fmt.Sprintf("%d events in the last minute:", len(queue))}
	for _, e := range queue[:min(len(queue), maxListed)] {
		lines = append(lines, e.Text)
	}
	if more := len(queue) - maxListed; more > 0 {
		lines = append(lines, fmt.Sprintf("… and %d more", more))
	}
	return n.fill(strings.Join(lines, "\n"), "", "", "", "", ""), true
}

func (n *Notifier) fillEvent(e Event) string {
	return n.fill(e.Text, e.IP, e.Country, e.Rule, e.Duration, strconv.Itoa(e.Step))
}

func (n *Notifier) fill(message, ip, country, rule, duration, step string) string {
	return strings.NewReplacer(
		"{message}", n.value(message),
		"{ip}", n.value(ip),
		"{country}", n.value(country),
		"{rule}", n.value(rule),
		"{duration}", n.value(duration),
		"{step}", n.value(step),
	).Replace(n.template)
}

func (n *Notifier) value(s string) string {
	if !n.jsonBody {
		return s
	}
	quoted, _ := json.Marshal(s)
	return string(quoted[1 : len(quoted)-1])
}

// Problems tracks conditions that should be reported once when they start and
// once when they end. The zero value is ready to use and it is safe for
// concurrent use.
type Problems struct {
	mu   sync.Mutex
	open map[string]*problem
}

type problem struct {
	text     string
	lastSeen time.Time
}

// Open records that the problem key is happening and returns a "Problem: <text>"
// event if it wasn't already open. Opening an open key only refreshes its
// last-seen time, which Expire reads.
func (p *Problems) Open(key, text string, now time.Time) (Event, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if open, ok := p.open[key]; ok {
		open.lastSeen = now
		return Event{}, false
	}
	if p.open == nil {
		p.open = map[string]*problem{}
	}
	p.open[key] = &problem{text: text, lastSeen: now}
	return Event{Text: "Problem: " + text}, true
}

// Close returns a "Resolved: <text>" event if key was open.
func (p *Problems) Close(key string) (Event, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.resolve(key)
}

// Expire closes every problem not opened again for at least quiet and returns
// their "Resolved: <text>" events ordered by key.
func (p *Problems) Expire(now time.Time, quiet time.Duration) []Event {
	p.mu.Lock()
	defer p.mu.Unlock()
	var resolved []Event
	for _, key := range slices.Sorted(maps.Keys(p.open)) {
		if now.Sub(p.open[key].lastSeen) >= quiet {
			e, _ := p.resolve(key)
			resolved = append(resolved, e)
		}
	}
	return resolved
}

func (p *Problems) resolve(key string) (Event, bool) {
	open, ok := p.open[key]
	if !ok {
		return Event{}, false
	}
	delete(p.open, key)
	return Event{Text: "Resolved: " + open.text}, true
}

// Post sends body to endpoint as an HTTP POST with the given headers and
// nothing else. Any status outside 2xx is an error. Errors never contain the
// endpoint, because webhook URLs usually carry a secret.
func Post(ctx context.Context, c *http.Client, endpoint string, headers map[string]string, body string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		return withoutURL(err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := c.Do(req)
	if err != nil {
		return withoutURL(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook answered %s", resp.Status)
	}
	return nil
}

func withoutURL(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return fmt.Errorf("post notification: %w", err)
}
