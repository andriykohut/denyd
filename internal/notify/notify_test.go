package notify_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/notify"
)

var t0 = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

func texts(events []notify.Event) []string {
	var out []string
	for _, e := range events {
		out = append(out, e.Text)
	}
	return out
}

func TestFirstEventImmediateThenGrouped(t *testing.T) {
	n := notify.New("{message}")
	e1 := notify.Event{Text: "Banned 203.0.113.9 (CN) by ssh for 1d"}
	e2 := notify.Event{Text: "Banned 203.0.113.10 (CN) by ssh for 1d"}
	e3 := notify.Event{Text: "Banned 203.0.113.11 (CN) by ssh for 1d"}

	if body, ok := n.Add(e1, t0); !ok || body != e1.Text {
		t.Errorf("first Add = %q, %v; want %q, true", body, ok, e1.Text)
	}
	if _, ok := n.Add(e2, t0.Add(10*time.Second)); ok {
		t.Error("second Add within a minute sent immediately")
	}
	if _, ok := n.Add(e3, t0.Add(20*time.Second)); ok {
		t.Error("third Add within a minute sent immediately")
	}
	if _, ok := n.Flush(t0.Add(30 * time.Second)); ok {
		t.Error("Flush before a minute passed returned a body")
	}

	want := "2 events in the last minute:\n" + e2.Text + "\n" + e3.Text
	if body, ok := n.Flush(t0.Add(61 * time.Second)); !ok || body != want {
		t.Errorf("Flush = %q, %v; want %q, true", body, ok, want)
	}
	if _, ok := n.Flush(t0.Add(62 * time.Second)); ok {
		t.Error("second Flush returned a body")
	}
}

func TestGroupedListsTenThenMore(t *testing.T) {
	n := notify.New("{message}")
	n.Add(notify.Event{Text: "first"}, t0)
	var lines []string
	for i := range 14 {
		text := fmt.Sprintf("event %d", i+1)
		lines = append(lines, text)
		n.Add(notify.Event{Text: text}, t0.Add(time.Duration(i+1)*time.Second))
	}

	want := "14 events in the last minute:\n" + strings.Join(lines[:10], "\n") + "\n… and 4 more"
	if body, ok := n.Flush(t0.Add(time.Minute + 30*time.Second)); !ok || body != want {
		t.Errorf("Flush = %q, %v; want %q, true", body, ok, want)
	}
}

func TestPlaceholders(t *testing.T) {
	n := notify.New("{message}|{ip}|{country}|{rule}|{duration}|{step}")
	e := notify.Event{Text: "banned", IP: "203.0.113.9", Country: "CN", Rule: "ssh", Duration: "1d", Step: 2}

	if body, _ := n.Add(e, t0); body != "banned|203.0.113.9|CN|ssh|1d|2" {
		t.Errorf("single event body = %q", body)
	}
	n.Add(e, t0.Add(time.Second))
	if body, _ := n.Flush(t0.Add(time.Minute)); body != "banned|203.0.113.9|CN|ssh|1d|2" {
		t.Errorf("body of the one held-back event = %q", body)
	}
}

func TestOnlyJSONTemplateEscapes(t *testing.T) {
	n := notify.New(`{"text":"{message}"}`)
	e := notify.Event{Text: `say "hi" {ip}`, IP: "203.0.113.9"}

	body, _ := n.Add(e, t0)

	var got struct{ Text string }
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body %q is not valid JSON: %v", body, err)
	}
	if got.Text != e.Text {
		t.Errorf("text = %q, want %q", got.Text, e.Text)
	}

	plain, _ := notify.New("[denyd] {message}").Add(e, t0)
	if want := "[denyd] " + e.Text; plain != want {
		t.Errorf("plain body = %q, want %q", plain, want)
	}
}

func TestProblemsOpenOnceCloseOnce(t *testing.T) {
	var p notify.Problems

	if e, ok := p.Open("disk", "disk full", t0); !ok || e.Text != "Problem: disk full" {
		t.Errorf("first Open = %q, %v", e.Text, ok)
	}
	if _, ok := p.Open("disk", "disk full", t0.Add(10*time.Second)); ok {
		t.Error("second Open of the same key returned an event")
	}
	if e, ok := p.Close("disk"); !ok || e.Text != "Resolved: disk full" {
		t.Errorf("Close = %q, %v", e.Text, ok)
	}
	if _, ok := p.Close("disk"); ok {
		t.Error("second Close returned an event")
	}

	p.Open("b", "B down", t0)
	p.Open("a", "A down", t0)
	p.Open("c", "C down", t0)
	p.Open("c", "C down", t0.Add(50*time.Second))
	if got, want := texts(p.Expire(t0.Add(70*time.Second), time.Minute)), []string{"Resolved: A down", "Resolved: B down"}; !slices.Equal(got, want) {
		t.Errorf("first Expire = %q, want %q", got, want)
	}
	if got := p.Expire(t0.Add(80*time.Second), time.Minute); len(got) != 0 {
		t.Errorf("second Expire = %q, want none", texts(got))
	}
	if got, want := texts(p.Expire(t0.Add(120*time.Second), time.Minute)), []string{"Resolved: C down"}; !slices.Equal(got, want) {
		t.Errorf("third Expire = %q, want %q", got, want)
	}
}

func TestPostSendsBodyAndHeaders(t *testing.T) {
	status := 200
	var method, title, body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		method, title, body = r.Method, r.Header.Get("Title"), string(b)
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)

	err := notify.Post(t.Context(), srv.Client(), srv.URL, map[string]string{"Title": "denyd"}, "Banned 203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || title != "denyd" || body != "Banned 203.0.113.9" {
		t.Errorf("server saw %s, Title %q, body %q", method, title, body)
	}

	status = 500
	err = notify.Post(t.Context(), srv.Client(), srv.URL, nil, "x")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Errorf("Post with status 500 returned %v, want an error naming 500", err)
	}
}

func TestPostErrorOmitsURL(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL + "/services/SECRET"
	srv.Close()

	err := notify.Post(t.Context(), srv.Client(), url, nil, "x")
	if err == nil {
		t.Fatal("Post to a closed server returned no error")
	}
	if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), srv.URL) {
		t.Errorf("error %q contains the URL", err)
	}
}
