//go:build integration

package nft_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/andriykohut/denyd/internal/ban"
	"github.com/andriykohut/denyd/internal/netlist"
	"github.com/andriykohut/denyd/internal/nft"
)

// The test rewrites the firewall of the network namespace it runs in, so it
// belongs in a throwaway container (see .github/workflows/ci.yml).
func TestTableLifecycle(t *testing.T) {
	now := time.Now()
	hourBan := ban.Ban{Key: netip.MustParsePrefix("203.0.113.9/32"), Expires: now.Add(time.Hour)}
	hourBan6 := ban.Ban{Key: netip.MustParsePrefix("2001:db8::/64"), Expires: now.Add(time.Hour)}
	permanentBan := ban.Ban{Key: netip.MustParsePrefix("198.51.100.7/32")}

	run(t, nft.Setup())
	run(t, nft.Setup())
	if rules := len(objects(t, "rule", "chain", "inet", "denyd", "prerouting")); rules != 6 {
		t.Errorf("prerouting has %d rules after two setups, want 6", rules)
	}

	run(t, nft.AddBans([]ban.Ban{hourBan, hourBan6, permanentBan}, now))
	wantBans4 := []string{"198.51.100.7", "203.0.113.9 timeout 3600"}
	if got := elements(t, "bans4"); !slices.Equal(got, wantBans4) {
		t.Errorf("bans4 = %q, want %q", got, wantBans4)
	}
	if got, want := elements(t, "bans6"), []string{"2001:db8:: timeout 3600"}; !slices.Equal(got, want) {
		t.Errorf("bans6 = %q, want %q", got, want)
	}

	run(t, nft.Setup())
	if got := elements(t, "bans4"); !slices.Equal(got, wantBans4) {
		t.Errorf("bans4 after another setup = %q, want %q", got, wantBans4)
	}

	run(t, nft.ReplaceSet("block", []netlist.Range{
		{From: netip.MustParseAddr("1.0.1.0"), To: netip.MustParseAddr("1.0.3.255")},
		{From: netip.MustParseAddr("1.0.2.0"), To: netip.MustParseAddr("1.0.4.255")},
	}))
	if got, want := elements(t, "block4"), []string{"1.0.1.0-1.0.4.255"}; !slices.Equal(got, want) {
		t.Errorf("block4 = %q, want %q", got, want)
	}

	run(t, nft.DeleteBan(hourBan))
	run(t, nft.DeleteBan(hourBan))
	if got, want := elements(t, "bans4"), []string{"198.51.100.7"}; !slices.Equal(got, want) {
		t.Errorf("bans4 after delete = %q, want %q", got, want)
	}

	run(t, nft.DeleteTable())
	if err := nft.Run(nft.DeleteTable()); err == nil {
		t.Error("deleting the table again succeeded, want an error")
	}
}

func run(t *testing.T, script string) {
	t.Helper()
	if err := nft.Run(script); err != nil {
		t.Fatalf("%v\nscript:\n%s", err, script)
	}
}

// objects returns the "kind" objects (such as "rule" or "set") that
// `nft -j list <args>` prints.
func objects(t *testing.T, kind string, args ...string) []map[string]any {
	t.Helper()
	out, err := exec.Command("nft", append([]string{"-j", "list"}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("nft list %v: %v\n%s", args, err, out)
	}
	var listing struct{ Nftables []map[string]map[string]any }
	if err := json.Unmarshal(out, &listing); err != nil {
		t.Fatal(err)
	}
	var found []map[string]any
	for _, object := range listing.Nftables {
		if o, ok := object[kind]; ok {
			found = append(found, o)
		}
	}
	return found
}

// elements returns the sorted elements of a set, each as "address",
// "address timeout seconds" or "from-to".
func elements(t *testing.T, set string) []string {
	t.Helper()
	var described []string
	for _, e := range objects(t, "set", "set", "inet", "denyd", set)[0]["elem"].([]any) {
		described = append(described, describe(e))
	}
	slices.Sort(described)
	return described
}

func describe(element any) string {
	switch e := element.(type) {
	case string:
		return e
	case map[string]any:
		if r, ok := e["range"].([]any); ok {
			return fmt.Sprintf("%v-%v", r[0], r[1])
		}
		elem := e["elem"].(map[string]any)
		return fmt.Sprintf("%v timeout %v", elem["val"], elem["timeout"])
	}
	return fmt.Sprint(element)
}
