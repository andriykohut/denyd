// Package config reads denyd's single TOML config file and checks it, so the
// rest of the daemon can rely on every value being valid.
package config

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
)

const (
	defaultForgetAfter = 30 * 24 * time.Hour
	defaultListen      = "127.0.0.1:9737"
	defaultListEvery   = 24 * time.Hour
	defaultNotifyBody  = "{message}"

	// minListEvery keeps denyd from hammering the servers that publish lists.
	minListEvery = time.Hour
)

var countryCode = regexp.MustCompile(`^[A-Z]{2}$`)

type Config struct {
	ForgetAfter Duration `toml:"forget_after"`
	DryRun      bool     `toml:"dry_run"`

	HTTP struct {
		Listen string `toml:"listen"`
	} `toml:"http"`

	Allow struct {
		Addresses []string `toml:"addresses"`
		Hostnames []string `toml:"hostnames"`
	} `toml:"allow"`

	NeverBlock []List `toml:"never_block"`

	Countries struct {
		Block []string `toml:"block"`
	} `toml:"countries"`

	Blocklists []List `toml:"blocklist"`

	Notify struct {
		URL     string            `toml:"url"`
		Headers map[string]string `toml:"headers"`
		Body    string            `toml:"body"`
	} `toml:"notify"`

	Rules []Rule `toml:"rule"`

	// AllowPrefixes is Allow.Addresses parsed; a single address becomes a /32 or /128.
	AllowPrefixes []netip.Prefix `toml:"-"`
}

// Rule turns matching log lines into bans: Hits matches from one address
// within Within trigger the next step of the Ban ladder.
//
// Source is "journald" or the absolute path of a log file. A rule finds the
// address either with Regex, which needs a named group "ip", or, for JSON log
// lines, with IP, the dotted path of the field that holds it. Unit selects a
// journald unit. When narrows which JSON lines count; it applies to journald
// rules and rules with IP. Unless names lines that do not count: a line is left
// out when every condition of any one of its entries holds. It applies to the
// same rules as When.
//
// A file rule may say when a line was logged, so that `denyd test` can apply
// Within: a group "time" in Regex, or for a rule with IP the dotted path Time,
// written as TimeFormat. A journald rule uses the journal's own time. The
// daemon does not read them; it counts a line when it arrives.
type Rule struct {
	Name       string       `toml:"name"`
	Source     string       `toml:"source"`
	Unit       string       `toml:"unit"`
	Regex      string       `toml:"regex"`
	IP         string       `toml:"ip"`
	When       Conditions   `toml:"when"`
	Unless     []Conditions `toml:"unless"`
	Time       string       `toml:"time"`
	TimeFormat TimeFormat   `toml:"time_format"`
	Hits       int          `toml:"hits"`
	Within     Duration     `toml:"within"`
	Ban        Ladder       `toml:"ban"`
	Notify     bool         `toml:"notify"`
}

// List is a URL of address ranges, downloaded every Every (at least 1h).
type List struct {
	URL   string   `toml:"url"`
	Every Duration `toml:"every"`
}

// Ladder is the ban lengths a rule escalates through: the first ban uses the
// first step, and the last step repeats. In TOML it is a duration string or an
// array of them.
type Ladder []time.Duration

func (l *Ladder) UnmarshalTOML(data any) error {
	items, isList := data.([]any)
	if !isList {
		items = []any{data}
	}
	steps := make(Ladder, 0, len(items))
	for _, item := range items {
		text, isString := item.(string)
		if !isString {
			return fmt.Errorf("%v is not a duration string", item)
		}
		step, err := parseDuration(text)
		if err != nil {
			return err
		}
		steps = append(steps, step)
	}
	*l = steps
	return nil
}

// Condition is one test on a field of a JSON log line: the field equals one of
// Values, or, when Regex is set, matches it.
type Condition struct {
	Values []any
	Regex  *regexp.Regexp
}

// Conditions maps dotted JSON field paths to the Condition each must meet. In
// TOML a value is a scalar, an array of scalars (any one of them), or a table
// { regex = '...' }.
type Conditions map[string]Condition

func (c *Conditions) UnmarshalTOML(data any) error {
	table, isTable := data.(map[string]any)
	if !isTable {
		return fmt.Errorf("%v is not a table", data)
	}
	*c = make(Conditions, len(table))
	for path, value := range table {
		condition, err := parseCondition(value)
		if err != nil {
			return fmt.Errorf("condition %q: %w", path, err)
		}
		(*c)[path] = condition
	}
	return nil
}

func parseCondition(value any) (Condition, error) {
	switch v := value.(type) {
	case map[string]any:
		pattern, isString := v["regex"].(string)
		if !isString || len(v) != 1 {
			return Condition{}, errors.New("a table must be exactly { regex = '...' }")
		}
		re, err := regexp.Compile(pattern)
		return Condition{Regex: re}, err
	case []any:
		return Condition{Values: v}, nil
	default:
		return Condition{Values: []any{v}}, nil
	}
}

// Parse decodes TOML config text, applies defaults and validates it. Unknown
// keys are an error, and every error names the rule or key it is about.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	md, err := toml.Decode(string(data), &cfg)
	if err != nil {
		return nil, err
	}
	// Checked before validation so a misspelt key is reported as such rather
	// than as the missing value it leaves behind.
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, len(undecoded))
		for i, key := range undecoded {
			keys[i] = key.String()
		}
		return nil, fmt.Errorf("unknown keys: %s", strings.Join(keys, ", "))
	}
	cfg.applyDefaults()
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Load reads and parses the config file at path. It refuses a file that is
// not owned by root or that group or others can write, because the config
// holds secrets and decides who gets banned.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Stat the open file, not the path, so the file checked is the file read.
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s must not be writable by group or others", path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); !ok || stat.Uid != 0 {
		return nil, fmt.Errorf("%s must be owned by root", path)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return cfg, nil
}

func (c *Config) applyDefaults() {
	if c.ForgetAfter == 0 {
		c.ForgetAfter = Duration(defaultForgetAfter)
	}
	if c.HTTP.Listen == "" {
		c.HTTP.Listen = defaultListen
	}
	if c.Notify.Body == "" {
		c.Notify.Body = defaultNotifyBody
	}
	for _, lists := range [][]List{c.NeverBlock, c.Blocklists} {
		for i := range lists {
			if lists[i].Every == 0 {
				lists[i].Every = Duration(defaultListEvery)
			}
		}
	}
}

func (c *Config) validate() error {
	if err := validateListen(c.HTTP.Listen); err != nil {
		return fmt.Errorf("http.listen: %w", err)
	}
	var err error
	if c.AllowPrefixes, err = parseAddresses(c.Allow.Addresses); err != nil {
		return fmt.Errorf("allow.addresses: %w", err)
	}
	for _, code := range c.Countries.Block {
		if !countryCode.MatchString(code) {
			return fmt.Errorf("countries.block: %q is not a country code (two uppercase letters)", code)
		}
	}
	for _, l := range c.NeverBlock {
		if err := l.validate(); err != nil {
			return fmt.Errorf("never_block %q: %w", l.URL, err)
		}
	}
	for _, l := range c.Blocklists {
		if err := l.validate(); err != nil {
			return fmt.Errorf("blocklist %q: %w", l.URL, err)
		}
	}
	// The URL stays out of the error, because webhook URLs usually carry a secret.
	if c.Notify.URL != "" && !isHTTPURL(c.Notify.URL) {
		return errors.New("notify.url must be http or https")
	}
	return c.validateRules()
}

func (c *Config) validateRules() error {
	seen := make(map[string]bool, len(c.Rules))
	for i, r := range c.Rules {
		if r.Name == "" {
			return fmt.Errorf("rule %d: name is required", i+1)
		}
		if seen[r.Name] {
			return fmt.Errorf("rule %q: duplicate name", r.Name)
		}
		seen[r.Name] = true
		if err := r.validate(); err != nil {
			return fmt.Errorf("rule %q: %w", r.Name, err)
		}
	}
	return nil
}

func validateListen(listen string) error {
	if path, isUnix := strings.CutPrefix(listen, "unix:"); isUnix {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("socket path %q must be absolute", path)
		}
		return nil
	}
	_, port, err := net.SplitHostPort(listen)
	if _, portErr := strconv.ParseUint(port, 10, 16); err != nil || portErr != nil {
		return fmt.Errorf("%q must be host:port or unix:/absolute/path", listen)
	}
	return nil
}

func parseAddresses(addresses []string) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0, len(addresses))
	for _, text := range addresses {
		if prefix, err := netip.ParsePrefix(text); err == nil {
			prefixes = append(prefixes, prefix)
		} else if addr, err := netip.ParseAddr(text); err == nil {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		} else {
			return nil, fmt.Errorf("%q is not an IP address or a CIDR prefix", text)
		}
	}
	return prefixes, nil
}

func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

func (l List) validate() error {
	if !isHTTPURL(l.URL) {
		return errors.New("url must be http or https")
	}
	if time.Duration(l.Every) < minListEvery {
		return fmt.Errorf("every must be at least %s", FormatDuration(minListEvery))
	}
	return nil
}

func (r Rule) validate() error {
	journald := r.Source == "journald"
	if !journald && !filepath.IsAbs(r.Source) {
		return errors.New(`source must be "journald" or an absolute file path`)
	}
	if (r.Regex == "") == (r.IP == "") {
		return errors.New("set either regex or ip, but not both")
	}
	if journald && r.Regex == "" {
		return errors.New("a journald rule needs regex")
	}
	if r.Unit != "" && !journald {
		return errors.New("unit is only for journald rules")
	}
	if len(r.When) > 0 && !journald && r.Regex != "" {
		return errors.New("when is only for journald rules and rules with ip")
	}
	if len(r.Unless) > 0 && !journald && r.Regex != "" {
		return errors.New("unless is only for journald rules and rules with ip")
	}
	for _, conditions := range r.Unless {
		if len(conditions) == 0 {
			return errors.New("unless: an entry with no conditions would leave out every line")
		}
	}
	if r.Regex != "" {
		if err := validateRegex(r.Regex); err != nil {
			return err
		}
	}
	namesTime := r.Time != "" || r.Regex != "" && regexp.MustCompile(r.Regex).SubexpIndex("time") >= 0
	hasFormat := r.TimeFormat.String() != ""
	switch {
	case r.Time != "" && r.IP == "":
		return errors.New("time is only for rules with ip")
	case journald && (namesTime || hasFormat):
		return errors.New(`a journald rule uses the journal's own time: leave out time_format and the group "time"`)
	case namesTime && !hasFormat:
		return errors.New("a rule with a time needs time_format")
	case hasFormat && !namesTime:
		return errors.New(`time_format needs a time: a group "time" in regex, or time`)
	}
	if r.Hits < 1 {
		return errors.New("hits must be at least 1")
	}
	if r.Within <= 0 {
		return errors.New("within must be greater than zero")
	}
	if len(r.Ban) == 0 || slices.ContainsFunc(r.Ban, func(step time.Duration) bool { return step <= 0 }) {
		return errors.New("ban needs at least one duration, each greater than zero")
	}
	return nil
}

func validateRegex(pattern string) error {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("regex: %w", err)
	}
	if !slices.Contains(re.SubexpNames(), "ip") {
		return errors.New(`regex needs a named group "ip"`)
	}
	return nil
}
