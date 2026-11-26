package agent

import (
	"fmt"
	"strings"
)

// ArgKind says what a positional argument or flag value is, so that one table
// drives argument parsing, --help and shell completion.
type ArgKind int

const (
	ArgFree          ArgKind = iota // free text, no suggestions
	ArgServer                       // server name from the user's cache
	ArgServerAccount                // server[:account] from the user's cache
	ArgTarget                       // [account@]server from the user's cache
	ArgAdminServer                  // server name (admin list)
	ArgAdminAccount                 // account of the server named by --server or the first positional
	ArgDevicePending                // pending device id (admin)
	ArgDeviceActive                 // non-revoked device id (admin)
	ArgDeviceAny                    // any device id (admin)
	ArgGrantID                      // grant id (admin)
	ArgUsername                     // known user (admin)
	ArgShell                        // bash|zsh|fish|powershell
)

// FlagSpec describes one flag. Bool flags have Takes == false.
type FlagSpec struct {
	Name  string // long name without dashes
	Short string // single letter, optional
	Desc  string
	Takes bool
	Meta  string // value placeholder for help, e.g. "N"
	Value ArgKind
	Enum  []string // allowed values (completion)
	Multi bool     // may repeat
}

// CmdSpec describes a command or subcommand.
type CmdSpec struct {
	Name     string
	Desc     string
	Usage    string // after the command path, e.g. "[lọc] [--json]"
	Long     string // extra help text
	Flags    []FlagSpec
	Subs     []CmdSpec
	Args     []ArgKind // kinds of positional arguments, in order
	Variadic bool      // the last kind repeats
	Hidden   bool
}

// Parsed is the result of parsing one command's arguments.
type Parsed struct {
	Flags map[string][]string
	Pos   []string
	Rest  []string // arguments after a literal "--"
	Help  bool
}

func (p *Parsed) Bool(name string) bool { _, ok := p.Flags[name]; return ok && p.Str(name) != "false" }
func (p *Parsed) Str(name string) string {
	v := p.Flags[name]
	if len(v) == 0 {
		return ""
	}
	return v[len(v)-1]
}
func (p *Parsed) List(name string) []string { return p.Flags[name] }

func (c *CmdSpec) flag(name string) *FlagSpec {
	for i := range c.Flags {
		if c.Flags[i].Name == name {
			return &c.Flags[i]
		}
	}
	return nil
}

func (c *CmdSpec) shortFlag(r string) *FlagSpec {
	for i := range c.Flags {
		if c.Flags[i].Short == r {
			return &c.Flags[i]
		}
	}
	return nil
}

func (c *CmdSpec) sub(name string) *CmdSpec {
	for i := range c.Subs {
		if c.Subs[i].Name == name {
			return &c.Subs[i]
		}
	}
	return nil
}

// Resolve descends the command tree: it consumes leading words that name a
// command or subcommand and returns the spec reached, its path and the
// remaining arguments. root is a virtual command whose Subs are the top-level
// commands. ok is false when the first word names no command.
func Resolve(root *CmdSpec, args []string) (spec *CmdSpec, path []string, rest []string, ok bool) {
	spec, rest = root, args
	for len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		s := spec.sub(rest[0])
		if s == nil {
			break
		}
		spec, path, rest = s, append(path, s.Name), rest[1:]
	}
	return spec, path, rest, spec != root
}

// ParseArgs parses args (flags may be interspersed with positionals) against
// spec. `--` ends flag parsing; what follows lands in Rest.
func ParseArgs(spec *CmdSpec, args []string) (*Parsed, error) {
	p := &Parsed{Flags: map[string][]string{}}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			p.Rest = append([]string(nil), args[i+1:]...)
			return p, finishParse(spec, p)
		case a == "-h" || a == "--help":
			p.Help = true
		case strings.HasPrefix(a, "--") || (strings.HasPrefix(a, "-") && len(a) > 1):
			name, val, hasVal := strings.Cut(strings.TrimLeft(a, "-"), "=")
			var f *FlagSpec
			if strings.HasPrefix(a, "--") {
				f = spec.flag(name)
			} else {
				f = spec.shortFlag(name)
				if f == nil && len(name) > 1 {
					f = spec.flag(name) // -device: single dash, long name (old flag-package habit)
				}
				if f == nil && len(name) > 1 { // -pVALUE
					if g := spec.shortFlag(name[:1]); g != nil && g.Takes && !hasVal {
						f, val, hasVal = g, name[1:], true
					}
				}
			}
			if f == nil {
				return nil, fmt.Errorf("cờ không hợp lệ: %s (xem --help)", Clean(a))
			}
			if !f.Takes {
				if hasVal && val != "true" && val != "false" {
					return nil, fmt.Errorf("cờ --%s không nhận giá trị", f.Name)
				}
				if hasVal && val == "false" {
					delete(p.Flags, f.Name)
					continue
				}
				p.Flags[f.Name] = []string{"true"}
				continue
			}
			if !hasVal {
				if i+1 >= len(args) {
					return nil, fmt.Errorf("cờ --%s cần một giá trị", f.Name)
				}
				i++
				val = args[i]
			}
			if _, dup := p.Flags[f.Name]; dup && !f.Multi {
				return nil, fmt.Errorf("cờ --%s chỉ được dùng một lần", f.Name)
			}
			p.Flags[f.Name] = append(p.Flags[f.Name], val)
		default:
			p.Pos = append(p.Pos, a)
		}
	}
	return p, finishParse(spec, p)
}

func finishParse(spec *CmdSpec, p *Parsed) error {
	if p.Help {
		return nil
	}
	if !spec.Variadic && len(p.Pos) > len(spec.Args) {
		if len(spec.Subs) > 0 {
			return fmt.Errorf("lệnh con không hợp lệ: %s", Clean(p.Pos[0]))
		}
		return fmt.Errorf("thừa đối số: %s", Clean(strings.Join(p.Pos[len(spec.Args):], " ")))
	}
	return nil
}

// HelpText renders --help for spec reached through path (["admin","servers"]).
func HelpText(prog string, spec *CmdSpec, path []string) string {
	var b strings.Builder
	full := strings.Join(append([]string{prog}, path...), " ")
	fmt.Fprintf(&b, "Dùng: %s", full)
	if len(spec.Subs) > 0 {
		b.WriteString(" <lệnh>")
	}
	if spec.Usage != "" {
		b.WriteString(" " + spec.Usage)
	}
	b.WriteString("\n")
	if spec.Desc != "" {
		fmt.Fprintf(&b, "\n%s\n", spec.Desc)
	}
	if spec.Long != "" {
		fmt.Fprintf(&b, "\n%s\n", strings.TrimRight(spec.Long, "\n"))
	}
	var subs []CmdSpec
	for _, s := range spec.Subs {
		if !s.Hidden {
			subs = append(subs, s)
		}
	}
	if len(subs) > 0 {
		b.WriteString("\nLệnh:\n")
		for _, s := range subs {
			fmt.Fprintf(&b, "  %-14s %s\n", s.Name, s.Desc)
		}
	}
	if len(spec.Flags) > 0 {
		b.WriteString("\nCờ:\n")
		for _, f := range spec.Flags {
			names := "--" + f.Name
			if f.Short != "" {
				names = "-" + f.Short + ", " + names
			}
			if f.Takes {
				meta := f.Meta
				if meta == "" {
					meta = "GIÁ_TRỊ"
				}
				names += " " + meta
			}
			desc := f.Desc
			if f.Multi {
				desc += " (lặp lại được)"
			}
			fmt.Fprintf(&b, "  %-26s %s\n", names, desc)
		}
	}
	return b.String()
}
