package cli

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Flag is one --name flag.
type Flag struct {
	Name      string
	Shorthand string // only -h and -v, which this package adds
	Usage     string
	Changed   bool // set on the command line
	value     value
	def       string
}

func (f *Flag) isBool() bool { return f.value.typeName() == "bool" }

// defaultText is the default for help, or "" when there's nothing to say.
func (f *Flag) defaultText() string {
	switch f.value.typeName() {
	case "bool":
		if f.def == "true" {
			return "true"
		}
	case "string":
		if f.def != "" {
			return strconv.Quote(f.def)
		}
	case "int":
		if f.def != "0" {
			return f.def
		}
	case "duration":
		if f.def != "0s" {
			return f.def
		}
	case "strings":
		if f.def != "[]" {
			return f.def
		}
	}
	return ""
}

// FlagSet holds a command's flags. Lookups also search the parent set: the
// persistent flags of the command and the commands above it.
type FlagSet struct {
	flags  []*Flag
	parent *FlagSet
}

func newFlagSet(parent *FlagSet) *FlagSet { return &FlagSet{parent: parent} }

func (s *FlagSet) add(name, usage string, v value) {
	if s.Lookup(name) != nil {
		panic("cli: flag --" + name + " defined twice")
	}
	s.flags = append(s.flags, &Flag{Name: name, Usage: usage, value: v, def: v.String()})
}

// StringVar defines a string flag.
func (s *FlagSet) StringVar(p *string, name, def, usage string) {
	*p = def
	s.add(name, usage, (*stringValue)(p))
}

// BoolVar defines a bool flag: --name, or --name=false.
func (s *FlagSet) BoolVar(p *bool, name string, def bool, usage string) {
	*p = def
	s.add(name, usage, &boolValue{p})
}

// IntVar defines an int flag.
func (s *FlagSet) IntVar(p *int, name string, def int, usage string) {
	*p = def
	s.add(name, usage, (*intValue)(p))
}

// DurationVar defines a duration flag, such as 15m.
func (s *FlagSet) DurationVar(p *time.Duration, name string, def time.Duration, usage string) {
	*p = def
	s.add(name, usage, (*durationValue)(p))
}

// StringSliceVar defines a flag that can be repeated, each value also split
// at commas. The first use replaces the default; later ones add to it.
func (s *FlagSet) StringSliceVar(p *[]string, name string, def []string, usage string) {
	*p = append([]string(nil), def...)
	s.add(name, usage, &sliceValue{p: p})
}

// Lookup finds a flag by name, here or in the parent sets.
func (s *FlagSet) Lookup(name string) *Flag {
	for x := s; x != nil; x = x.parent {
		for _, f := range x.flags {
			if f.Name == name {
				return f
			}
		}
	}
	return nil
}

// Changed says whether the flag was set on the command line.
func (s *FlagSet) Changed(name string) bool {
	f := s.Lookup(name)
	return f != nil && f.Changed
}

// lookupArg finds the flag a word such as --dir names, or nil.
func (s *FlagSet) lookupArg(arg string) *Flag {
	if !strings.HasPrefix(arg, "--") {
		return nil
	}
	name, _, _ := strings.Cut(arg[2:], "=")
	return s.Lookup(name)
}

// parse sets the flags in args, and returns the other arguments. -h and
// --help (and -v and --version on the root) set cmd.help and cmd.version.
func (s *FlagSet) parse(args []string, cmd *Command) ([]string, error) {
	var positional []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			return append(positional, args[i+1:]...), nil
		case a == "-" || !strings.HasPrefix(a, "-"):
			positional = append(positional, a)
			continue
		case a == "-h" || a == "--help":
			cmd.help = true
			continue
		case (a == "-v" || a == "--version") && cmd.parent == nil && cmd.Version != "":
			cmd.version = true
			continue
		case !strings.HasPrefix(a, "--"):
			return nil, fmt.Errorf("unknown shorthand flag: %q in %s", a[1:2], a)
		}
		name, val, hasVal := strings.Cut(a[2:], "=")
		f := s.Lookup(name)
		if f == nil || name == "" {
			return nil, fmt.Errorf("unknown flag: --%s", name)
		}
		if !hasVal {
			if f.isBool() {
				val = "true"
			} else if i+1 < len(args) {
				i++
				val = args[i]
			} else {
				return nil, fmt.Errorf("flag needs an argument: --%s", name)
			}
		}
		if err := f.value.Set(val); err != nil {
			return nil, fmt.Errorf("invalid argument %q for \"--%s\" flag: %v", val, name, err)
		}
		f.Changed = true
	}
	return positional, nil
}

// ---- values -----------------------------------------------------------------

type value interface {
	String() string
	Set(string) error
	typeName() string
}

type stringValue string

func (v *stringValue) String() string     { return string(*v) }
func (v *stringValue) Set(s string) error { *v = stringValue(s); return nil }
func (v *stringValue) typeName() string   { return "string" }

type boolValue struct{ p *bool }

func (v *boolValue) String() string { return strconv.FormatBool(*v.p) }
func (v *boolValue) Set(s string) error {
	b, err := strconv.ParseBool(s)
	if err != nil {
		return err
	}
	*v.p = b
	return nil
}
func (v *boolValue) typeName() string { return "bool" }

type intValue int

func (v *intValue) String() string { return strconv.Itoa(int(*v)) }
func (v *intValue) Set(s string) error {
	n, err := strconv.ParseInt(s, 0, strconv.IntSize)
	if err != nil {
		return err
	}
	*v = intValue(n)
	return nil
}
func (v *intValue) typeName() string { return "int" }

type durationValue time.Duration

func (v *durationValue) String() string { return time.Duration(*v).String() }
func (v *durationValue) Set(s string) error {
	d, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*v = durationValue(d)
	return nil
}
func (v *durationValue) typeName() string { return "duration" }

type sliceValue struct {
	p   *[]string
	set bool // set on the command line: later values add to it
}

func (v *sliceValue) String() string { return "[" + strings.Join(*v.p, ",") + "]" }
func (v *sliceValue) Set(s string) error {
	parts := strings.Split(s, ",")
	if !v.set {
		*v.p, v.set = parts, true
	} else {
		*v.p = append(*v.p, parts...)
	}
	return nil
}
func (v *sliceValue) typeName() string { return "strings" }
