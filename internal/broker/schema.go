package broker

import (
	"fmt"
	"math"
	"sort"
	"strings"
)

// ArgSpec is one declared argument.
type ArgSpec struct {
	Type     string // string | int | bool
	Required bool
}

// ParseSchema turns a tool's InputSchema into specs.
func ParseSchema(schema map[string]string) map[string]ArgSpec {
	out := make(map[string]ArgSpec, len(schema))
	for name, typ := range schema {
		spec := ArgSpec{Type: typ, Required: true}
		if strings.HasSuffix(typ, "?") {
			spec.Type, spec.Required = strings.TrimSuffix(typ, "?"), false
		}
		out[name] = spec
	}
	return out
}

// ValidateArgs checks args against the tool's declared schema. An undeclared
// argument is refused (the policy engine only inspects fields a rule names, so
// an undeclared one would pass every guard); a missing required one is refused
// (tools read with comma-ok and a missing string would quietly become "");
// a wrong type is refused (the engine compares a stringified value while the
// tool reads the raw one, and a value they disagree about is a value a rule can
// be made to match while the tool does something else); an empty string is
// refused (present for policy, "no filter" for the tool — the same bypass one
// character away).
func ValidateArgs(t Tool, args Args) error {
	specs := ParseSchema(t.InputSchema())
	names := make([]string, 0, len(args))
	for n := range args {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		spec, ok := specs[name]
		if !ok {
			return fmt.Errorf("argument %q is not declared by tool %s", name, t.Name())
		}
		if err := checkArgType(name, spec.Type, args[name]); err != nil {
			return err
		}
	}
	for name, spec := range specs {
		if _, ok := args[name]; spec.Required && !ok {
			return fmt.Errorf("argument %q is required by tool %s", name, t.Name())
		}
	}
	return nil
}

func checkArgType(name, typ string, v any) error {
	switch typ {
	case "string":
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("argument %q must be a string", name)
		}
		if s == "" {
			return fmt.Errorf("argument %q must not be empty", name)
		}
	case "int":
		f, ok := v.(float64)
		if !ok {
			if _, isInt := v.(int); !isInt {
				return fmt.Errorf("argument %q must be an integer", name)
			}
			return nil
		}
		if f != math.Trunc(f) || math.IsInf(f, 0) || math.IsNaN(f) {
			return fmt.Errorf("argument %q must be an integer", name)
		}
	case "bool":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("argument %q must be a boolean", name)
		}
	default:
		return fmt.Errorf("tool declares unknown type %q for %q", typ, name)
	}
	return nil
}

// JSONSchema renders a tool's schema as the JSON Schema object tools/list
// advertises. `required` is sorted so the same toolset renders identically on
// every call.
func JSONSchema(t Tool) map[string]any {
	props := map[string]any{}
	var required []string
	for name, spec := range ParseSchema(t.InputSchema()) {
		jt := "string"
		switch spec.Type {
		case "int":
			jt = "integer"
		case "bool":
			jt = "boolean"
		}
		props[name] = map[string]any{"type": jt}
		if spec.Required {
			required = append(required, name)
		}
	}
	sort.Strings(required)
	out := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		out["required"] = required
	}
	return out
}
