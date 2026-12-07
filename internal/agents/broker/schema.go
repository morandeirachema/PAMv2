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
	if rt, ok := t.(RawSchemaTool); ok {
		return validateRaw(t.Name(), rt.RawSchema(), args)
	}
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
	if rt, ok := t.(RawSchemaTool); ok {
		return rt.RawSchema()
	}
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

// RawSchemaTool is a Tool whose arguments are described by a real JSON Schema
// (an upstream MCP tool). ValidateArgs validates against it and tools/list
// advertises it verbatim; InputSchema() is ignored for such tools.
type RawSchemaTool interface {
	Tool
	RawSchema() map[string]any
}

// validateRaw checks args against a JSON Schema object. It implements the
// subset the gate needs and is STRICTER than JSON Schema in one deliberate way:
// an argument the schema does not declare is refused unless the schema says
// `additionalProperties: true` — the policy engine only inspects fields a rule
// names, so an undeclared one would pass every guard. Required, type (string,
// integer, number, boolean, object, array, null), enum and nested objects are
// enforced; a type the schema does not state is accepted as-is.
func validateRaw(tool string, schema map[string]any, args Args) error {
	return validateObject(tool, "", schema, map[string]any(args))
}

// unsupportedKeywords are JSON Schema constructs this gate does not evaluate. A
// tool whose schema uses one anywhere is refused at pin time (gap G20): a gate
// that silently skips a keyword is a gate an upstream can write around.
var unsupportedKeywords = []string{"$ref", "oneOf", "anyOf", "allOf", "not", "if", "then", "else", "patternProperties", "dependentSchemas", "dependentRequired", "unevaluatedProperties", "propertyNames", "contains", "prefixItems"}

// UnsupportedSchema reports the first keyword in schema (at any depth) that the
// gate cannot evaluate, or "" when every keyword is understood.
func UnsupportedSchema(schema map[string]any) string {
	for _, k := range unsupportedKeywords {
		if _, ok := schema[k]; ok {
			return k
		}
	}
	// `items` in its array (tuple) form is draft-4's prefixItems: the gate only
	// evaluates the object form, so the array form is refused too (gap G37).
	if _, ok := schema["items"].([]any); ok {
		return "items[]"
	}
	for _, key := range []string{"properties"} {
		if props, ok := schema[key].(map[string]any); ok {
			for _, v := range props {
				if sub, ok := v.(map[string]any); ok {
					if k := UnsupportedSchema(sub); k != "" {
						return k
					}
				}
			}
		}
	}
	for _, key := range []string{"items", "additionalProperties"} {
		if sub, ok := schema[key].(map[string]any); ok {
			if k := UnsupportedSchema(sub); k != "" {
				return k
			}
		}
	}
	return ""
}

func validateObject(tool, path string, schema map[string]any, obj map[string]any) error {
	props, _ := schema["properties"].(map[string]any)
	// Undeclared keys: refused by default, accepted when additionalProperties is
	// true, validated against it when it is a sub-schema (gap G20).
	additional := false
	var additionalSchema map[string]any
	if _, declared := schema["properties"]; !declared {
		additional = true
	}
	if ap, ok := schema["additionalProperties"]; ok {
		switch x := ap.(type) {
		case bool:
			additional = x
		case map[string]any:
			additional, additionalSchema = true, x
		}
	}
	names := make([]string, 0, len(obj))
	for n := range obj {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		ps, ok := props[name].(map[string]any)
		if !ok {
			if !additional {
				return fmt.Errorf("argument %q is not declared by tool %s", joinPath(path, name), tool)
			}
			if additionalSchema != nil {
				if err := validateValue(tool, joinPath(path, name), additionalSchema, obj[name]); err != nil {
					return err
				}
			}
			continue
		}
		if err := validateValue(tool, joinPath(path, name), ps, obj[name]); err != nil {
			return err
		}
	}
	if req, ok := schema["required"].([]any); ok {
		for _, r := range req {
			name, _ := r.(string)
			if _, present := obj[name]; name != "" && !present {
				return fmt.Errorf("argument %q is required by tool %s", joinPath(path, name), tool)
			}
		}
	}
	return nil
}

func validateValue(tool, path string, schema map[string]any, v any) error {
	if enum, ok := schema["enum"].([]any); ok {
		found := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(v) {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("argument %q must be one of the declared values", path)
		}
	}
	types := typeList(schema["type"])
	if len(types) == 0 {
		return nil
	}
	for _, typ := range types {
		if !matchesType(typ, v) {
			continue
		}
		switch typ {
		case "object":
			if obj, ok := v.(map[string]any); ok {
				return validateObject(tool, path, schema, obj)
			}
		case "array":
			// Each element is checked against `items` when given (gap G20).
			if itemSchema, ok := schema["items"].(map[string]any); ok {
				for i, e := range v.([]any) {
					if err := validateValue(tool, fmt.Sprintf("%s[%d]", path, i), itemSchema, e); err != nil {
						return err
					}
				}
			}
			if n, ok := num(schema["maxItems"]); ok && float64(len(v.([]any))) > n {
				return fmt.Errorf("argument %q has more than %v items", path, n)
			}
		case "string":
			str := v.(string)
			if str == "" {
				return fmt.Errorf("argument %q must not be empty", path)
			}
			if n, ok := num(schema["maxLength"]); ok && float64(len([]rune(str))) > n {
				return fmt.Errorf("argument %q is longer than %v characters", path, n)
			}
			if n, ok := num(schema["minLength"]); ok && float64(len([]rune(str))) < n {
				return fmt.Errorf("argument %q is shorter than %v characters", path, n)
			}
		case "integer", "number":
			f := v.(float64)
			if n, ok := num(schema["minimum"]); ok && f < n {
				return fmt.Errorf("argument %q is below %v", path, n)
			}
			if n, ok := num(schema["maximum"]); ok && f > n {
				return fmt.Errorf("argument %q is above %v", path, n)
			}
		}
		return nil
	}
	return fmt.Errorf("argument %q must be of type %s", path, strings.Join(types, "|"))
}

func num(v any) (float64, bool) {
	f, ok := v.(float64)
	return f, ok
}

func typeList(t any) []string {
	switch x := t.(type) {
	case string:
		return []string{x}
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func matchesType(typ string, v any) bool {
	switch typ {
	case "string":
		_, ok := v.(string)
		return ok
	case "integer":
		f, ok := v.(float64)
		return ok && f == math.Trunc(f)
	case "number":
		_, ok := v.(float64)
		return ok
	case "boolean":
		_, ok := v.(bool)
		return ok
	case "object":
		_, ok := v.(map[string]any)
		return ok
	case "array":
		_, ok := v.([]any)
		return ok
	case "null":
		return v == nil
	}
	return true
}

func joinPath(path, name string) string {
	if path == "" {
		return name
	}
	return path + "." + name
}
