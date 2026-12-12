// Package strictjson implements the frame/JSON validation rules the frozen
// protocol requires and encoding/json does not enforce: duplicate object keys, a
// UTF-8 BOM, invalid UTF-8, non-finite numbers and a maximum nesting depth.
//
// It lives in its own leaf package so both the transport profile and the
// registry store can use it without importing each other.
package strictjson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// MaxDepth is the frozen protocol nesting limit (§4.4).
const MaxDepth = 32

func invalid(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

// Validate enforces the strict-JSON rules. Unknown top-level fields remain
// allowed (forward compatibility).
func Validate(raw []byte, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = MaxDepth
	}
	if !utf8.Valid(raw) {
		return invalid("input is not valid UTF-8")
	}
	if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
		return invalid("UTF-8 BOM is not allowed")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := walkStrictValue(decoder, 0, maxDepth); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return invalid("trailing data after JSON value")
		}
		return invalid("trailing data after JSON value: %v", err)
	}
	return nil
}

func walkStrictValue(decoder *json.Decoder, depth, maxDepth int) error {
	token, err := decoder.Token()
	if err != nil {
		return invalid("invalid JSON: %v", err)
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			if depth+1 > maxDepth {
				return invalid("JSON nesting exceeds %d", maxDepth)
			}
			keys := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return invalid("invalid JSON object: %v", err)
				}
				key, ok := keyToken.(string)
				if !ok {
					return invalid("object key must be a string")
				}
				if _, duplicate := keys[key]; duplicate {
					return invalid("duplicate object key %q", key)
				}
				keys[key] = struct{}{}
				if err := walkStrictValue(decoder, depth+1, maxDepth); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return invalid("unterminated JSON object")
			}
		case '[':
			if depth+1 > maxDepth {
				return invalid("JSON nesting exceeds %d", maxDepth)
			}
			for decoder.More() {
				if err := walkStrictValue(decoder, depth+1, maxDepth); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return invalid("unterminated JSON array")
			}
		default:
			return invalid("unexpected JSON delimiter %q", value)
		}
	case json.Number:
		number, err := strconv.ParseFloat(string(value), 64)
		if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
			return invalid("non-finite JSON number %s", value)
		}
	case string, bool, nil:
		// Valid scalar.
	default:
		return invalid("unsupported JSON value")
	}
	return nil
}

// DecodeObject validates strict JSON and decodes one JSON object.
func DecodeObject(raw []byte) (map[string]any, error) {
	if err := Validate(raw, MaxDepth); err != nil {
		return nil, err
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil || value == nil {
		return nil, invalid("JSON value must be an object")
	}
	return value, nil
}
