package transport

import (
	"bytes"
	"encoding/json"
	"io"
	"math"
	"strconv"
	"unicode/utf8"
)

// MaxJSONDepth is the frozen protocol nesting limit (§4.4).
const MaxJSONDepth = 32

// ValidateStrictJSON enforces the frame/JSON rules that encoding/json does not:
// duplicate object keys, a UTF-8 BOM, invalid UTF-8, non-finite numbers and
// depth > 32. Unknown top-level fields remain allowed (forward compatibility).
func ValidateStrictJSON(raw []byte, maxDepth int) error {
	if maxDepth <= 0 {
		maxDepth = MaxJSONDepth
	}
	if !utf8.Valid(raw) {
		return protoError("input is not valid UTF-8")
	}
	if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
		return protoError("UTF-8 BOM is not allowed")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := walkStrictValue(decoder, 0, maxDepth); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		if err == nil {
			return protoError("trailing data after JSON value")
		}
		return protoError("trailing data after JSON value: %v", err)
	}
	return nil
}

func walkStrictValue(decoder *json.Decoder, depth, maxDepth int) error {
	token, err := decoder.Token()
	if err != nil {
		return protoError("invalid JSON: %v", err)
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			if depth+1 > maxDepth {
				return protoError("JSON nesting exceeds %d", maxDepth)
			}
			keys := map[string]struct{}{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return protoError("invalid JSON object: %v", err)
				}
				key, ok := keyToken.(string)
				if !ok {
					return protoError("object key must be a string")
				}
				if _, duplicate := keys[key]; duplicate {
					return protoError("duplicate object key %q", key)
				}
				keys[key] = struct{}{}
				if err := walkStrictValue(decoder, depth+1, maxDepth); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim('}') {
				return protoError("unterminated JSON object")
			}
		case '[':
			if depth+1 > maxDepth {
				return protoError("JSON nesting exceeds %d", maxDepth)
			}
			for decoder.More() {
				if err := walkStrictValue(decoder, depth+1, maxDepth); err != nil {
					return err
				}
			}
			end, err := decoder.Token()
			if err != nil || end != json.Delim(']') {
				return protoError("unterminated JSON array")
			}
		default:
			return protoError("unexpected JSON delimiter %q", value)
		}
	case json.Number:
		number, err := strconv.ParseFloat(string(value), 64)
		if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
			return protoError("non-finite JSON number %s", value)
		}
	case string, bool, nil:
		// Valid scalar.
	default:
		return protoError("unsupported JSON value")
	}
	return nil
}

// DecodeStrictObject validates strict JSON and decodes one JSON value.
func DecodeStrictObject(raw []byte) (map[string]any, error) {
	if err := ValidateStrictJSON(raw, MaxJSONDepth); err != nil {
		return nil, err
	}
	var value map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil || value == nil {
		return nil, protoError("JSON value must be an object")
	}
	return value, nil
}
