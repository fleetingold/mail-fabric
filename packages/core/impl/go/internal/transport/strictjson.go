package transport

import "mailfabric.local/impl-go/internal/strictjson"

// MaxJSONDepth is the frozen protocol nesting limit (§4.4).
const MaxJSONDepth = strictjson.MaxDepth

// ValidateStrictJSON enforces the frame/JSON rules that encoding/json does not:
// duplicate object keys, a UTF-8 BOM, invalid UTF-8, non-finite numbers and
// depth > 32. Unknown top-level fields remain allowed (forward compatibility).
//
// The rules themselves live in internal/strictjson so the registry store can
// apply them without importing this package.
func ValidateStrictJSON(raw []byte, maxDepth int) error {
	if err := strictjson.Validate(raw, maxDepth); err != nil {
		return protoError("%s", err.Error())
	}
	return nil
}

// DecodeStrictObject validates strict JSON and decodes one JSON value.
func DecodeStrictObject(raw []byte) (map[string]any, error) {
	value, err := strictjson.DecodeObject(raw)
	if err != nil {
		return nil, protoError("%s", err.Error())
	}
	return value, nil
}
