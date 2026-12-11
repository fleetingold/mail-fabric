package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalizeJSON implements RFC 8785 JCS for the JSON value types produced by
// encoding/json with UseNumber. It is the shared canonicalizer for the signed
// envelope field set and SAK certificates, so Go verifies exactly the bytes a
// Node/Rust signer produced, including the ECMAScript number formatting rules.
func CanonicalizeJSON(value any) ([]byte, error) {
	var buffer bytes.Buffer
	if err := appendJCS(&buffer, value, 0); err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func appendJCS(buffer *bytes.Buffer, value any, depth int) error {
	if depth > MaxJSONDepth {
		return errors.New("max depth exceeded")
	}
	switch typed := value.(type) {
	case nil:
		buffer.WriteString("null")
	case bool:
		if typed {
			buffer.WriteString("true")
		} else {
			buffer.WriteString("false")
		}
	case string:
		return appendJCSString(buffer, typed)
	case json.Number:
		return appendJCSNumber(buffer, string(typed))
	case float64:
		return appendJCSFloat(buffer, typed)
	case float32:
		return appendJCSFloat(buffer, float64(typed))
	case int:
		return appendJCSFloat(buffer, float64(typed))
	case int64:
		return appendJCSFloat(buffer, float64(typed))
	case uint64:
		return appendJCSFloat(buffer, float64(typed))
	case []any:
		buffer.WriteByte('[')
		for index, item := range typed {
			if index > 0 {
				buffer.WriteByte(',')
			}
			if err := appendJCS(buffer, item, depth+1); err != nil {
				return err
			}
		}
		buffer.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool {
			return compareUTF16(keys[i], keys[j]) < 0
		})
		buffer.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				buffer.WriteByte(',')
			}
			if err := appendJCSString(buffer, key); err != nil {
				return err
			}
			buffer.WriteByte(':')
			if err := appendJCS(buffer, typed[key], depth+1); err != nil {
				return err
			}
		}
		buffer.WriteByte('}')
	default:
		return fmt.Errorf("unsupported JSON type %T", value)
	}
	return nil
}

func compareUTF16(left, right string) int {
	a := utf16.Encode([]rune(left))
	b := utf16.Encode([]rune(right))
	limit := len(a)
	if len(b) < limit {
		limit = len(b)
	}
	for i := 0; i < limit; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	default:
		return 0
	}
}

func appendJCSString(buffer *bytes.Buffer, value string) error {
	if !utf8.ValidString(value) {
		return errors.New("invalid UTF-8 in string")
	}
	buffer.WriteByte('"')
	for _, r := range value {
		switch r {
		case '"':
			buffer.WriteString(`\"`)
		case '\\':
			buffer.WriteString(`\\`)
		case '\b':
			buffer.WriteString(`\b`)
		case '\f':
			buffer.WriteString(`\f`)
		case '\n':
			buffer.WriteString(`\n`)
		case '\r':
			buffer.WriteString(`\r`)
		case '\t':
			buffer.WriteString(`\t`)
		default:
			if r < 0x20 {
				buffer.WriteString(`\u00`)
				const hex = "0123456789abcdef"
				buffer.WriteByte(hex[(r>>4)&0xf])
				buffer.WriteByte(hex[r&0xf])
			} else {
				buffer.WriteRune(r)
			}
		}
	}
	buffer.WriteByte('"')
	return nil
}

func appendJCSNumber(buffer *bytes.Buffer, raw string) error {
	number, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsInf(number, 0) || math.IsNaN(number) {
		return fmt.Errorf("non-finite JSON number %s", raw)
	}
	return appendJCSFloat(buffer, number)
}

func appendJCSFloat(buffer *bytes.Buffer, number float64) error {
	if math.IsInf(number, 0) || math.IsNaN(number) {
		return errors.New("non-finite number")
	}
	if number == 0 {
		buffer.WriteByte('0')
		return nil
	}
	negative := number < 0
	if negative {
		number = -number
	}
	// Shortest round-trip digits in exponential form, then apply the ECMAScript
	// Number::toString layout rules (RFC 8785 §3.2.2.3).
	exponential := strconv.FormatFloat(number, 'e', -1, 64)
	parts := strings.SplitN(exponential, "e", 2)
	if len(parts) != 2 {
		return fmt.Errorf("unexpected float form %q", exponential)
	}
	mantissa := parts[0]
	exponent, err := strconv.Atoi(parts[1])
	if err != nil {
		return fmt.Errorf("unexpected float exponent %q", parts[1])
	}
	digits := strings.ReplaceAll(mantissa, ".", "")
	if digits == "" {
		return fmt.Errorf("unexpected float mantissa %q", mantissa)
	}
	// FormatFloat with 'e' and -1 precision is shortest; trim any trailing
	// zeros that some implementations leave behind.
	digits = strings.TrimRight(digits, "0")
	if digits == "" {
		digits = "0"
	}
	n := exponent + 1
	k := len(digits)
	if negative {
		buffer.WriteByte('-')
	}
	switch {
	case k <= n && n <= 21:
		buffer.WriteString(digits)
		buffer.WriteString(strings.Repeat("0", n-k))
	case 0 < n && n <= 21:
		buffer.WriteString(digits[:n])
		buffer.WriteByte('.')
		buffer.WriteString(digits[n:])
	case -6 < n && n <= 0:
		buffer.WriteString("0.")
		buffer.WriteString(strings.Repeat("0", -n))
		buffer.WriteString(digits)
	default:
		buffer.WriteString(digits[:1])
		if k > 1 {
			buffer.WriteByte('.')
			buffer.WriteString(digits[1:])
		}
		buffer.WriteByte('e')
		if n-1 >= 0 {
			buffer.WriteByte('+')
		}
		buffer.WriteString(strconv.Itoa(n - 1))
	}
	return nil
}
