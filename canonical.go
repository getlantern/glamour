package glamour

import (
	"bytes"
	"encoding/json"
	"errors"
)

// canonicalJSON returns the spec with sorted keys and no whitespace. raw is
// the text Parse saw; a Spec built in code (raw empty) is marshalled first.
func canonicalJSON(raw []byte, s *Spec) ([]byte, error) {
	if len(raw) == 0 {
		b, err := json.Marshal(s)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, ok := v.(map[string]any); !ok {
		return nil, errors.New("spec is not a JSON object")
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// encoding/json writes map keys in sorted order and no insignificant
	// whitespace, which is the canonical form.
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
