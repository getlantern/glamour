package glamour

import (
	"bytes"
	"encoding/json"
	"errors"
)

// canonicalJSON returns the spec as it stands now, with sorted keys and no
// whitespace. It marshals the Spec rather than reusing the text Parse saw,
// so a spec changed after parsing never keeps its old identity, and
// equivalent spellings (an explicit "resample": "per_packet", say) hash
// alike.
func canonicalJSON(s *Spec) ([]byte, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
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

// jsonSize is how many bytes v takes in canonical JSON: it is encoded as
// canonicalJSON encodes, without HTML escaping. Key order doesn't change
// the size.
func jsonSize(v any) (int, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return 0, err
	}
	return buf.Len() - 1, nil // Encode ends with a newline
}
