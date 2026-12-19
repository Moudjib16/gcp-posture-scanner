package report

import (
	"encoding/json"
	"io"

	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

// WriteJSON encodes the scan report as pretty-printed JSON.
func WriteJSON(w io.Writer, rep scanner.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(rep)
}
