package report

import (
	_ "embed"
	"encoding/json"
	"time"

	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

//go:embed demo.json
var demoData []byte

// DemoReport returns the bundled offline demo dataset stamped with the current tool version.
func DemoReport(toolVersion string) (scanner.Report, error) {
	var rep scanner.Report
	if err := json.Unmarshal(demoData, &rep); err != nil {
		return scanner.Report{}, err
	}
	rep.ToolVersion = toolVersion
	rep.GeneratedAt = time.Now().UTC()
	scanner.SortFindings(rep.Findings)
	rep.Summary = scanner.ComputeSummary(rep.Findings)
	return rep, nil
}
