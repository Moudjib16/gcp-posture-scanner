package report

import (
	"html/template"
	"io"
	"strings"

	"github.com/Moudjib16/gcp-posture-scanner/internal/scanner"
)

var htmlTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"upper": strings.ToUpper,
	"sevClass": func(s scanner.Severity) string {
		return "sev-" + s.String()
	},
}).Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GCP Posture Report — {{.ProjectID}}</title>
<style>
  :root { --bg: #f7f8fa; --card: #ffffff; --border: #e2e6ec; --text: #1c2430; --muted: #5b6676; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 2rem 1rem; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; line-height: 1.5; }
  .wrap { max-width: 960px; margin: 0 auto; }
  header { margin-bottom: 1.5rem; }
  h1 { margin: 0 0 0.25rem; font-size: 1.5rem; }
  .meta { color: var(--muted); font-size: 0.9rem; }
  .summary { display: grid; grid-template-columns: repeat(auto-fit, minmax(120px, 1fr)); gap: 0.75rem; margin-bottom: 1.75rem; }
  .stat { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 0.85rem 1rem; }
  .stat .label { font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }
  .stat .num { font-size: 1.6rem; font-weight: 700; margin-top: 0.15rem; }
  .sev-critical { color: #b91c1c; }
  .sev-high { color: #c2410c; }
  .sev-medium { color: #a16207; }
  .sev-low { color: #1d4ed8; }
  .badge { display: inline-block; padding: 0.15rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; text-transform: uppercase; }
  .badge.sev-critical { background: #fee2e2; color: #991b1b; }
  .badge.sev-high { background: #ffedd5; color: #9a3412; }
  .badge.sev-medium { background: #fef3c7; color: #854d0e; }
  .badge.sev-low { background: #dbeafe; color: #1e40af; }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 6px; padding: 1rem 1.25rem; margin-bottom: 0.85rem; }
  .card-head { display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; margin-bottom: 0.45rem; }
  .rule-id { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; color: var(--muted); }
  .title { font-weight: 600; }
  .row { margin: 0.3rem 0; font-size: 0.92rem; }
  .row strong { color: var(--muted); font-weight: 600; }
  code { background: #f1f3f6; padding: 0.1rem 0.35rem; border-radius: 3px; font-size: 0.85rem; word-break: break-all; }
  .clean { background: #ecfdf5; border: 1px solid #a7f3d0; color: #065f46; padding: 1rem 1.25rem; border-radius: 6px; }
  .err-box { background: #fef2f2; border: 1px solid #fecaca; border-radius: 6px; padding: 0.85rem 1.1rem; margin-bottom: 1.5rem; }
  .err-box h2 { margin: 0 0 0.5rem; font-size: 1rem; color: #991b1b; }
  .err-box ul { margin: 0; padding-left: 1.2rem; font-size: 0.9rem; }
  footer { margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>GCP Security Posture Report</h1>
    <div class="meta">Project: <strong>{{.ProjectID}}</strong> &middot; Generated: {{.GeneratedAt.Format "2006-01-02 15:04:05 UTC"}} &middot; {{.Tool}} {{.ToolVersion}}</div>
  </header>

  <section class="summary">
    <div class="stat"><div class="label">Critical</div><div class="num sev-critical">{{.Summary.Critical}}</div></div>
    <div class="stat"><div class="label">High</div><div class="num sev-high">{{.Summary.High}}</div></div>
    <div class="stat"><div class="label">Medium</div><div class="num sev-medium">{{.Summary.Medium}}</div></div>
    <div class="stat"><div class="label">Low</div><div class="num sev-low">{{.Summary.Low}}</div></div>
    <div class="stat"><div class="label">Total</div><div class="num">{{.Summary.Total}}</div></div>
  </section>

  {{if .RuleErrors}}
  <section class="err-box">
    <h2>Incomplete Checks ({{len .RuleErrors}})</h2>
    <ul>
      {{range .RuleErrors}}
      <li><code>{{.RuleID}}</code>: {{.Error}}</li>
      {{end}}
    </ul>
  </section>
  {{end}}

  <section>
    <h2>Findings</h2>
    {{if not .Findings}}
    <div class="clean">No posture findings detected for the checks that completed.</div>
    {{else}}
      {{range .Findings}}
      <article class="card">
        <div class="card-head">
          <span class="badge {{sevClass .Severity}}">{{upper .Severity.String}}</span>
          <span class="rule-id">{{.RuleID}}</span>
          <span class="title">{{.Title}}</span>
        </div>
        <div class="row"><strong>Resource:</strong> <code>{{.Resource}}</code></div>
        <div class="row"><strong>Detail:</strong> {{.Detail}}</div>
        <div class="row"><strong>Remediation:</strong> {{.Remediation}}</div>
        {{if .Docs}}<div class="row"><strong>Reference:</strong> <a href="{{.Docs}}" target="_blank" rel="noopener noreferrer">{{.Docs}}</a></div>{{end}}
      </article>
      {{end}}
    {{end}}
  </section>

  <footer>
    Generated by {{.Tool}} {{.ToolVersion}} (read-only scan). This report reflects a point-in-time check of 10 baseline rules and is not a formal compliance certification.
  </footer>
</div>
</body>
</html>
`))

// WriteHTML writes a self-contained single-file HTML report with inline CSS.
func WriteHTML(w io.Writer, rep scanner.Report) error {
	return htmlTmpl.Execute(w, rep)
}
