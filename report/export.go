package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
)

// exporterBaseDir resolves the directory containing scripts/report_export.py.
func exporterBaseDir() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Dir(exe)
	}
	_, file, _, ok := runtime.Caller(0)
	if ok {
		return filepath.Dir(filepath.Dir(file))
	}
	return "."
}

// renderExternal renders a formatted report via the bundled Python exporter.
func renderExternal(in Input, format string) ([]byte, error) {
	script := filepath.Join(exporterBaseDir(), "scripts", "report_export.py")
	if _, err := os.Stat(script); err != nil {
		return nil, fmt.Errorf("report exporter not found at %s: %w", script, err)
	}
	payload, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("python3", script, "--format", format)
	cmd.Stdin = bytes.NewReader(payload)
	var out, stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("report export %s failed: %w: %s", format, err, stderr.String())
	}
	return out.Bytes(), nil
}

// Docx renders a Word report following the AnyPort sample template.
func Docx(in Input) ([]byte, error) { return renderExternal(in, "docx") }

// Pdf renders a PDF report following the AnyPort sample template.
func Pdf(in Input) ([]byte, error) { return renderExternal(in, "pdf") }
