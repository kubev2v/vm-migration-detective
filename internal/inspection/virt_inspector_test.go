package inspection

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// MTV-7967: output left behind by a virt-inspector killed mid-run matched the
// encryption heuristic, so a cancelled inspection was reported as encryption.
func TestInspectLocal_CancellationIsNotReportedAsEncryption(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "virt-inspector")
	script := "#!/bin/sh\necho 'error: invalid or incomplete multibyte or wide character' >&2\nsleep 30\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake virt-inspector: %v", err)
	}

	i := NewVirtInspector(fake, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	_, err := i.InspectLocal(ctx, []string{"-a", "/dev/null"})
	if err == nil {
		t.Fatal("expected an error when the context is cancelled")
	}
	if strings.Contains(strings.ToLower(err.Error()), "encrypt") {
		t.Errorf("cancellation must not be reported as disk encryption, got: %v", err)
	}
	if !strings.Contains(err.Error(), "was cancelled") {
		t.Errorf("expected a cancellation error, got: %v", err)
	}
}

// Inspection must not impose a deadline of its own: it runs until the tool
// finishes or the caller's context is cancelled.
func TestInspectLocal_NoInspectorImposedDeadline(t *testing.T) {
	dir := t.TempDir()
	fake := filepath.Join(dir, "virt-inspector")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nsleep 1\nexit 7\n"), 0o755); err != nil {
		t.Fatalf("write fake virt-inspector: %v", err)
	}

	i := NewVirtInspector(fake, nil)

	_, err := i.InspectLocal(context.Background(), []string{"-a", "/dev/null"})
	if err == nil {
		t.Fatal("expected the fake inspector's own failure")
	}
	if strings.Contains(err.Error(), "was cancelled") {
		t.Errorf("an uncancelled context must not produce a cancellation error, got: %v", err)
	}
	if !strings.Contains(err.Error(), "exit code 7") {
		t.Errorf("expected the tool's own exit status, got: %v", err)
	}
}
