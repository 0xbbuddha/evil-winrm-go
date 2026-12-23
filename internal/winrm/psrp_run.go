package winrm

import (
	"context"
	"fmt"
	"strings"
)

// PSRP mode reuses the whole command/upload/download layer, but routes it
// through a persistent RunspacePool instead of the WinRS cmd shell. The one
// hard difference: PSRP only delivers *pipeline* output back to us, never the
// host's [Console]::Out/Error writes, so results have to reach us as pipeline
// objects (strings) rather than Console writes. The two wrappers below carry
// the markers the callers already expect back on the pipeline.

// cmdShellBlocked reports whether a CreateShell error is the WSMan fault the
// server returns when the cmd shell is denied (as opposed to an auth or
// connection failure). masterzen reports that fault as "received error
// response"; auth failures surface as "http error 401" instead.
func cmdShellBlocked(err error) bool {
	return err != nil && strings.Contains(err.Error(), "received error response")
}

// documentsCD starts the runspace in the user's Documents folder, matching the
// other transports' startup. The pool keeps the location across pipelines.
const documentsCD = `$d=[Environment]::GetFolderPath('MyDocuments');if($d -and (Test-Path -LiteralPath $d)){Set-Location -LiteralPath $d}`

// ensurePSRP opens the runspace pool on first use and sets the start directory.
func (c *Client) ensurePSRP(ctx context.Context) error {
	if c.psrp != nil {
		return nil
	}
	s, err := OpenPSRP(ctx, c.cfg)
	if err != nil {
		return fmt.Errorf("open shell: %w", err)
	}
	c.psrp = s
	if _, err := s.Execute(ctx, documentsCD); err != nil {
		return fmt.Errorf("open shell: %w", err)
	}
	return nil
}

// psrpRun runs userCmd in the runspace and tracks the working directory, the
// PSRP counterpart of the persistent cmd-shell session. The pool persists
// variables, functions and the current location across calls, so no per-call
// Set-Location is needed. The trailing marker line rides the pipeline (not the
// console) so it survives PSRP's output model.
func (c *Client) psrpRun(ctx context.Context, userCmd string) (string, error) {
	if err := c.ensurePSRP(ctx); err != nil {
		return "", err
	}
	marker, err := randToken()
	if err != nil {
		return "", err
	}
	wrapped := fmt.Sprintf("%s%s\n'%s'+(Get-Location).Path", c.scriptPrelude(), userCmd, marker)
	raw, err := c.psrp.Execute(ctx, wrapped)
	out, path, ok := splitPathMarker(raw, marker)
	if ok {
		c.path = path
	}
	return out, err
}

// runPSRP is the PSRP form of Client.run: it keeps the (stdout, stderr) split
// the file helpers rely on. The command runs with ErrorActionPreference=Stop so
// a cmdlet failure lands in stderr; normal pipeline output and any
// [Console]::Out writes land in stdout. Both are returned to us as one pipeline
// string, fenced by a random token.
func (c *Client) runPSRP(ctx context.Context, ps string) (stdout, stderr string, err error) {
	if err := c.ensurePSRP(ctx); err != nil {
		return "", "", err
	}
	t, err := randToken()
	if err != nil {
		return "", "", err
	}
	wrapped := fmt.Sprintf(`$__so=New-Object System.IO.StringWriter;$__se=New-Object System.IO.StringWriter;$__o=[Console]::Out;$__e=[Console]::Error;[Console]::SetOut($__so);[Console]::SetError($__se);try{$ErrorActionPreference='Stop';$__r=& {%s} | Out-String -Width 4096;$__so.Write($__r)}catch{$__se.Write($_.Exception.Message)}finally{[Console]::SetOut($__o);[Console]::SetError($__e)};'%sO'+$__so.ToString()+'%sE'+$__se.ToString()`, ps, t, t)
	raw, err := c.psrp.Execute(ctx, wrapped)
	if err != nil {
		return raw, "", err
	}
	stdout, stderr = splitOutErr(raw, t)
	return stdout, stderr, nil
}

// splitPathMarker separates command output from the trailing working-directory
// line that psrpRun appends. ok is false when the marker is missing (a
// terminating error stopped the pipeline before it ran), leaving the path
// unchanged.
func splitPathMarker(raw, marker string) (out, path string, ok bool) {
	i := strings.LastIndex(raw, marker)
	if i < 0 {
		return strings.TrimRight(raw, "\r\n"), "", false
	}
	path = strings.TrimSpace(raw[i+len(marker):])
	return strings.TrimRight(raw[:i], "\r\n"), path, true
}

// splitOutErr pulls the stdout and stderr halves out of the fenced pipeline
// string runPSRP builds.
func splitOutErr(raw, token string) (stdout, stderr string) {
	oi := strings.Index(raw, token+"O")
	if oi < 0 {
		return strings.TrimRight(raw, "\r\n"), ""
	}
	rest := raw[oi+len(token)+1:]
	ei := strings.LastIndex(rest, token+"E")
	if ei < 0 {
		return rest, ""
	}
	return rest[:ei], strings.TrimRight(rest[ei+len(token)+1:], "\r\n")
}
