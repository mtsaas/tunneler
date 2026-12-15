package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/mtsaas/tunneler/internal/api"
	"github.com/mtsaas/tunneler/internal/authpeer"
	"github.com/mtsaas/tunneler/internal/clientauth"
)

// outputJSON is set by --output json. Every command then writes its result
// to stdout as JSON, reports errors on stderr as JSON, and never prompts.
var outputJSON bool

// interactive reports whether a person is at a terminal to answer
// questions: never with --output json, nor when stdin or stderr is
// redirected. A character device is not enough of a test: /dev/null, the
// usual stdin of scripts, is one. It is a variable so that tests can be one.
var interactive = func() bool {
	return !outputJSON && term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
}

// result writes the outcome of a command: v as JSON, or text for a person.
// Text is printed as given, with no timestamp; timestamps belong to the
// timeline of a long-running command, which goes through log.
func result(v any, text string) {
	if outputJSON {
		json.NewEncoder(os.Stdout).Encode(v)
		return
	}
	fmt.Println(text)
}

// Exit statuses, so that a script or an agent can tell failures apart
// without reading messages. They are part of the CLI's contract.
const (
	exitFailure     = 1 // anything not listed below
	exitUsage       = 2 // bad flags or arguments
	exitNotLoggedIn = 3 // no login, or it expired and cannot be renewed: run "tunneler auth login"
	exitDenied      = 4 // no service you may reach matches, or the session is not yours
	exitAmbiguous   = 5 // the selector matches several services; the error lists them
	exitUnavailable = 6 // the service or the coordinator cannot be reached right now
)

// usageError marks a mistake in how the command was invoked.
type usageError struct{ error }

// errNotLoggedIn marks errors that "tunneler auth login" resolves.
var errNotLoggedIn = clientauth.ErrNotLoggedIn

// errPeerAuth marks auth failures from a remote auth peer so authed() does not
// fall back to local browser or device-code sign-in on an unenrolled machine.
var errPeerAuth = clientauth.ErrPeerAuth

// errPeerUnavailable marks a paired auth peer that cannot be reached right now.
var errPeerUnavailable = clientauth.ErrPeerUnavailable

// peerError attaches structured peer metadata to an auth error so scripts and
// LLMs using --output json can tell which machine needs action without parsing
// error prose.
type peerError struct {
	err         error
	peerCode    string
	peerHost    string
	peerAddress string
}

func (e *peerError) Error() string { return e.err.Error() }
func (e *peerError) Unwrap() error { return e.err }

// classify returns the stable code and exit status for an error.
func classify(err error) (code string, status int) {
	var apiErr *api.Error
	var agentErr *authpeer.AgentError
	var exit *exec.ExitError
	var pe *peerError
	switch {
	case errors.As(err, &exit): // a command run by "connect --" reports for itself
		return "command_failed", exit.ExitCode()
	case errors.As(err, new(usageError)):
		return "usage", exitUsage
	case errors.Is(err, errNotLoggedIn):
		return "not_logged_in", exitNotLoggedIn
	case errors.Is(err, errPeerUnavailable):
		return "peer_unavailable", exitUnavailable
	case errors.As(err, &pe) && pe.peerCode == "mcp_not_found":
		return "mcp_not_found", exitDenied
	case errors.As(err, &pe) && pe.peerCode == "mcp_auth_required":
		return "mcp_auth_required", exitNotLoggedIn
	case errors.As(err, &pe) && pe.peerCode == "mcp_unavailable":
		return "mcp_unavailable", exitUnavailable
	case errors.As(err, &pe) && pe.peerCode == "azure_reauth_required":
		return "azure_reauth_required", exitNotLoggedIn
	case errors.As(err, &pe) && pe.peerCode == "azure_disabled":
		return "azure_disabled", exitDenied
	case errors.As(err, &pe) && pe.peerCode == "azure_unavailable":
		return "azure_unavailable", exitUnavailable
	case errors.As(err, new(shareError)):
		var shareErr shareError
		errors.As(err, &shareErr)
		return shareErr.code, shareErr.status
	case errors.As(err, &apiErr):
		switch apiErr.Code {
		case "usage", "idempotency_conflict":
			return apiErr.Code, exitUsage
		case "quota_exceeded", "upstream_unavailable", "share_ended", "startup_timeout", "startup_expired", "publisher_attached", "invalid_attachment":
			return apiErr.Code, exitUnavailable
		case "unknown_share", "unknown_operation":
			return apiErr.Code, exitDenied
		}
		if apiErr.Code != "" {
			status := exitFailure
			switch apiErr.Status {
			case http.StatusBadRequest:
				status = exitUsage
			case http.StatusUnauthorized:
				status = exitNotLoggedIn
			case http.StatusForbidden, http.StatusNotFound:
				status = exitDenied
			case http.StatusConflict, http.StatusGone, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
				status = exitUnavailable
			}
			return apiErr.Code, status
		}
		switch apiErr.Status {
		case http.StatusUnauthorized:
			return "not_logged_in", exitNotLoggedIn
		case http.StatusForbidden, http.StatusNotFound:
			return "access_denied", exitDenied
		case http.StatusConflict:
			return "ambiguous_selector", exitAmbiguous
		case http.StatusServiceUnavailable, http.StatusBadGateway:
			return "service_unavailable", exitUnavailable
		}
	case errors.As(err, &agentErr):
		code := agentErr.Code
		if code == "" {
			code = "peer_error"
		}
		switch agentErr.Code {
		case "bad_request":
			return code, exitUsage
		case "route_locked", "routes_unavailable":
			return code, exitUnavailable
		case "forbidden", "not_found":
			return code, exitDenied
		}
		switch agentErr.Status {
		case http.StatusBadRequest:
			return code, exitUsage
		case http.StatusUnauthorized:
			return code, exitNotLoggedIn
		case http.StatusForbidden, http.StatusNotFound:
			return code, exitDenied
		case http.StatusConflict, http.StatusTooManyRequests, http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusGatewayTimeout:
			return code, exitUnavailable
		}
		return code, exitFailure
	}
	return "error", exitFailure
}

// fail reports err and returns the status to exit with.
func fail(w io.Writer, err error) int {
	code, status := classify(err)
	if code == "command_failed" {
		return status // it has already said why
	}
	if outputJSON {
		out := struct {
			Error       string        `json:"error"`
			Code        string        `json:"code"`
			PeerCode    string        `json:"peer_code,omitempty"`
			PeerHost    string        `json:"peer_host,omitempty"`
			PeerAddress string        `json:"peer_address,omitempty"`
			Matches     []api.Cluster `json:"matches,omitempty"`
			ShareID     string        `json:"share_id,omitempty"`
			RequestID   string        `json:"request_id,omitempty"`
		}{Error: err.Error(), Code: code}
		if pe := (*peerError)(nil); errors.As(err, &pe) {
			out.PeerCode, out.PeerHost, out.PeerAddress = pe.peerCode, pe.peerHost, pe.peerAddress
		}
		if apiErr := (*api.Error)(nil); errors.As(err, &apiErr) {
			out.Matches = apiErr.Matches
		}
		if shareErr := (shareError{}); errors.As(err, &shareErr) {
			out.ShareID, out.RequestID = shareErr.shareID, shareErr.requestID
		}
		json.NewEncoder(w).Encode(out)
		return status
	}
	fmt.Fprintln(w, "tunneler:", printable(err.Error()))
	return status
}

// printable returns s with its control characters, and the characters that
// reorder text such as U+202E, escaped as in a Go string literal. Text
// output passes through it whatever the coordinator, an exit node or the
// identity provider supplied, some of which a namespace tenant chooses:
// printed as it came, such a string could clear the screen, forge rows of
// a table or set the window title. Other text is left as it is, and bytes
// that are not UTF-8 become U+FFFD, as encoding/json makes them.
//
// ponytail: backslashes are not escaped, so a name that holds the text \x1b
// reads the same as one that holds ESC. This output is for people; --output
// json is exact.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// usage makes a command's argument check fail with exitUsage.
func usage(check cobra.PositionalArgs) cobra.PositionalArgs {
	return func(cmd *cobra.Command, args []string) error {
		if err := check(cmd, args); err != nil {
			return usageError{err}
		}
		return nil
	}
}
