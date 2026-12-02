package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/MercuryTechnologies/mercury-cli/internal/auth"
	"github.com/charmbracelet/lipgloss"
	"github.com/urfave/cli/v3"
)

var (
	authTitle = lipgloss.NewStyle().Foreground(colorBlue).Bold(true)
	authDim   = lipgloss.NewStyle().Foreground(colorDim)
	authValue = lipgloss.NewStyle().Foreground(colorLight)
	authRule  = lipgloss.NewStyle().Foreground(colorFrame)
)

var authLogin = cli.Command{
	Name:     "login",
	Usage:    "Sign in to Mercury in your browser",
	Category: "Auth",
	Action:   handleLogin,
}

var authLogout = cli.Command{
	Name:     "logout",
	Usage:    "Sign out and delete saved tokens",
	Category: "Auth",
	Action:   handleLogout,
}

var authStatus = cli.Command{
	Name:     "status",
	Usage:    "Show Mercury sign-in status per environment",
	Category: "Auth",
	Action:   handleStatus,
}

func handleLogin(ctx context.Context, cmd *cli.Command) error {
	environment := auth.ResolveEnvironment(cmd)
	config, err := auth.OAuthConfigFor(environment)
	if err != nil {
		return err
	}

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, authDim.Render("  Opening browser to log in to Mercury")+authValue.Render(" ("+environment+")")+authDim.Render("..."))

	tokens, err := auth.Login(ctx, config)
	if err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	result, err := auth.SaveToken(environment, tokens, auth.SaveOptions{ProbeWhileSuspended: true})
	if err != nil {
		return fmt.Errorf("saving credentials: %w", err)
	}
	printSaveWarning(environment, result)

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, authRule.Render("  ──── ")+authTitle.Render("Logged in")+authRule.Render(" ────"))
	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, "  "+authDim.Render("  Environment  ")+authValue.Render(environment))
	fmt.Fprintln(os.Stderr, "  "+authDim.Render("  Expires      ")+authValue.Render(tokens.Expiry.Local().Format("Jan 02, 2006 3:04 PM")))
	fmt.Fprintln(os.Stderr)

	return nil
}

func handleLogout(ctx context.Context, cmd *cli.Command) error {
	environment := auth.ResolveEnvironment(cmd)

	if tokens, _, _ := auth.LoadToken(environment); tokens != nil {
		config, err := auth.OAuthConfigFor(environment)
		if err != nil {
			return err
		}
		token, hint := tokens.RefreshToken, "refresh_token"
		if token == "" {
			token, hint = tokens.AccessToken, "access_token"
		}
		if token != "" {
			if err := auth.Revoke(ctx, config, token, hint); err != nil {
				fmt.Fprintf(os.Stderr, "Warning: could not revoke the session on Mercury (%v). The server session may still be usable until the refresh token expires.\n", err)
			} else {
				fmt.Fprintln(os.Stderr, "Revocation requested.")
			}
		}
	}

	result, err := auth.ClearToken(environment)
	if err != nil {
		return formatLogoutClearError(environment, err)
	}

	if result.PendingKeys == 0 {
		fmt.Fprintf(os.Stderr, "Logged out (%s). Local credentials were deleted.\n", auth.CredentialLabel(environment))
	} else {
		fmt.Fprintf(os.Stderr, "Logged out (%s), but cleanup of %d keyring entries is still pending; they may still hold the token until a later command deletes them.\n", auth.CredentialLabel(environment), result.PendingKeys)
	}

	return nil
}

func formatLogoutClearError(environment string, err error) error {
	var plaintextErr *auth.PlaintextCredentialDeleteError
	if errors.As(err, &plaintextErr) {
		return fmt.Errorf("Logout failed (%s): could not delete the plaintext credential entry from %s. Logout did not complete; retry it", auth.CredentialLabel(environment), plaintextErr.Path)
	}
	return fmt.Errorf("logout failed (%s): %w. Logout did not complete; retry it", auth.CredentialLabel(environment), err)
}

func envTokenStatus(tokens *auth.TokenSet) string {
	if tokens == nil {
		return "not logged in"
	}
	if tokens.IsExpired() {
		if tokens.RefreshToken != "" {
			return "expired (will auto-refresh)"
		}
		return "expired"
	}
	return "logged in, expires " + tokens.Expiry.Local().Format("Jan 02, 2006 3:04 PM")
}

func handleStatus(ctx context.Context, cmd *cli.Command) error {
	prod, _, err := auth.LoadToken("production")
	if err != nil {
		return fmt.Errorf("loading credentials: %w", err)
	}
	sandbox, _, err := auth.LoadToken("sandbox")
	if err != nil {
		return fmt.Errorf("loading credentials: %w", err)
	}
	prodStorage, err := auth.InspectStorage("production")
	if err != nil {
		return fmt.Errorf("inspecting production credentials: %w", err)
	}
	sandboxStorage, err := auth.InspectStorage("sandbox")
	if err != nil {
		return fmt.Errorf("inspecting sandbox credentials: %w", err)
	}

	fmt.Fprintln(os.Stderr)
	fmt.Fprintln(os.Stderr, authRule.Render("  ──── ")+authTitle.Render("Authentication Status")+authRule.Render(" ────"))
	fmt.Fprintln(os.Stderr)

	if cmd.IsSet("api-key") || os.Getenv("MERCURY_API_KEY") != "" {
		fmt.Fprintln(os.Stderr, "  "+authDim.Render("  API Key      ")+authValue.Render("set (takes precedence)"))
	}

	printEnvironmentStatus("Production", prod, prodStorage)
	printEnvironmentStatus("Sandbox", sandbox, sandboxStorage)
	suspension := prodStorage
	if !suspension.KeyringSuspended {
		suspension = sandboxStorage
	}
	if suspension.KeyringSuspended {
		fmt.Fprintf(os.Stderr, "  Keyring timed out %d times; not retrying until %s. Credentials are being saved in plaintext to %s.\n", suspension.ConsecutiveTimeouts, suspension.SuspendedUntil.Local().Format(time.RFC3339), suspension.Path)
	}
	fmt.Fprintln(os.Stderr)

	return nil
}

func printSaveWarning(environment string, result auth.SaveResult) {
	label := auth.CredentialLabel(environment)
	if result.KeyringSuspended {
		fmt.Fprintf(os.Stderr, "Warning: keyring timed out %d times; not retrying the keyring until %s. Credentials are being saved in plaintext to %s.\n", result.ConsecutiveTimeouts, result.SuspendedUntil.Local().Format(time.RFC3339), result.FallbackPath)
	} else if result.FellBack {
		fmt.Fprintf(os.Stderr, "Warning: keyring unavailable; saved %s in plaintext to %s.\n", label, result.FallbackPath)
	} else if result.PlaintextRemains {
		fmt.Fprintf(os.Stderr, "Warning: saved %s to the keyring, but an older plaintext copy remains in %s.\n", label, result.FallbackPath)
	}
}

func printEnvironmentStatus(environment string, tokens *auth.TokenSet, storage auth.StorageStatus) {
	value := envTokenStatus(tokens)
	switch storage.InUse {
	case auth.StorageKeyring:
		value += " — keyring"
	case auth.StorageFile:
		value += " — plaintext file"
	}
	fmt.Fprintln(os.Stderr, "  "+authDim.Render(fmt.Sprintf("  %-13s", environment))+authValue.Render(value))
	if storage.InUse == auth.StorageFile {
		fmt.Fprintln(os.Stderr, "  "+authDim.Render("               "+storage.Path))
	} else if storage.PlaintextCopy {
		fmt.Fprintln(os.Stderr, "  "+authDim.Render("               + plaintext copy in "+storage.Path))
	}
	if storage.PendingKeys > 0 {
		fmt.Fprintf(os.Stderr, "  %d retired keyring entries may still hold older tokens.\n", storage.PendingKeys)
	}
}
