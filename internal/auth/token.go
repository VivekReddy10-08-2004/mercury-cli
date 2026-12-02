package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/urfave/cli/v3"
)

// getTokenRefreshTimeout bounds GetToken's silent refresh attempt. doTokenRequest
// imposes a tighter per-request cap; this value just prevents wedged retries
// from holding up the calling command.
const getTokenRefreshTimeout = 15 * time.Second

var stderr io.Writer = os.Stderr

// GetToken returns a valid OAuth access token for the given environment.
// Returns ("", nil) if no credentials are stored (no-op — the API will return 401).
// Automatically refreshes expired tokens when a refresh token is available.
func GetToken(environment string) (accessToken string, err error) {
	tokens, _, err := LoadToken(environment)
	if err != nil {
		return "", fmt.Errorf("loading credentials: %w", err)
	}
	if tokens == nil {
		return "", nil
	}

	if !tokens.IsExpired() {
		return tokens.AccessToken, nil
	}

	config, err := OAuthConfigFor(environment)
	if err != nil {
		return "", err
	}

	unlock, err := acquireRefreshLock(environment)
	if err != nil {
		latest, _, loadErr := LoadToken(environment)
		if loadErr == nil && latest != nil && !latest.IsExpired() {
			return latest.AccessToken, nil
		}
		return "", fmt.Errorf("waiting to refresh credentials: %w", err)
	}
	defer func() { err = errors.Join(err, unlock()) }()

	tokens, _, err = LoadToken(environment)
	if err != nil {
		return "", fmt.Errorf("reloading credentials: %w", err)
	}
	if tokens == nil {
		return "", nil
	}
	if !tokens.IsExpired() {
		return tokens.AccessToken, nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), getTokenRefreshTimeout)
	defer cancel()
	return refreshLocked(ctx, environment, config, tokens)
}

func refreshLocked(ctx context.Context, key string, config *OAuthConfig, current *TokenSet) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		if current == nil {
			return "", nil
		}
		if !current.IsExpired() {
			return current.AccessToken, nil
		}
		if current.RefreshToken == "" {
			stored, cleared, err := clearIfUnchanged(key, current, false)
			if err != nil {
				return "", fmt.Errorf("clearing expired credentials: %w", err)
			}
			if !cleared && stored != nil && stored.RefreshToken != "" {
				current = stored
				continue
			}
			return "", fmt.Errorf("session expired; run 'mercury login' to re-authenticate")
		}

		usedRefreshToken := current.RefreshToken
		refreshed, err := RefreshToken(ctx, config, usedRefreshToken)
		if err != nil {
			var oauthErr *OAuthError
			if errors.As(err, &oauthErr) && oauthErr.Code == "invalid_grant" && oauthErr.HTTPStatus < 500 {
				stored, cleared, clearErr := clearIfUnchanged(key, current, true)
				if clearErr != nil {
					return "", fmt.Errorf("clearing rejected credentials: %w", clearErr)
				}
				if cleared {
					return "", fmt.Errorf("session expired; run 'mercury login' to re-authenticate")
				}
				current = stored
				continue
			}
			return "", classifyRefreshError(err)
		}

		stored, saved, result, saveErr, err := saveIfUnchanged(key, usedRefreshToken, refreshed)
		if err != nil {
			printRefreshSaveWarning(key, SaveResult{}, err)
			return refreshed.AccessToken, nil
		}
		if saved {
			printRefreshSaveWarning(key, result, saveErr)
			return refreshed.AccessToken, nil
		}
		current = stored
	}

	if current != nil && !current.IsExpired() {
		return current.AccessToken, nil
	}
	return "", fmt.Errorf("credentials changed repeatedly during refresh; saved credentials were kept")
}

func saveIfUnchanged(key, usedRefreshToken string, refreshed *TokenSet) (stored *TokenSet, saved bool, result SaveResult, saveErr, err error) {
	err = WithStore(func(tx *StoreTx) error {
		var loadErr error
		stored, _, loadErr = tx.LoadToken(key)
		if loadErr != nil {
			return fmt.Errorf("reloading credentials before save: %w", loadErr)
		}
		if stored == nil || stored.RefreshToken != usedRefreshToken {
			return nil
		}
		saved = true
		result, saveErr = tx.SaveToken(key, refreshed, SaveOptions{})
		return nil
	})
	return
}

func clearIfUnchanged(key string, used *TokenSet, compareRefreshOnly bool) (stored *TokenSet, cleared bool, err error) {
	err = WithStore(func(tx *StoreTx) error {
		var loadErr error
		stored, _, loadErr = tx.LoadToken(key)
		if loadErr != nil {
			return fmt.Errorf("reloading credentials before clear: %w", loadErr)
		}
		unchanged := stored != nil && stored.RefreshToken == used.RefreshToken
		if !compareRefreshOnly {
			unchanged = unchanged && stored.AccessToken == used.AccessToken
		}
		if !unchanged {
			return nil
		}
		cleared = true
		_, err := tx.ClearToken(key)
		return err
	})
	return
}

func classifyRefreshError(err error) error {
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) && oauthErr.HTTPStatus < 500 {
		switch oauthErr.Code {
		case "invalid_client", "unauthorized_client", "invalid_scope", "unsupported_grant_type":
			return fmt.Errorf("OAuth client configuration was rejected (%s); run 'mercury upgrade' and contact Mercury support if it continues", oauthErr.Code)
		}
	}
	return fmt.Errorf("could not refresh session; saved credentials were kept: %w", err)
}

func printRefreshSaveWarning(key string, result SaveResult, saveErr error) {
	if saveErr != nil {
		fmt.Fprintf(stderr, "Warning: could not save refreshed credentials: %v\n", saveErr)
	} else if result.FellBack {
		fmt.Fprintf(stderr, "Warning: keyring unavailable; saved %s in plaintext to %s.\n", CredentialLabel(key), result.FallbackPath)
	} else if result.PlaintextRemains {
		fmt.Fprintf(stderr, "Warning: saved %s to the keyring, but an older plaintext copy remains in %s.\n", CredentialLabel(key), result.FallbackPath)
	}
}

// ResolveEnvironment determines the target environment from the CLI command flags.
// Defaults to "production" if not specified.
func ResolveEnvironment(cmd *cli.Command) string {
	if env := cmd.String("environment"); env != "" {
		return env
	}
	return "production"
}
