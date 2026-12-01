package auth

// CredentialLabel returns the user-facing label for today's environment keys.
func CredentialLabel(environment string) string {
	return environment + " credentials"
}
