//go:build !darwin && !windows

package i18n

// SystemLocale reports no operating-system locale on this platform: the
// environment variables (LC_ALL, LC_MESSAGES, LANG) are the only source, and
// without them the language is English.
func SystemLocale() string { return "" }
