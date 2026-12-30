//go:build !linux

package init

// MustInstall is unavailable on platforms without netfilter/nftables.
func MustInstall(Config) {
}
