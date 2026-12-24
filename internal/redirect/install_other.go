//go:build !linux

package redirect

// Install is a no-op failure on platforms without the Linux netfilter
// datapath: transparent redirect rules cannot be installed there.
func Install(Config) error {
	return ErrUnsupported
}
