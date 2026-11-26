package registry

import "strconv"

func u64str(v uint64) string { return strconv.FormatUint(v, 10) }

func parseU64(s string) uint64 {
	v, _ := strconv.ParseUint(s, 10, 64)
	return v
}
