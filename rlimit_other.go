//go:build !unix

package glamour

func checkFileLimit(int) error { return nil }
