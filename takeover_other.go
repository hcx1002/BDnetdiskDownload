//go:build !windows

package main

import "fuck_baidunetdisk/internal/opstate"

// restoreSystemProxyRecord is a no-op outside Windows: the Unix implementation
// takes over through /etc/hosts instead of the system proxy registry.
func restoreSystemProxyRecord(rec *opstate.SystemProxy) error { return nil }
