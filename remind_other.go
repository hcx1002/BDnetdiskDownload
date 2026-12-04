//go:build !windows

package main

// notifyAttention and scheduleReminder have no Windows-specific side effects
// outside Windows; the Unix build takes over through /etc/hosts instead.
func notifyAttention() {}

func (a *app) scheduleReminder(duration int64) {}
