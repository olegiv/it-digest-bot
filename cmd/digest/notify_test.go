package main

import (
	"testing"

	"github.com/olegiv/it-digest-bot/internal/config"
)

// TestNotifySurvivesConfigErrorsElsewhere checks that the failure alert
// still goes out when another part of the config is broken: here an
// exclude value without brackets and a misspelt key, which stop every
// other command.
func TestNotifySurvivesConfigErrorsElsewhere(t *testing.T) {
	t.Setenv(config.EnvTelegramBotToken, "tg-stub")
	keepDefaultLogger(t)
	outside := guardNetwork(t)
	cfgPath, _ := writeTestConfig(t, "\n[watch]\nexclude = \"php-security\"\nexlude = [\"go\"]\n")

	if _, _, err := runCmd(t, newWatchCmd(&rootFlags{configPath: cfgPath}), "--dry-run"); err == nil {
		t.Fatal("watch accepted the broken config; the test needs one it rejects")
	}
	if _, _, err := runCmd(t, newNotifyCmd(&rootFlags{configPath: cfgPath}), "--unit", "it-digest-watch"); err != nil {
		t.Fatalf("notify: %v", err)
	}
	if n := outside.sends(); n != 1 {
		t.Errorf("Telegram sends = %d, want 1", n)
	}
	if hosts := outside.list(); len(hosts) != 0 {
		t.Errorf("requests left the machine: %v", hosts)
	}
}
