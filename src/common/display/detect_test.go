package display

import "testing"

func TestDetectDisplayEnvRecognizesSSHConnection(t *testing.T) {
	t.Setenv("SSH_CLIENT", "")
	t.Setenv("SSH_TTY", "")
	t.Setenv("SSH_CONNECTION", "192.0.2.1 22 192.0.2.2 40000")

	if env := DetectDisplayEnv(); !env.IsSSH {
		t.Fatal("SSH_CONNECTION did not mark the environment as SSH")
	}
}
