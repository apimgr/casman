//go:build windows

package permissions

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestVerifyOwnerAcceptsProcessCreatedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "owner-check.txt")
	if err := os.WriteFile(path, []byte("owner check\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyOwner(path); err != nil {
		ownerSID := "unavailable"
		if descriptor, descriptorErr := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION); descriptorErr == nil {
			if owner, _, ownerErr := descriptor.Owner(); ownerErr == nil && owner != nil {
				ownerSID = owner.String()
			}
		}
		userSID := "unavailable"
		if tokenUser, tokenErr := windows.GetCurrentProcessToken().GetTokenUser(); tokenErr == nil && tokenUser != nil && tokenUser.User.Sid != nil {
			userSID = tokenUser.User.Sid.String()
		}
		tokenOwnerSID := "unavailable"
		if tokenOwner, tokenErr := currentTokenOwner(windows.GetCurrentProcessToken()); tokenErr == nil && tokenOwner != nil {
			tokenOwnerSID = tokenOwner.String()
		}
		t.Fatalf("VerifyOwner rejected a process-created file: owner SID %s, current user SID %s, token owner SID %s: %v", ownerSID, userSID, tokenOwnerSID, err)
	}
}
