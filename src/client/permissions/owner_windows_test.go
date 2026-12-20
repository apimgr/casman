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
		ownerGroups := "none"
		if groups, groupsErr := windows.GetCurrentProcessToken().GetTokenGroups(); groupsErr == nil && groups != nil {
			ownerGroups = ""
			for _, group := range groups.AllGroups() {
				if group.Sid != nil && group.Attributes&windows.SE_GROUP_OWNER != 0 {
					ownerGroups += " " + group.Sid.String()
				}
			}
		}
		t.Fatalf("VerifyOwner rejected a process-created file: owner SID %s, current user SID %s, token owner groups %s: %v", ownerSID, userSID, ownerGroups, err)
	}
}

func TestOwnerMatchesTokenRejectsUnrelatedOwnerSID(t *testing.T) {
	token := windows.GetCurrentProcessToken()
	tokenUser, err := token.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		t.Fatal(err)
	}
	unrelatedOwner, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	if ownerMatchesToken(unrelatedOwner, tokenUser.User.Sid, groups) {
		t.Fatal("ownerMatchesToken accepted the Everyone SID as a current token owner")
	}
}
