//go:build windows

package permissions

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

func VerifyOwner(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	descriptor, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	token := windows.GetCurrentProcessToken()
	tokenUser, err := token.GetTokenUser()
	if err != nil {
		return err
	}
	groups, err := token.GetTokenGroups()
	if err != nil {
		return err
	}
	if owner == nil || tokenUser == nil || tokenUser.User.Sid == nil || !ownerMatchesToken(owner, tokenUser.User.Sid, groups) {
		return errors.New("not owned by the current Windows user")
	}
	return nil
}

func ownerMatchesToken(owner, user *windows.SID, groups *windows.Tokengroups) bool {
	if owner.Equals(user) {
		return true
	}
	if groups == nil {
		return false
	}
	for _, group := range groups.AllGroups() {
		if group.Sid != nil && group.Sid.Equals(owner) &&
			group.Attributes&windows.SE_GROUP_ENABLED != 0 && group.Attributes&windows.SE_GROUP_OWNER != 0 {
			return true
		}
	}
	return false
}
