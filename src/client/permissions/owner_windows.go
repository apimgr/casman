//go:build windows

package permissions

import (
	"errors"
	"os"
	"unsafe"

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
	tokenOwner, err := currentTokenOwner(token)
	if err != nil {
		return err
	}
	if owner == nil || tokenUser == nil || tokenUser.User.Sid == nil || tokenOwner == nil ||
		(!owner.Equals(tokenUser.User.Sid) && !owner.Equals(tokenOwner)) {
		return errors.New("not owned by the current Windows user")
	}
	return nil
}

func currentTokenOwner(token windows.Token) (*windows.SID, error) {
	var size uint32
	if err := windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &size); err != windows.ERROR_INSUFFICIENT_BUFFER {
		return nil, err
	}
	buffer := make([]byte, size)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, &buffer[0], size, &size); err != nil {
		return nil, err
	}
	owner := *(**windows.SID)(unsafe.Pointer(&buffer[0]))
	if owner == nil {
		return nil, errors.New("current Windows token has no owner SID")
	}
	return owner, nil
}
