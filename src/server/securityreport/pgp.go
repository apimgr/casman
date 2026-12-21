package securityreport

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/apimgr/casman/src/config"
	"github.com/gofrs/flock"
)

// AcquirePGPOperationLock serializes key changes with report submissions
// across both server and maintenance CLI processes.
func AcquirePGPOperationLock(configDir string) (func() error, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, fmt.Errorf("configuration directory is required for the OpenPGP operation lock")
	}
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return nil, fmt.Errorf("create OpenPGP security directory: %w", err)
	}
	if err := os.Chmod(securityDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure OpenPGP security directory: %w", err)
	}
	lockPath := filepath.Join(securityDir, "pgp-operation.lock")
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("lock OpenPGP key operations: %w", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = lock.Unlock()
		return nil, fmt.Errorf("secure OpenPGP operation lock: %w", err)
	}
	return lock.Unlock, nil
}

func acquireKeyserverStateLock(configDir string) (func() error, error) {
	if strings.TrimSpace(configDir) == "" {
		return nil, fmt.Errorf("configuration directory is required for the keyserver state lock")
	}
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return nil, fmt.Errorf("create keyserver security directory: %w", err)
	}
	if err := os.Chmod(securityDir, 0o700); err != nil {
		return nil, fmt.Errorf("secure keyserver security directory: %w", err)
	}
	lockPath := filepath.Join(securityDir, "keyservers.state.lock")
	lock := flock.New(lockPath)
	if err := lock.Lock(); err != nil {
		return nil, fmt.Errorf("lock keyserver state: %w", err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = lock.Unlock()
		return nil, fmt.Errorf("secure keyserver state lock: %w", err)
	}
	return lock.Unlock, nil
}

type keyserverStatus struct {
	Fingerprint string `json:"fingerprint"`
	Attempts    int    `json:"attempts"`
	NextAttempt string `json:"next_attempt,omitempty"`
	PublishedAt string `json:"published_at,omitempty"`
	LastError   string `json:"last_error,omitempty"`
	Terminal    bool   `json:"terminal,omitempty"`
}

// PublicKeyMetadata returns the validated key fingerprint and primary-key
// lifecycle dates recorded in the public key's self-signature.
func PublicKeyMetadata(armored string) (string, time.Time, *time.Time, error) {
	entity, err := ParsePublicKey(armored)
	if err != nil {
		return "", time.Time{}, nil, err
	}
	createdAt := entity.PrimaryKey.CreationTime.UTC()
	var expiresAt *time.Time
	identity := entity.PrimaryIdentity()
	if identity != nil && identity.SelfSignature != nil && identity.SelfSignature.KeyLifetimeSecs != nil && *identity.SelfSignature.KeyLifetimeSecs > 0 {
		expires := createdAt.Add(time.Duration(*identity.SelfSignature.KeyLifetimeSecs) * time.Second)
		expiresAt = &expires
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
	return fingerprint, createdAt, expiresAt, nil
}

// AdoptPGPMetadataFromPublicKey initializes database metadata for an existing
// public key when startup finds no metadata row.
func AdoptPGPMetadataFromPublicKey(configDir string, reports *Store) error {
	if reports == nil {
		return fmt.Errorf("security report store is unavailable")
	}
	path := filepath.Join(configDir, "security", "pgp.pub.asc")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect project OpenPGP public key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 16384 {
		return fmt.Errorf("project OpenPGP public key is not a regular bounded file")
	}
	public, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read project OpenPGP public key: %w", err)
	}
	fingerprint, createdAt, expiresAt, err := PublicKeyMetadata(string(public))
	if err != nil {
		return fmt.Errorf("read project OpenPGP key metadata: %w", err)
	}
	if err := reports.AdoptPGPMetadata(fingerprint, createdAt, expiresAt); err != nil {
		return fmt.Errorf("adopt project OpenPGP key metadata: %w", err)
	}
	return nil
}

// ReadPublishedKeyservers returns successfully published keyserver entries in
// stable host order for the selected fingerprint.
func ReadPublishedKeyservers(configDir, fingerprint string) ([]PublishedKeyserver, error) {
	release, err := acquireKeyserverStateLock(configDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = release() }()
	path := filepath.Join(configDir, "security", "keyservers.state")
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []PublishedKeyserver{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read keyserver publish state: %w", err)
	}
	state := map[string]keyserverStatus{}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("parse keyserver publish state: %w", err)
	}
	hosts := make([]string, 0, len(state))
	for host := range state {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	entries := make([]PublishedKeyserver, 0, len(hosts))
	for _, host := range hosts {
		item := state[host]
		if item.Fingerprint != fingerprint || item.PublishedAt == "" {
			continue
		}
		publishedAt, err := time.Parse(time.RFC3339, item.PublishedAt)
		if err != nil {
			return nil, fmt.Errorf("parse published time for keyserver %s: %w", host, err)
		}
		entries = append(entries, PublishedKeyserver{Host: host, PublishedAt: publishedAt.UTC()})
	}
	return entries, nil
}

// PublishKey submits an armored key to configured VKS and HKP keyservers and
// persists retry state so transient failures survive restarts.
func PublishKey(configDir string, hosts []string, armored []byte, fingerprint string, now time.Time) error {
	return publishKey(configDir, hosts, armored, fingerprint, now, &http.Client{Timeout: 20 * time.Second})
}

// PublishKeyWithClient submits a project key through the supplied HTTP client.
func PublishKeyWithClient(configDir string, hosts []string, armored []byte, fingerprint string, now time.Time, client *http.Client) error {
	return publishKey(configDir, hosts, armored, fingerprint, now, client)
}

func publishKey(configDir string, hosts []string, armored []byte, fingerprint string, now time.Time, client *http.Client) error {
	if client == nil {
		return fmt.Errorf("keyserver HTTP client is required")
	}
	release, err := acquireKeyserverStateLock(configDir)
	if err != nil {
		return err
	}
	defer func() { _ = release() }()
	statePath := filepath.Join(configDir, "security", "keyservers.state")
	state := map[string]keyserverStatus{}
	if data, err := os.ReadFile(statePath); err == nil {
		if err := json.Unmarshal(data, &state); err != nil {
			return fmt.Errorf("parse keyserver retry state: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read keyserver retry state: %w", err)
	}
	if state == nil {
		state = make(map[string]keyserverStatus)
	}
	var failures []string
	for _, host := range hosts {
		entry := state[host]
		if entry.Fingerprint != fingerprint {
			entry = keyserverStatus{Fingerprint: fingerprint}
		}
		if entry.PublishedAt != "" || entry.Terminal || entry.Attempts >= 8 {
			state[host] = entry
			continue
		}
		if entry.NextAttempt != "" {
			next, err := time.Parse(time.RFC3339, entry.NextAttempt)
			if err == nil && now.Before(next) {
				state[host] = entry
				continue
			}
		}
		entry.NextAttempt = ""
		entry.Attempts++
		if entry.Attempts < 8 {
			delay := time.Minute * time.Duration(1<<uint(entry.Attempts-1))
			if delay > 6*time.Hour {
				delay = 6 * time.Hour
			}
			entry.NextAttempt = now.UTC().Add(delay).Format(time.RFC3339)
		}
		state[host] = entry
		if err := writeKeyserverState(statePath, state); err != nil {
			return fmt.Errorf("persist keyserver attempt: %w", err)
		}

		err := submitKey(client, host, armored, fingerprint)
		if err == nil {
			entry.PublishedAt = now.UTC().Format(time.RFC3339)
			entry.NextAttempt = ""
			entry.LastError = ""
			entry.Terminal = false
		} else {
			entry.LastError = err.Error()
			var temporary *keyserverHTTPError
			if !errors.As(err, &temporary) || !temporary.retryable {
				entry.NextAttempt = ""
				entry.Terminal = true
			}
			failures = append(failures, host+": "+err.Error())
		}
		state[host] = entry
		if err := writeKeyserverState(statePath, state); err != nil {
			return fmt.Errorf("persist keyserver result: %w", err)
		}
	}
	if len(failures) != 0 {
		return fmt.Errorf("keyserver submission failed: %s", strings.Join(failures, "; "))
	}
	return nil
}

func writeKeyserverState(statePath string, state map[string]keyserverStatus) error {
	encoded, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(statePath), 0o700); err != nil {
		return err
	}
	return writeKeyFile(statePath, append(encoded, '\n'), 0o600)
}

type keyserverHTTPError struct {
	status    int
	retryable bool
}

func (e *keyserverHTTPError) Error() string {
	return fmt.Sprintf("keyserver returned HTTP %d", e.status)
}

func submitKey(client *http.Client, host string, armored []byte, fingerprint string) error {
	var endpoint string
	var request *http.Request
	var err error
	if host == "keys.openpgp.org" {
		endpoint = "https://keys.openpgp.org/vks/v1/upload"
		payload, _ := json.Marshal(map[string]string{"keytext": string(armored)})
		request, err = http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(payload))
		if err == nil {
			request.Header.Set("Content-Type", "application/json")
		}
	} else {
		endpoint = "https://" + host + "/pks/add"
		request, err = http.NewRequest(http.MethodPost, endpoint, strings.NewReader(url.Values{"keytext": {string(armored)}}.Encode()))
		if err == nil {
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	if err != nil {
		return err
	}
	response, err := client.Do(request)
	if err != nil {
		return &keyserverHTTPError{retryable: true}
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return &keyserverHTTPError{status: response.StatusCode, retryable: response.StatusCode == http.StatusTooManyRequests || response.StatusCode >= 500}
	}
	if host == "keys.openpgp.org" {
		var result struct {
			Fingerprint string `json:"key_fpr"`
			Status      string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&result); err != nil || !strings.EqualFold(result.Fingerprint, fingerprint) || result.Status == "" {
			return fmt.Errorf("keyserver returned an invalid confirmation")
		}
	}
	return nil
}

// GenerateKeypair creates the project's two-year Ed25519/Curve25519 keypair,
// stores only encrypted private material, and returns its public key/fingerprint.
func GenerateKeypair(configDir, name, email string, installationSecret []byte) (string, string, error) {
	if len(installationSecret) != 32 || strings.TrimSpace(name) == "" || strings.TrimSpace(email) == "" {
		return "", "", fmt.Errorf("project identity and installation secret are required")
	}
	keyConfig := &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, Curve: packet.Curve25519, KeyLifetimeSecs: uint32((2 * 365 * 24 * time.Hour).Seconds()), DefaultCipher: packet.CipherAES256}
	entity, err := openpgp.NewEntity(name, "", email, keyConfig)
	if err != nil {
		return "", "", fmt.Errorf("generate project OpenPGP keypair: %w", err)
	}
	for index := range entity.Subkeys {
		subkey := &entity.Subkeys[index]
		subkey.Sig.KeyLifetimeSecs = &keyConfig.KeyLifetimeSecs
		if err := subkey.Sig.SignKey(subkey.PublicKey, entity.PrivateKey, keyConfig); err != nil {
			return "", "", fmt.Errorf("set project OpenPGP subkey lifetime: %w", err)
		}
	}
	public, err := serializeEntity(entity, false, keyConfig)
	if err != nil {
		return "", "", err
	}
	private, err := serializeEntity(entity, true, keyConfig)
	if err != nil {
		return "", "", err
	}
	encrypted, err := EncryptPrivateKey(installationSecret, []byte(private))
	if err != nil {
		return "", "", err
	}
	dir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", fmt.Errorf("create security key directory: %w", err)
	}
	publicPath := filepath.Join(dir, "pgp.pub.asc")
	privatePath := filepath.Join(dir, "pgp.priv.asc.enc")
	if err := writeKeyFile(publicPath, []byte(public), 0o644); err != nil {
		return "", "", err
	}
	if err := writeKeyFile(privatePath, encrypted, 0o600); err != nil {
		return "", "", errors.Join(err, removePGPKeypairFiles(publicPath, privatePath))
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
	return public, fingerprint, nil
}

// StageKeypair creates a new pair in encrypted staging files beside the active key.
func StageKeypair(configDir, name, email string, installationSecret []byte) (string, string, error) {
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return "", "", err
	}
	tempBase := filepath.Join(os.TempDir(), config.ProjectOrg)
	if err := os.MkdirAll(tempBase, 0o700); err != nil {
		return "", "", err
	}
	tempDir, err := os.MkdirTemp(tempBase, config.ProjectName+"-")
	if err != nil {
		return "", "", err
	}
	_ = os.Chmod(tempDir, 0o700)
	defer func() { _ = os.RemoveAll(tempDir) }()
	public, fingerprint, err := GenerateKeypair(tempDir, name, email, installationSecret)
	if err != nil {
		return "", "", err
	}
	private, err := os.ReadFile(filepath.Join(tempDir, "security", "pgp.priv.asc.enc"))
	if err != nil {
		return "", "", err
	}
	if err := writeKeyFile(filepath.Join(securityDir, "pgp.pub.asc.new"), []byte(public), 0o644); err != nil {
		return "", "", err
	}
	if err := writeKeyFile(filepath.Join(securityDir, "pgp.priv.asc.enc.new"), private, 0o600); err != nil {
		_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
		return "", "", err
	}
	return public, fingerprint, nil
}

// RecoverPGPRotation completes or discards staged key files using the database commit marker.
func RecoverPGPRotation(configDir string, reports *Store) error {
	securityDir := filepath.Join(configDir, "security")
	stagedPublic := filepath.Join(securityDir, "pgp.pub.asc.new")
	stagedPrivate := filepath.Join(securityDir, "pgp.priv.asc.enc.new")
	activePublic := filepath.Join(securityDir, "pgp.pub.asc")
	stagedSignature := activePublic + ".sig.new"
	public, err := os.ReadFile(stagedPublic)
	publicWasInstalled := false
	if errors.Is(err, os.ErrNotExist) {
		if _, privateErr := os.Stat(stagedPrivate); privateErr == nil {
			return fmt.Errorf("staged OpenPGP private key exists without its staged public key")
		} else if !errors.Is(privateErr, os.ErrNotExist) {
			return fmt.Errorf("inspect staged OpenPGP private key: %w", privateErr)
		}
		if _, signatureErr := os.Stat(stagedSignature); errors.Is(signatureErr, os.ErrNotExist) {
			return nil
		} else if signatureErr != nil {
			return fmt.Errorf("inspect staged OpenPGP signature: %w", signatureErr)
		}
		public, err = os.ReadFile(activePublic)
		publicWasInstalled = true
	}
	if err != nil {
		return fmt.Errorf("read OpenPGP public key during rotation recovery: %w", err)
	}
	entity, err := ParsePublicKey(string(public))
	if err != nil {
		return err
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
	committed, err := reports.PGPFingerprint()
	if err != nil {
		return err
	}
	if committed != fingerprint {
		if publicWasInstalled {
			return fmt.Errorf("installed OpenPGP public key fingerprint does not match the database commit marker")
		}
		for _, path := range []string{stagedPublic, stagedPrivate, stagedPublic + ".sig.new"} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("discard uncommitted OpenPGP rotation file %q: %w", path, err)
			}
		}
		return nil
	}
	return installStagedPair(securityDir)
}

// RecoverInstallationSecretRotation installs the staged private-key ciphertext
// only when the database's active installation secret can authenticate it.
func RecoverInstallationSecretRotation(configDir string, installationSecret []byte) error {
	securityDir := filepath.Join(configDir, "security")
	staged := filepath.Join(securityDir, "pgp.priv.asc.enc.rotation.new")
	data, err := os.ReadFile(staged)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := DecryptPrivateKey(installationSecret, data); err != nil {
		if removeErr := os.Remove(staged); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return removeErr
		}
		return nil
	}
	active := filepath.Join(securityDir, "pgp.priv.asc.enc")
	if err := os.Rename(staged, active); err != nil {
		return err
	}
	return nil
}

func installStagedPair(securityDir string) error {
	activePrivate := filepath.Join(securityDir, "pgp.priv.asc.enc")
	retiredPrivate := filepath.Join(securityDir, "pgp.priv.old.asc.enc")
	stagedPrivate := activePrivate + ".new"
	activePublic := filepath.Join(securityDir, "pgp.pub.asc")
	stagedPublic := activePublic + ".new"
	stagedSignature := activePublic + ".sig.new"
	if _, err := os.Stat(stagedPrivate); err == nil {
		if _, err := os.Stat(activePrivate); err == nil {
			_ = os.Remove(retiredPrivate)
			if err := os.Rename(activePrivate, retiredPrivate); err != nil {
				return err
			}
			now := time.Now()
			_ = os.Chtimes(retiredPrivate, now, now)
		}
		if err := os.Rename(stagedPrivate, activePrivate); err != nil {
			return err
		}
	}
	if _, err := os.Stat(stagedPublic); err == nil {
		if err := os.Rename(stagedPublic, activePublic); err != nil {
			return err
		}
	}
	if _, err := os.Stat(stagedSignature); err == nil {
		if err := os.Rename(stagedSignature, activePublic+".sig"); err != nil {
			return err
		}
	}
	return nil
}

// CleanupRetiredPrivateKey removes the prior encrypted key after its 30-day grace period.
func CleanupRetiredPrivateKey(configDir string, now time.Time) error {
	path := filepath.Join(configDir, "security", "pgp.priv.old.asc.enc")
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if now.Sub(info.ModTime()) < 30*24*time.Hour {
		return nil
	}
	return os.Remove(path)
}

// ImportPrivateKey validates an armored private key, encrypts it, and installs its public counterpart.
func ImportPrivateKey(configDir, armored string, installationSecret []byte) (string, string, string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return "", "", "", fmt.Errorf("invalid armored OpenPGP private key")
	}
	entity := entities[0]
	if _, ok := entity.EncryptionKey(time.Now()); !ok {
		return "", "", "", fmt.Errorf("imported OpenPGP key has no valid encryption subkey")
	}
	var identity string
	for name := range entity.Identities {
		identity = name
		break
	}
	var public bytes.Buffer
	if err := entity.Serialize(&public); err != nil {
		return "", "", "", fmt.Errorf("serialize imported public key: %w", err)
	}
	publicArmored, err := armorBytes(openpgp.PublicKeyType, public.Bytes())
	if err != nil {
		return "", "", "", err
	}
	var privateBinary bytes.Buffer
	if err := entity.SerializePrivate(&privateBinary, nil); err != nil {
		return "", "", "", fmt.Errorf("serialize imported private key: %w", err)
	}
	private, err := armorBytes(openpgp.PrivateKeyType, privateBinary.Bytes())
	if err != nil {
		return "", "", "", err
	}
	encrypted, err := EncryptPrivateKey(installationSecret, []byte(private))
	if err != nil {
		return "", "", "", err
	}
	dir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", fmt.Errorf("create security key directory: %w", err)
	}
	publicPath := filepath.Join(dir, "pgp.pub.asc")
	privatePath := filepath.Join(dir, "pgp.priv.asc.enc")
	if err := writeKeyFile(publicPath, []byte(publicArmored), 0o644); err != nil {
		return "", "", "", err
	}
	if err := writeKeyFile(privatePath, encrypted, 0o600); err != nil {
		return "", "", "", errors.Join(err, removePGPKeypairFiles(publicPath, privatePath))
	}
	fingerprint := strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:]))
	return publicArmored, identity, fingerprint, nil
}

// StageImportedPrivateKey validates and encrypts an imported pair into rotation staging files.
func StageImportedPrivateKey(configDir, armored string, installationSecret []byte) (string, string, string, error) {
	tempBase := filepath.Join(os.TempDir(), config.ProjectOrg)
	if err := os.MkdirAll(tempBase, 0o700); err != nil {
		return "", "", "", err
	}
	tempDir, err := os.MkdirTemp(tempBase, config.ProjectName+"-")
	if err != nil {
		return "", "", "", err
	}
	_ = os.Chmod(tempDir, 0o700)
	defer func() { _ = os.RemoveAll(tempDir) }()
	public, identity, fingerprint, err := ImportPrivateKey(tempDir, armored, installationSecret)
	if err != nil {
		return "", "", "", err
	}
	private, err := os.ReadFile(filepath.Join(tempDir, "security", "pgp.priv.asc.enc"))
	if err != nil {
		return "", "", "", err
	}
	securityDir := filepath.Join(configDir, "security")
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return "", "", "", err
	}
	if err := writeKeyFile(filepath.Join(securityDir, "pgp.pub.asc.new"), []byte(public), 0o644); err != nil {
		return "", "", "", err
	}
	if err := writeKeyFile(filepath.Join(securityDir, "pgp.priv.asc.enc.new"), private, 0o600); err != nil {
		_ = os.Remove(filepath.Join(securityDir, "pgp.pub.asc.new"))
		return "", "", "", err
	}
	return public, identity, fingerprint, nil
}

// PrivateKeyIdentity returns the first user ID in stable order for one armored private key.
func PrivateKeyIdentity(armored string) (string, error) {
	identities, err := PrivateKeyIdentities(armored)
	if err != nil {
		return "", err
	}
	return identities[0], nil
}

// PrivateKeyIdentities returns all user IDs of one armored private key in a stable order.
func PrivateKeyIdentities(armored string) ([]string, error) {
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return nil, fmt.Errorf("invalid armored OpenPGP private key")
	}
	if _, ok := entities[0].EncryptionKey(time.Now()); !ok {
		return nil, fmt.Errorf("OpenPGP private key has no valid encryption subkey")
	}
	identities := sortedOpenPGPIdentities(entities[0].Identities)
	if len(identities) == 0 {
		return nil, fmt.Errorf("OpenPGP private key has no user identity")
	}
	return identities, nil
}

func sortedOpenPGPIdentities(identities map[string]*openpgp.Identity) []string {
	names := make([]string, 0, len(identities))
	for identity := range identities {
		names = append(names, identity)
	}
	sort.Strings(names)
	return names
}

func armorBytes(keyType string, value []byte) (string, error) {
	var result bytes.Buffer
	writer, err := armor.Encode(&result, keyType, nil)
	if err != nil {
		return "", err
	}
	if _, err := writer.Write(value); err != nil {
		_ = writer.Close()
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return result.String(), nil
}

// EncryptPrivateKey encrypts armored private material with a key derived from the installation secret.
func EncryptPrivateKey(installationSecret, plaintext []byte) ([]byte, error) {
	if len(installationSecret) != 32 {
		return nil, fmt.Errorf("installation secret must be 32 bytes")
	}
	key := derivePrivateKeyKey(installationSecret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return append(nonce, aead.Seal(nil, nonce, plaintext, []byte("casman-pgp-private-v1"))...), nil
}

// DecryptPrivateKey decrypts key material previously encrypted by EncryptPrivateKey.
func DecryptPrivateKey(installationSecret, ciphertext []byte) ([]byte, error) {
	if len(installationSecret) != 32 {
		return nil, fmt.Errorf("installation secret must be 32 bytes")
	}
	key := derivePrivateKeyKey(installationSecret)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < aead.NonceSize()+aead.Overhead() {
		return nil, fmt.Errorf("encrypted OpenPGP private key is truncated")
	}
	return aead.Open(nil, ciphertext[:aead.NonceSize()], ciphertext[aead.NonceSize():], []byte("casman-pgp-private-v1"))
}

func derivePrivateKeyKey(secret []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte("casman-pgp-private-key-v1"))
	return mac.Sum(nil)
}

func serializeEntity(entity *openpgp.Entity, private bool, config *packet.Config) (string, error) {
	var binaryKey bytes.Buffer
	if private {
		if err := entity.SerializePrivate(&binaryKey, config); err != nil {
			return "", fmt.Errorf("serialize project private key: %w", err)
		}
	} else if err := entity.Serialize(&binaryKey); err != nil {
		return "", fmt.Errorf("serialize project public key: %w", err)
	}
	keyType := openpgp.PublicKeyType
	if private {
		keyType = openpgp.PrivateKeyType
	}
	var result bytes.Buffer
	writer, err := armor.Encode(&result, keyType, nil)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(writer, &binaryKey); err != nil {
		_ = writer.Close()
		return "", err
	}
	if err := writer.Close(); err != nil {
		return "", err
	}
	return result.String(), nil
}

func writeKeyFile(path string, value []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".pgp-key-*.tmp")
	if err != nil {
		return fmt.Errorf("create staged key file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(value); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("install OpenPGP key file: %w", err)
	}
	return nil
}

func removePGPKeypairFiles(publicPath, privatePath string) error {
	var cleanupErrors []error
	for _, path := range []string{publicPath, privatePath} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			cleanupErrors = append(cleanupErrors, fmt.Errorf("remove incomplete OpenPGP key file: %w", err))
		}
	}
	return errors.Join(cleanupErrors...)
}

// ParsePublicKey validates one armored OpenPGP public key for encryption.
func ParsePublicKey(armored string) (*openpgp.Entity, error) {
	if len(armored) == 0 || len(armored) > 16384 {
		return nil, fmt.Errorf("OpenPGP public key size is invalid")
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("invalid OpenPGP public key")
	}
	if _, ok := entities[0].EncryptionKey(time.Now()); !ok {
		return nil, fmt.Errorf("OpenPGP key has no valid encryption key")
	}
	return entities[0], nil
}

// PublicKeyFingerprint validates an armored key and returns its uppercase v4 fingerprint.
func PublicKeyFingerprint(armored string) (string, error) {
	entity, err := ParsePublicKey(armored)
	if err != nil {
		return "", err
	}
	return strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint[:])), nil
}

// PublicKeyBinary returns the unarmored transferable public key for WKD.
func PublicKeyBinary(armored string) ([]byte, error) {
	if len(armored) == 0 || len(armored) > 16384 {
		return nil, fmt.Errorf("OpenPGP public key size is invalid")
	}
	entities, err := openpgp.ReadArmoredKeyRing(strings.NewReader(armored))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("invalid OpenPGP public key")
	}
	var public bytes.Buffer
	if err := entities[0].Serialize(&public); err != nil {
		return nil, fmt.Errorf("serialize OpenPGP public key for WKD: %w", err)
	}
	return public.Bytes(), nil
}

// SamePublicKey checks the complete public entity, including subkeys, so a
// stable primary fingerprint cannot hide a changed encryption key.
func SamePublicKey(first, second string) (bool, error) {
	left, err := ParsePublicKey(first)
	if err != nil {
		return false, err
	}
	right, err := ParsePublicKey(second)
	if err != nil {
		return false, err
	}
	var leftBytes, rightBytes bytes.Buffer
	if err := left.Serialize(&leftBytes); err != nil {
		return false, err
	}
	if err := right.Serialize(&rightBytes); err != nil {
		return false, err
	}
	return bytes.Equal(leftBytes.Bytes(), rightBytes.Bytes()), nil
}

// EncryptArmored encrypts bytes to a single parsed OpenPGP public key.
func EncryptArmored(key *openpgp.Entity, plaintext []byte) ([]byte, error) {
	if key == nil {
		return nil, fmt.Errorf("OpenPGP public key is required")
	}
	var ciphertext bytes.Buffer
	writer, err := openpgp.Encrypt(&ciphertext, []*openpgp.Entity{key}, nil, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenPGP encryption: %w", err)
	}
	if _, err := writer.Write(plaintext); err != nil {
		_ = writer.Close()
		return nil, fmt.Errorf("encrypt OpenPGP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish OpenPGP message: %w", err)
	}
	var armored bytes.Buffer
	block, err := armor.Encode(&armored, openpgp.MessageType, nil)
	if err != nil {
		return nil, fmt.Errorf("initialize OpenPGP armor: %w", err)
	}
	if _, err := io.Copy(block, &ciphertext); err != nil {
		_ = block.Close()
		return nil, fmt.Errorf("armor OpenPGP message: %w", err)
	}
	if err := block.Close(); err != nil {
		return nil, fmt.Errorf("finish OpenPGP armor: %w", err)
	}
	return armored.Bytes(), nil
}

// DecryptArmored decrypts one armored OpenPGP message with an armored private key.
func DecryptArmored(privateKey, ciphertext []byte) ([]byte, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateKey))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("invalid armored OpenPGP private key")
	}
	block, err := armor.Decode(bytes.NewReader(ciphertext))
	if err != nil || block.Type != openpgp.MessageType {
		return nil, fmt.Errorf("invalid armored OpenPGP message")
	}
	message, err := openpgp.ReadMessage(block.Body, entities, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt OpenPGP message: %w", err)
	}
	plaintext, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("read OpenPGP plaintext: %w", err)
	}
	return plaintext, nil
}

// SignRotatedPublicKey returns an armored detached signature from the retiring key.
func SignRotatedPublicKey(oldPrivate, newPublic []byte) ([]byte, error) {
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPrivate))
	if err != nil || len(entities) != 1 || entities[0].PrivateKey == nil {
		return nil, fmt.Errorf("invalid retiring OpenPGP private key")
	}
	var signature bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&signature, entities[0], bytes.NewReader(newPublic), nil); err != nil {
		return nil, fmt.Errorf("sign rotated OpenPGP public key: %w", err)
	}
	return signature.Bytes(), nil
}

// StageKeySignature stores a detached rotation signature for crash recovery.
func StageKeySignature(configDir string, signature []byte) error {
	return writeKeyFile(filepath.Join(configDir, "security", "pgp.pub.asc.sig.new"), signature, 0o644)
}
