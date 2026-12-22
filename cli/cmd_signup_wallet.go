// The wallet of the agent `ur signup --agent` signs up (cmd_signup.go), in <state>/agent. Its key is the only
// credential of the network it creates, which a purchase may have paid for, so it is stored before the network is
// asked for and no later failure removes it: the next run finds it here and goes on with it.

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// The agent's files under <state>/agent.
const (
	urAgentDirectoryName = "agent"
	urAgentWalletName    = "wallet.json"
	urAgentKeyName       = "key"
	urAgentLockName      = "signup.lock"
)

// The blockchain of an agent's wallet, as the api names it.
const urAgentBlockchain = "solana"

// What wallet.json holds.
type urAgentWallet struct {
	Blockchain    string `json:"blockchain"`
	WalletAddress string `json:"wallet_address"`
	// the ed25519 private key, base64
	SecretKey string `json:"secret_key"`
}

// The key wallet.json carries, checked against the address it names.
func (self *urAgentWallet) key() (ed25519.PrivateKey, error) {
	secret, err := base64.StdEncoding.DecodeString(self.SecretKey)
	if err != nil || len(secret) != ed25519.PrivateKeySize {
		return nil, errors.New("the agent's wallet key does not decode")
	}
	key := ed25519.PrivateKey(secret)
	if !ed25519.NewKeyFromSeed(key.Seed()).Equal(key) || urAgentAddress(key) != self.WalletAddress {
		return nil, fmt.Errorf("the agent's wallet key is not wallet %s's", self.WalletAddress)
	}
	return key, nil
}

// A wallet key's address.
func urAgentAddress(key ed25519.PrivateKey) string {
	return urBase58(key.Public().(ed25519.PublicKey))
}

// The agent's files of the instance whose state is in stateDirectory.
func urAgentFiles(stateDirectory string) *osKeyStoreDirectory {
	return &osKeyStoreDirectory{directory: filepath.Join(stateDirectory, urAgentDirectoryName)}
}

// The instance's agent wallet, nil where there is none. It creates nothing.
func readUrAgentWallet(files *osKeyStoreDirectory) (*urAgentWallet, error) {
	path := filepath.Join(files.directory, urAgentWalletName)
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	content, err := files.read(urAgentWalletName)
	if err != nil {
		return nil, fmt.Errorf("the agent's wallet in %s cannot be read: %w", path, err)
	}
	wallet := &urAgentWallet{}
	if err := json.Unmarshal(content, wallet); err != nil || wallet.WalletAddress == "" {
		return nil, fmt.Errorf("the agent's wallet in %s does not decode", path)
	}
	return wallet, nil
}

// The key the instance's agent signs up with, on disk once this returns: the stored one, stored true, where an earlier
// run left it, else a new one.
func urAgentWalletKey(files *osKeyStoreDirectory) (key ed25519.PrivateKey, stored bool, err error) {
	wallet, err := readUrAgentWallet(files)
	if err != nil {
		return nil, false, err
	}
	if wallet != nil {
		key, err := wallet.key()
		return key, true, err
	}
	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	content, err := json.Marshal(&urAgentWallet{
		Blockchain:    urAgentBlockchain,
		WalletAddress: urAgentAddress(key),
		SecretKey:     base64.StdEncoding.EncodeToString(key),
	})
	if err != nil {
		return nil, false, err
	}
	if err := files.write(urAgentWalletName, content); err != nil {
		return nil, false, fmt.Errorf("the agent's wallet key was not stored, and nothing was signed up: %w", err)
	}
	return key, false, nil
}

// Holds the instance's agent files for one sign-up until the returned release, so two at once cannot each make a
// wallet and a network. The lock's file stays, since removing it would let a third in beside a waiting second.
func lockUrAgent(files *osKeyStoreDirectory) (func(), error) {
	if err := files.prepare(); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(files.directory, urAgentLockName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	locked, err := urUpdateLockFile(file, false)
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("the sign-up lock in %s cannot be taken: %w", files.directory, err)
	}
	if !locked {
		file.Close()
		return nil, errors.New("another ur signup of this instance is running")
	}
	return func() { file.Close() }, nil
}
