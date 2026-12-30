// The wallet of the agent `ur signup --agent` signs up (cmd_signup.go), in <state>/agent. Its key is all that opens the
// network it creates, which a purchase may have paid for, so it is stored before the network is asked for and no later
// failure removes it: the next run finds it here and goes on with it. The double key the api asks for beside the
// wallet's signature comes from this key's seed at each use, so it is stored nowhere and an exported wallet carries it.
//
// The key is kept in the host's own key store (DESIGN-MCP.md §51.5) and wallet.json names the item. Only a host that
// has no key store, a headless Linux or a container, keeps it in wallet.json, mode 0600. A key store that is locked or
// refuses is an error and never a reason to write the key to a file.

package cli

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

	"github.com/urnetwork/sidecar"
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

// An agent wallet's item in the key store: this, then its address.
const urAgentWalletItemPrefix = "urnetwork-sidecar-v1/agent-wallet/"

// What wallet.json holds.
type urAgentWallet struct {
	Blockchain    string `json:"blockchain"`
	WalletAddress string `json:"wallet_address"`
	// the key store's item with the ed25519 private key
	KeyStoreItem string `json:"key_store_item,omitempty"`
	// where the host has no key store, the ed25519 private key itself, base64
	SecretKey string `json:"secret_key,omitempty"`
}

// The wallet's key, from store or from wallet.json, checked against the address it names.
func (self *urAgentWallet) key(store sidecar.SidecarKeyStore) (ed25519.PrivateKey, error) {
	secret, err := base64.StdEncoding.DecodeString(self.SecretKey)
	if self.KeyStoreItem != "" {
		if store == nil {
			return nil, fmt.Errorf("the key of the agent's wallet %s is in the system's key store, and none answers here", self.WalletAddress)
		}
		var status sidecar.SidecarKeyStoreStatus
		secret, status = store.GetSecret(self.KeyStoreItem)
		if status == sidecar.SidecarKeyStoreAbsent {
			return nil, fmt.Errorf("the key of the agent's wallet %s is no longer in the system's key store, so its network cannot be signed in to; use another instance with UR_INSTANCE", self.WalletAddress)
		}
		if status != sidecar.SidecarKeyStorePresent {
			return nil, fmt.Errorf("the key of the agent's wallet %s was not read: %s", self.WalletAddress, urKeyStoreRefusal(status))
		}
	}
	if err != nil || len(secret) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("the key of the agent's wallet %s does not decode", self.WalletAddress)
	}
	key := ed25519.PrivateKey(secret)
	if !ed25519.NewKeyFromSeed(key.Seed()).Equal(key) || urAgentAddress(key) != self.WalletAddress {
		return nil, fmt.Errorf("the key kept for the agent's wallet %s is another wallet's", self.WalletAddress)
	}
	return key, nil
}

// What a key store that neither did as asked nor answered Absent says to a person.
func urKeyStoreRefusal(status sidecar.SidecarKeyStoreStatus) string {
	if status == sidecar.SidecarKeyStoreLocked {
		return "the system's key store is locked: unlock it and run it again"
	}
	return "the system's key store failed"
}

// Where the wallet's key is kept, to print. path is wallet.json's.
func (self *urAgentWallet) keyPlace(path string) string {
	if self.KeyStoreItem != "" {
		return "the system's key store"
	}
	return path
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

// The wallet the instance's agent signs up with and its key, stored once this returns: the wallet an earlier run left,
// stored true, else a new one, whose key goes to store, or to wallet.json where store is nil.
func urAgentWalletKey(files *osKeyStoreDirectory, store sidecar.SidecarKeyStore) (wallet *urAgentWallet, key ed25519.PrivateKey, stored bool, err error) {
	wallet, err = readUrAgentWallet(files)
	if err != nil {
		return nil, nil, false, err
	}
	if wallet != nil {
		key, err := wallet.key(store)
		return wallet, key, true, err
	}
	_, key, err = ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, false, err
	}
	wallet = &urAgentWallet{Blockchain: urAgentBlockchain, WalletAddress: urAgentAddress(key)}
	item := urAgentWalletItemPrefix + wallet.WalletAddress
	// ur's own key file is no key store: the key is then in wallet.json, which opens the network on another computer too
	if filer, ok := store.(osKeyStoreFiler); store == nil || ok && filer.keepsInFile(item) {
		wallet.SecretKey = base64.StdEncoding.EncodeToString(key)
	} else {
		wallet.KeyStoreItem = item
		if status := store.PutSecret(wallet.KeyStoreItem, key); status != sidecar.SidecarKeyStoreOk {
			return nil, nil, false, fmt.Errorf("the agent's wallet key was not stored, and nothing was signed up: %s", urKeyStoreRefusal(status))
		}
	}
	content, err := json.Marshal(wallet)
	if err == nil {
		err = files.write(urAgentWalletName, content)
	}
	if err != nil {
		// neither half stays, so the next run makes a new wallet
		files.remove(urAgentWalletName)
		if wallet.KeyStoreItem != "" {
			store.DeleteSecret(wallet.KeyStoreItem)
		}
		return nil, nil, false, fmt.Errorf("the agent's wallet was not stored, and nothing was signed up: %w", err)
	}
	return wallet, key, false, nil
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

// The wallet of the agent this instance signed up, which --purge would delete: named, then the person's confirmation
// of its loss on /dev/tty. True where there is none or the person confirmed; false for a no. One that does not read is
// named by its file and asked about too. A key --purge cannot reach is said to stay, so nobody takes it for deleted.
func confirmUrAgentWalletLoss(cli *urCli, stateDirectory string) (bool, error) {
	files := urAgentFiles(stateDirectory)
	wallet, err := readUrAgentWallet(files)
	if err == nil && wallet == nil {
		return true, nil
	}
	name, fate := "in "+files.directory, "its key is kept nowhere else; --purge deletes it"
	if err != nil {
		cli.printf("%s\n", err)
		fate = "--purge deletes what is there; a key it has in the system's key store may stay there, under a name that starts with " + urAgentWalletItemPrefix
	} else {
		name = wallet.WalletAddress
		if wallet.KeyStoreItem != "" {
			// a key store that does not open stops the purge later, with the state kept (deleteKeyStoreItems)
			if store, err := cli.systemKeyStore(stateDirectory); err == nil && store == nil {
				fate = fmt.Sprintf("its key is in the system's key store, which does not answer here: --purge leaves it there, as %s, and deletes the rest", wallet.KeyStoreItem)
			}
		}
	}
	cli.printf("this instance signed an agent up: its wallet %s signs in to the agent's network; %s\n", name, fate)
	return confirmOnTty(cli, fmt.Sprintf("Delete the agent's wallet %s, and with it the agent's way into its network, for good?", name))
}
