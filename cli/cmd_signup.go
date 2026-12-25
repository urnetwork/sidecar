// ur signup --agent (DESIGN-MCP.md §51.5; AGENTS-HANDOFF.md item 2; D-AG-2; CO-148; Q-AG-3): an agent signs itself up
// with no person. ur makes a Solana wallet key on the device, signs the api's wallet challenge with it, creates the
// network with `agent: true` (agent_only until a person attaches), and mints the agent's own key with the caps given.
// Solana signs with Ed25519 alone, so the network holds a double key too, Ed25519 and ML-DSA-65, taken from the wallet's
// seed (protocol/bridge's NewWalletSignInKey): ur signs every challenge with both and the api asks for both (owner
// decision 821). It signs nothing for an api that takes no double key.
// A paid sign-up (--buy with --payment-file, an x402 payment an x402 client signed) skips the per-source limit under
// the paid sign-ups' own daily budget; agents buy a Team month, a data pack or compute credit, never the Pro month.
// Without --payment-file, --buy prints the sku's x402 terms for the agent's x402 client and creates no network.
//
// The network, and the purchase that settles with it, come before the key's mint, so the caps are checked before
// anything is sent, and the wallet key is stored before the network is asked for (cmd_signup_wallet.go). A run that
// failed on the way is finished by running the command again: it signs in with the stored wallet and mints the key.
//
// Secrets never pass through argv or stdout: the wallet key goes to the system's key store (cmd_signup_wallet.go) and
// the agent key, which other programs read, to a file under the instance's state directory, mode 0600. ur prints where
// each is.

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/docopt/docopt-go"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

func init() {
	registerUrCommand(&urCommand{
		name:    "signup",
		usage:   "  ur signup --agent [--network=<name>] [--key-name=<name>] [--payment-cap=<usd>] [--spend-cap-day=<usd>] [--expires-days=<days>] [--locations=<codes>] [--buy=<sku>] [--payment-file=<path>]",
		summary: "sign an agent up with its own wallet key, with no person, and mint its key",
		run:     runUrSignup,
	})
}

// The api's bounds on an agent key (server model/agent_key_model.go), which ur checks first: the api reads them at the
// key's mint, when the network is made and paid for. Then ur's own bounds on what it takes of the api's answers.
type urSignupSettings struct {
	// 128 characters.
	KeyNameMaxLength int
	// $1,000,000 a day.
	SpendCapDayMaxUsd float64
	// $100, x402's largest payment (D-AG-3).
	PaymentCapMaxUsd float64
	// 64.
	LocationMaxCount int
	// ur's own bound, a hundred years, so the expiry stays a date the api reads.
	ExpireMaxDays int
	// The longest answer read from the api: 1 MiB. What is past it is not read.
	AnswerMaxByteCount int64
	// The most bytes of the api's own words in an error: 512.
	RefusalMaxByteCount int
}

// The defaults, a fresh value each call.
func defaultUrSignupSettings() *urSignupSettings {
	return &urSignupSettings{
		KeyNameMaxLength:    128,
		SpendCapDayMaxUsd:   1_000_000,
		PaymentCapMaxUsd:    100,
		LocationMaxCount:    64,
		ExpireMaxDays:       36500,
		AnswerMaxByteCount:  1024 * 1024,
		RefusalMaxByteCount: 512,
	}
}

// What one agent sign-up asks for.
type urAgentSignupArgs struct {
	ApiUrl string
	// The wallet the network is created with, which the caller has stored: from /auth/network-create on, it is the
	// network's only credential.
	WalletSecret ed25519.PrivateKey
	// An earlier run stored the wallet, and may have made its network.
	WalletStored bool

	NetworkName string
	KeyName     string
	// the key's policy (server model.AgentKeyPolicyArgs)
	PaymentCapUsd  *float64
	SpendCapDayUsd *float64
	ExpireTime     *time.Time
	Locations      []string
	// a paid sign-up: the sku, and the x402 PaymentPayload (base64) an x402 client signed
	BuySkuId string
	Payment  string
}

// Refuses a key the api would not mint.
func (self *urAgentSignupArgs) check(settings *urSignupSettings) error {
	if settings.KeyNameMaxLength < utf8.RuneCountInString(self.KeyName) || strings.ContainsRune(self.KeyName, 0) {
		return fmt.Errorf("--key-name is at most %d characters", settings.KeyNameMaxLength)
	}
	// written so that nan fails too
	if usd := self.PaymentCapUsd; usd != nil && !(0 < *usd && *usd <= settings.PaymentCapMaxUsd) {
		return fmt.Errorf("--payment-cap is more than $0 and at most $%.0f", settings.PaymentCapMaxUsd)
	}
	if usd := self.SpendCapDayUsd; usd != nil && !(0 <= *usd && *usd <= settings.SpendCapDayMaxUsd) {
		return fmt.Errorf("--spend-cap-day is between $0 and $%.0f", settings.SpendCapDayMaxUsd)
	}
	if settings.LocationMaxCount < len(self.Locations) {
		return fmt.Errorf("--locations lists at most %d", settings.LocationMaxCount)
	}
	for _, location := range self.Locations {
		if !isUrAgentLocation(location) {
			return fmt.Errorf("--locations: %q is neither a two-letter country code nor a location id", location)
		}
	}
	return nil
}

// Whether location is a two-letter country code or a location id.
func isUrAgentLocation(location string) bool {
	if len(location) == 2 {
		letters := strings.ToLower(location)
		return 'a' <= letters[0] && letters[0] <= 'z' && 'a' <= letters[1] && letters[1] <= 'z'
	}
	_, err := sidecar.ParseId(location)
	return err == nil
}

// What a sign-up made. The key is the caller's to store; nothing here prints it.
type urAgentSignupResult struct {
	NetworkId     string
	NetworkName   string
	WalletAddress string
	ApiKeyId      string
	ApiKey        string
	// an earlier run had made the network, so this one sent no sign-up and no purchase
	Resumed bool
	// a paid sign-up's settle transaction
	Transaction string
	// set instead of everything above when --buy had no payment: the 402's body, the sku's terms
	Terms json.RawMessage
}

var errUrAgentSignupNeedsPayment = errors.New("the sku's x402 terms are printed: pay them with an x402 client and run ur signup --agent again with --payment-file")

// Base58 (Bitcoin's alphabet), as Solana writes a public key.
func urBase58(data []byte) string {
	const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
	value := new(big.Int).SetBytes(data)
	base := big.NewInt(58)
	mod := new(big.Int)
	out := []byte{}
	for 0 < value.Sign() {
		value.DivMod(value, base, mod)
		out = append(out, alphabet[mod.Int64()])
	}
	for _, b := range data {
		if b != 0 {
			break
		}
		out = append(out, alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// A network name an agent may take: "agent" and ten random letters and digits.
func urAgentNetworkName() (string, error) {
	b := make([]byte, 7)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "agent" + strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b))[:10], nil
}

// Posts body as JSON to the api's path, with bearer when set, and decodes the answer into out. A non-2xx answer is
// returned as its status and body, for the caller to read.
func urApiPost(ctx context.Context, client *http.Client, settings *urSignupSettings, apiUrl string, path string, bearer string, body any, out any) (int, []byte, error) {
	encoded, err := json.Marshal(body)
	if err != nil {
		return 0, nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(apiUrl, "/")+path, bytes.NewReader(encoded))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		request.Header.Set("Authorization", "Bearer "+bearer)
	}
	response, err := sidecar.HttpClientWithoutRedirects(client).Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, settings.AnswerMaxByteCount))
	if err != nil {
		return response.StatusCode, nil, err
	}
	if response.StatusCode/100 == 2 && out != nil {
		if err := json.Unmarshal(answer, out); err != nil {
			return response.StatusCode, answer, err
		}
	}
	return response.StatusCode, answer, nil
}

// The message of an api refusal, for an error.
func urApiRefusal(settings *urSignupSettings, step string, status int, body []byte) error {
	message := strings.TrimSpace(string(body))
	var decoded struct {
		Error   any    `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(body, &decoded) == nil {
		switch e := decoded.Error.(type) {
		case string:
			message = e
		case map[string]any:
			if m, ok := e["message"].(string); ok {
				message = m
			}
		}
		if decoded.Message != "" {
			message = decoded.Message
		}
	}
	if settings.RefusalMaxByteCount < len(message) {
		message = message[:settings.RefusalMaxByteCount]
	}
	return fmt.Errorf("%s refused (%d): %s", step, status, message)
}

// A wallet_auth over a fresh challenge, signed with wallet and with the double key its seed gives. The api takes each
// challenge once.
func urAgentWalletAuth(ctx context.Context, client *http.Client, settings *urSignupSettings, apiUrl string, wallet ed25519.PrivateKey) (map[string]any, error) {
	walletAddress := urAgentAddress(wallet)
	operator := ""
	if parsed, err := url.Parse(apiUrl); err == nil {
		operator = parsed.Hostname()
	}
	doubleKey, err := bridge.NewWalletSignInKey(wallet.Seed())
	if err != nil {
		return nil, err
	}
	var challenge struct {
		MessageTemplate string `json:"message_template"`
		// the api keeps a wallet's double key and asks for its signature
		DoubleKey bool `json:"double_key"`
		Error     *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	status, body, err := urApiPost(ctx, client, settings, apiUrl, "/auth/wallet-challenge", "", map[string]any{
		"wallet_address": walletAddress,
		"blockchain":     urAgentBlockchain,
		"operator":       operator,
	}, &challenge)
	if err != nil {
		return nil, fmt.Errorf("the wallet challenge: %w", err)
	}
	if status/100 != 2 || challenge.MessageTemplate == "" {
		if challenge.Error != nil {
			return nil, fmt.Errorf("the wallet challenge refused: %s", challenge.Error.Message)
		}
		return nil, urApiRefusal(settings, "the wallet challenge", status, body)
	}
	if !challenge.DoubleKey {
		return nil, errors.New("the api takes no double key beside a wallet, and ur signs no agent in by its wallet's signature alone")
	}
	doubleSignature, err := doubleKey.SignWalletSignIn(walletAddress, challenge.MessageTemplate)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"wallet_address":    walletAddress,
		"wallet_signature":  base64.StdEncoding.EncodeToString(ed25519.Sign(wallet, []byte(challenge.MessageTemplate))),
		"wallet_message":    challenge.MessageTemplate,
		"blockchain":        urAgentBlockchain,
		"double_public_key": base64.StdEncoding.EncodeToString(doubleKey.PublicKey()),
		"double_signature":  base64.StdEncoding.EncodeToString(doubleSignature),
	}, nil
}

// Signs in with the wallet: its network's token, empty where the wallet has no network.
func urAgentLogin(ctx context.Context, client *http.Client, settings *urSignupSettings, apiUrl string, wallet ed25519.PrivateKey) (string, error) {
	walletAuth, err := urAgentWalletAuth(ctx, client, settings, apiUrl, wallet)
	if err != nil {
		return "", err
	}
	var login struct {
		Network *struct {
			ByJwt string `json:"by_jwt"`
		} `json:"network"`
		WalletAuth *struct{} `json:"wallet_auth"`
	}
	status, body, err := urApiPost(ctx, client, settings, apiUrl, "/auth/login", "", map[string]any{"wallet_auth": walletAuth}, &login)
	if err != nil {
		return "", fmt.Errorf("the wallet's sign-in: %w", err)
	}
	if status/100 == 2 && login.Network != nil && login.Network.ByJwt != "" {
		return login.Network.ByJwt, nil
	}
	// the api answers a wallet it does not know with the wallet_auth it was sent; anything else is a refusal
	if status/100 == 2 && login.Network == nil && login.WalletAuth != nil {
		return "", nil
	}
	return "", urApiRefusal(settings, "the wallet's sign-in", status, body)
}

// The network a token names, to print. The api checks the token, not ur; one that does not read names nothing.
func urAgentTokenNetwork(byJwt string) (networkId string, networkName string) {
	parts := strings.Split(byJwt, ".")
	if len(parts) != 3 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var claims struct {
		NetworkId   string `json:"network_id"`
		NetworkName string `json:"network_name"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return "", ""
	}
	return claims.NetworkId, claims.NetworkName
}

// Signs an agent up: its network, then its key. With a wallet an earlier run stored, it signs in first, and where the
// wallet has a network it goes on at the key.
func urAgentSignup(ctx context.Context, client *http.Client, settings *urSignupSettings, args *urAgentSignupArgs) (*urAgentSignupResult, error) {
	result := &urAgentSignupResult{WalletAddress: urAgentAddress(args.WalletSecret)}
	byJwt := ""
	if args.WalletStored {
		var err error
		if byJwt, err = urAgentLogin(ctx, client, settings, args.ApiUrl, args.WalletSecret); err != nil {
			return nil, err
		}
		result.Resumed = byJwt != ""
	}
	if byJwt == "" {
		var err error
		if byJwt, err = urAgentCreateNetwork(ctx, client, settings, args, result); err != nil {
			return result, err
		}
	}
	if result.NetworkId == "" {
		result.NetworkId, result.NetworkName = urAgentTokenNetwork(byJwt)
	}
	if err := urAgentMintKey(ctx, client, settings, args, byJwt, result); err != nil {
		return nil, err
	}
	return result, nil
}

// Creates the agent's network, with its purchase, into result, and answers its token.
func urAgentCreateNetwork(ctx context.Context, client *http.Client, settings *urSignupSettings, args *urAgentSignupArgs, result *urAgentSignupResult) (string, error) {
	walletAuth, err := urAgentWalletAuth(ctx, client, settings, args.ApiUrl, args.WalletSecret)
	if err != nil {
		return "", err
	}
	networkName := args.NetworkName
	if networkName == "" {
		if networkName, err = urAgentNetworkName(); err != nil {
			return "", err
		}
	}
	create := map[string]any{
		"network_name": networkName,
		"terms":        true,
		"agent":        true,
		"wallet_auth":  walletAuth,
	}
	if args.BuySkuId != "" {
		agentPayment := map[string]any{"sku_id": args.BuySkuId}
		if args.Payment != "" {
			agentPayment["payment"] = args.Payment
		}
		create["agent_payment"] = agentPayment
	}
	var created struct {
		Network *struct {
			ByJwt       string `json:"by_jwt"`
			NetworkId   string `json:"network_id"`
			NetworkName string `json:"network_name"`
		} `json:"network"`
		AgentPurchase *struct {
			Transaction string `json:"transaction"`
		} `json:"agent_purchase"`
	}
	status, body, err := urApiPost(ctx, client, settings, args.ApiUrl, "/auth/network-create", "", create, &created)
	if err != nil {
		return "", fmt.Errorf("the sign-up: %w", err)
	}
	if status == http.StatusPaymentRequired && args.Payment == "" {
		result.Terms = json.RawMessage(body)
		return "", errUrAgentSignupNeedsPayment
	}
	if status/100 != 2 || created.Network == nil {
		return "", urApiRefusal(settings, "the sign-up", status, body)
	}
	result.NetworkId = created.Network.NetworkId
	result.NetworkName = created.Network.NetworkName
	if created.AgentPurchase != nil {
		result.Transaction = created.AgentPurchase.Transaction
	}
	if created.Network.ByJwt != "" {
		return created.Network.ByJwt, nil
	}
	// the network was made and its token was not: the wallet signs in for one
	byJwt, err := urAgentLogin(ctx, client, settings, args.ApiUrl, args.WalletSecret)
	if err == nil && byJwt == "" {
		err = errors.New("the network was made, and its wallet does not sign in yet")
	}
	return byJwt, err
}

// Mints the agent's own key with the caps given, into result.
func urAgentMintKey(ctx context.Context, client *http.Client, settings *urSignupSettings, args *urAgentSignupArgs, byJwt string, result *urAgentSignupResult) error {
	policy := map[string]any{}
	if args.PaymentCapUsd != nil {
		policy["payment_cap_usd"] = *args.PaymentCapUsd
	}
	if args.SpendCapDayUsd != nil {
		policy["spend_cap_day_usd"] = *args.SpendCapDayUsd
	}
	if args.ExpireTime != nil {
		policy["expire_time"] = args.ExpireTime.UTC().Format(time.RFC3339)
	}
	if 0 < len(args.Locations) {
		policy["locations"] = args.Locations
	}
	keyName := args.KeyName
	if keyName == "" {
		keyName = "agent"
	}
	var key struct {
		Id     string `json:"id"`
		ApiKey string `json:"api_key"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	status, body, err := urApiPost(ctx, client, settings, args.ApiUrl, "/account/api-key", byJwt, map[string]any{
		"name":  keyName,
		"agent": policy,
	}, &key)
	if err != nil {
		return fmt.Errorf("the agent key: %w", err)
	}
	if key.Error != nil {
		return fmt.Errorf("the agent key refused: %s", key.Error.Message)
	}
	if status/100 != 2 || key.ApiKey == "" {
		return urApiRefusal(settings, "the agent key", status, body)
	}
	result.ApiKeyId = key.Id
	result.ApiKey = key.ApiKey
	return nil
}

func urOptionalFloat(options docopt.Opts, name string) (*float64, error) {
	text, _ := options.String(name)
	if text == "" {
		return nil, nil
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil {
		return nil, fmt.Errorf("%s is a number of dollars", name)
	}
	return &value, nil
}

func runUrSignup(ctx context.Context, cli *urCli, options docopt.Opts) error {
	if agent, _ := options.Bool("--agent"); !agent {
		return errors.New("ur signup signs an agent up: ur signup --agent. A person signs up in the app or at ur.io")
	}
	settings := sidecar.DefaultSidecarSettings()
	if cli.serviceUrls != nil {
		if err := cli.serviceUrls(settings); err != nil {
			return err
		}
	}
	if settings.ApiUrl == "" {
		return errors.New("no api url: the host table names none")
	}

	args := &urAgentSignupArgs{ApiUrl: settings.ApiUrl}
	args.NetworkName, _ = options.String("--network")
	args.KeyName, _ = options.String("--key-name")
	var err error
	if args.PaymentCapUsd, err = urOptionalFloat(options, "--payment-cap"); err != nil {
		return err
	}
	if args.SpendCapDayUsd, err = urOptionalFloat(options, "--spend-cap-day"); err != nil {
		return err
	}
	if days, _ := options.String("--expires-days"); days != "" {
		count, err := strconv.Atoi(days)
		if err != nil || count <= 0 || cli.settings.Signup.ExpireMaxDays < count {
			return fmt.Errorf("--expires-days is a whole number of days, at most %d", cli.settings.Signup.ExpireMaxDays)
		}
		expire := time.Now().UTC().AddDate(0, 0, count)
		args.ExpireTime = &expire
	}
	if locations, _ := options.String("--locations"); locations != "" {
		for _, location := range strings.Split(locations, ",") {
			if location = strings.TrimSpace(location); location != "" {
				args.Locations = append(args.Locations, location)
			}
		}
	}
	args.BuySkuId, _ = options.String("--buy")
	if paymentFile, _ := options.String("--payment-file"); paymentFile != "" {
		if args.BuySkuId == "" {
			return errors.New("--payment-file pays for --buy's sku")
		}
		payment, err := os.ReadFile(paymentFile)
		if err != nil {
			return err
		}
		args.Payment = strings.TrimSpace(string(payment))
	}

	if err := args.check(cli.settings.Signup); err != nil {
		return err
	}

	stateDirectory, err := cli.stateDirectory(cli.instance)
	if err != nil {
		return err
	}
	files := urAgentFiles(stateDirectory)
	unlock, err := lockUrAgent(files)
	if err != nil {
		return err
	}
	defer unlock()
	keyPath := filepath.Join(files.directory, urAgentKeyName)
	if _, err := os.Lstat(keyPath); !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("this instance has an agent already (%s); use another instance with UR_INSTANCE", keyPath)
	}
	store, err := cli.systemKeyStore(stateDirectory)
	if err != nil {
		return fmt.Errorf("the system's key store, which keeps the agent's wallet key, did not open: %w", err)
	}
	var wallet *urAgentWallet
	if wallet, args.WalletSecret, args.WalletStored, err = urAgentWalletKey(files, store); err != nil {
		return err
	}

	result, err := urAgentSignup(ctx, &http.Client{Timeout: cli.settings.CallTimeout}, cli.settings.Signup, args)
	if errors.Is(err, errUrAgentSignupNeedsPayment) {
		// the terms are what an x402 client reads; they hold no secret
		cli.stdout.Write(result.Terms)
		fmt.Fprintln(cli.stdout)
		return err
	}
	if err == nil {
		err = files.write(urAgentKeyName, []byte(result.ApiKey+"\n"))
	}
	walletPlace := wallet.keyPlace(filepath.Join(files.directory, urAgentWalletName))
	if err != nil {
		// the network may stand, paid for, behind a failure here
		return fmt.Errorf("%w\nThe key of the agent's wallet %s is kept in %s: run ur signup --agent again to go on with it",
			err, wallet.WalletAddress, walletPlace)
	}
	fmt.Fprintf(cli.stdout, "network: %s (%s), agent only: no person needed\n", result.NetworkName, result.NetworkId)
	fmt.Fprintf(cli.stdout, "wallet: %s, its key in %s\n", result.WalletAddress, walletPlace)
	fmt.Fprintf(cli.stdout, "agent key: %s, in %s\n", result.ApiKeyId, keyPath)
	if result.Transaction != "" {
		fmt.Fprintf(cli.stdout, "bought %s, settlement %s\n", args.BuySkuId, result.Transaction)
	}
	if result.Resumed && args.BuySkuId != "" {
		fmt.Fprintf(cli.stdout, "%s: an earlier run had made the network, so this run sent no payment; if that run's payment settled, its purchase is on the network, and if not, the agent key buys it at %s/x402/agent/%s\n",
			args.BuySkuId, strings.TrimRight(args.ApiUrl, "/"), args.BuySkuId)
	}
	return nil
}
